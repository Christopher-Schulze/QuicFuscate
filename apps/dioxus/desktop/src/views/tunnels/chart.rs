//! The curve of both rates over the last 90 seconds, drawn only when something changed.
use crate::state::Throughput;
use dioxus::prelude::*;
use dioxus::web::WebEventExt;
use qf_ui_shared::browser::{page_is_visible, window, Repeater};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::Duration;
use wasm_bindgen::{closure::Closure, JsCast, JsValue};
use web_sys::{CanvasRenderingContext2d, HtmlCanvasElement, ResizeObserver};

const SAMPLES_PER_SECOND: u32 = 19;
/// 90 seconds.
const MAX_SAMPLES: usize = 90 * SAMPLES_PER_SECOND as usize;
const MAX_POINTS: usize = 720;
/// How far the drawn value moves to the measured one with each sample.
const SMOOTHING: f64 = 0.14;
const MEGABIT: f64 = 1_000_000.0;
/// Upper ends of the scale in Mbit/s.
const SCALES: [f64; 16] = [
    1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0, 2000.0, 5000.0, 10_000.0,
    20_000.0, 50_000.0, 100_000.0,
];
/// Distance in pixels from the edge to the middle of the first and the last label. The curves use the space between them,
/// so a value is as high as its label.
const LABEL_MIDDLE: f64 = 6.0;

/// The picture is planned on a grid of 100 by 28. The curves end at 80.
const GRID_WIDTH: f64 = 100.0;
const GRID_HEIGHT: f64 = 28.0;
const CURVE_WIDTH: f64 = 80.0;
const GRID_COLOR: &str = "rgba(42,46,68,0.14)";

/// One of the two curves.
struct Curve {
    color: &'static str,
    glow: &'static str,
    border: &'static str,
    border_width: f64,
    alpha: f64,
    glow_radius: f64,
    dot_radius: f64,
}

const DOWN: Curve = Curve {
    color: "rgba(92,103,245,0.96)",
    glow: "rgba(92,103,245,0.2)",
    border: "rgba(255,255,255,0.9)",
    border_width: 0.14,
    alpha: 1.0,
    glow_radius: 1.65,
    dot_radius: 0.78,
};
const UP: Curve = Curve {
    color: "rgba(131,103,245,0.94)",
    glow: "rgba(131,103,245,0.18)",
    border: "rgba(255,255,255,0.88)",
    border_width: 0.12,
    alpha: 0.95,
    glow_radius: 1.45,
    dot_radius: 0.66,
};

/// Keeps the present scale while the highest rate fits well into it, otherwise takes the next one that has room.
fn fitting_scale(highest: f64, present: f64) -> f64 {
    let needed = highest / MEGABIT * 1.08;
    if (present * 0.56..=present * 0.92).contains(&needed) {
        return present;
    }
    SCALES.into_iter().find(|scale| *scale >= needed).unwrap_or(SCALES[SCALES.len() - 1])
}

fn scale_label(mbit: f64) -> String {
    if mbit == 0.0 {
        "0".to_owned()
    } else if mbit >= 1000.0 {
        let digits = usize::from(mbit % 1000.0 != 0.0);
        format!("{:.digits$} Gbit/s", mbit / 1000.0)
    } else if mbit >= 1.0 {
        let digits = usize::from(mbit.fract() != 0.0);
        format!("{mbit:.digits$} Mbit/s")
    } else {
        format!("{:.0} Kbit/s", mbit * 1000.0)
    }
}

/// The samples and the canvas they are drawn on.
#[derive(Default)]
struct Plot {
    /// Nothing where no rate is known.
    samples: VecDeque<Option<(f64, f64)>>,
    scale: f64,
    is_active: bool,
    canvas: Option<HtmlCanvasElement>,
    width: f64,
    height: f64,
}

impl Plot {
    fn clear(&mut self) {
        self.samples.clear();
        self.scale = SCALES[0];
    }

    fn push(&mut self, throughput: Option<Throughput>) {
        // A curve starts at the bottom and moves towards the measured rate.
        let (down, up) = self.samples.back().copied().flatten().unwrap_or_default();
        let sample = throughput
            .map(|rate| (down + SMOOTHING * (rate.down - down), up + SMOOTHING * (rate.up - up)));
        if self.samples.len() == MAX_SAMPLES {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
        let highest = self
            .samples
            .iter()
            .flatten()
            .fold(0.0_f64, |highest, (down, up)| highest.max(*down).max(*up));
        self.scale = fitting_scale(highest, self.scale);
    }

    /// Positions of one curve in pixels, with a break where no rate is known. The newest sample is always one of them.
    fn points(&self, value: impl Fn(&(f64, f64)) -> f64) -> Vec<Option<(f64, f64)>> {
        let last = self.samples.len().saturating_sub(1);
        let step = self.samples.len().div_ceil(MAX_POINTS).max(1);
        let highest = self.scale * MEGABIT;
        let position = |(index, sample): (usize, &Option<(f64, f64)>)| {
            let share = (value(sample.as_ref()?) / highest).min(1.0);
            let x = index as f64 / last.max(1) as f64 * CURVE_WIDTH / GRID_WIDTH * self.width;
            Some((x, self.height - LABEL_MIDDLE - share * (self.height - 2.0 * LABEL_MIDDLE)))
        };
        // Counted from the newest one, so a sample keeps its place among the drawn ones while time goes on.
        self.samples
            .iter()
            .enumerate()
            .filter(|(index, _)| (last - index) % step == 0)
            .map(position)
            .collect()
    }

    fn draw(&self) -> Result<(), JsValue> {
        let (Some(canvas), true) = (&self.canvas, self.width > 0.0 && self.height > 0.0) else {
            return Ok(());
        };
        let density = window().map_or(1.0, |window| window.device_pixel_ratio()).min(2.0);
        let pixels = |length: f64| (length * density).round() as u32;
        if canvas.width() != pixels(self.width) || canvas.height() != pixels(self.height) {
            canvas.set_width(pixels(self.width));
            canvas.set_height(pixels(self.height));
        }
        let Some(context) = canvas.get_context("2d")? else { return Ok(()) };
        let context: CanvasRenderingContext2d = context.dyn_into()?;
        context.set_transform(density, 0.0, 0.0, density, 0.0, 0.0)?;
        context.clear_rect(0.0, 0.0, self.width, self.height);
        context.save();
        self.draw_grid(&context);
        context.restore();
        if self.samples.len() < 2 {
            return Ok(());
        }
        let (down, up) = (self.points(|sample| sample.0), self.points(|sample| sample.1));
        self.draw_curve(&context, &DOWN, &down)?;
        self.draw_curve(&context, &UP, &up)?;
        if self.is_active {
            self.draw_end(&context, &DOWN, &down)?;
            self.draw_end(&context, &UP, &up)?;
        }
        Ok(())
    }

    /// Height of one unit of the plan in pixels.
    fn unit(&self) -> f64 {
        self.height / GRID_HEIGHT
    }

    fn draw_grid(&self, context: &CanvasRenderingContext2d) {
        context.set_stroke_style_str(GRID_COLOR);
        context.set_line_width((0.14 * self.unit()).max(0.3));
        context.set_line_cap("round");
        let line = |from: (f64, f64), to: (f64, f64)| {
            context.begin_path();
            context.move_to(from.0, from.1);
            context.line_to(to.0, to.1);
            context.stroke();
        };
        for row in 1..=6 {
            let y = GRID_HEIGHT / 6.0 * f64::from(row) / GRID_HEIGHT * self.height;
            line((0.0, y), (self.width, y));
        }
        for column in 1..=9 {
            let x = CURVE_WIDTH / 8.0 * f64::from(column) / GRID_WIDTH * self.width;
            line((x, 0.0), (x, self.height));
        }
    }

    fn draw_curve(
        &self,
        context: &CanvasRenderingContext2d,
        curve: &Curve,
        points: &[Option<(f64, f64)>],
    ) -> Result<(), JsValue> {
        context.save();
        context.set_global_alpha(curve.alpha);
        context.set_stroke_style_str(curve.color);
        context.set_line_width((0.44 * self.unit()).max(0.45));
        context.set_line_cap("round");
        context.set_line_join("round");
        context.begin_path();
        let mut continues = false;
        for point in points {
            match point {
                Some((x, y)) if continues => context.line_to(*x, *y),
                Some((x, y)) => context.move_to(*x, *y),
                None => {}
            }
            continues = point.is_some();
        }
        context.stroke();
        context.restore();
        Ok(())
    }

    /// A dot at the newest value.
    fn draw_end(
        &self,
        context: &CanvasRenderingContext2d,
        curve: &Curve,
        points: &[Option<(f64, f64)>],
    ) -> Result<(), JsValue> {
        let Some(Some((x, y))) = points.last() else { return Ok(()) };
        for (radius, color) in [
            ((curve.glow_radius * self.unit()).max(1.0), curve.glow),
            ((curve.dot_radius * self.unit()).max(0.7), curve.color),
        ] {
            context.begin_path();
            context.arc(*x, *y, radius, 0.0, std::f64::consts::TAU)?;
            context.set_fill_style_str(color);
            context.fill();
        }
        context.set_stroke_style_str(curve.border);
        context.set_line_width((curve.border_width * self.unit()).max(0.2));
        context.stroke();
        Ok(())
    }
}

/// Draws a plot with the next frame, at most once per frame.
struct Painter {
    plot: Rc<RefCell<Plot>>,
    is_waiting: Rc<RefCell<bool>>,
    paint: Closure<dyn FnMut()>,
}

impl Painter {
    fn new() -> Self {
        let plot = Rc::new(RefCell::new(Plot { scale: SCALES[0], ..Plot::default() }));
        let is_waiting = Rc::new(RefCell::new(false));
        let paint = Closure::new({
            let (plot, is_waiting) = (plot.clone(), is_waiting.clone());
            move || {
                *is_waiting.borrow_mut() = false;
                // A canvas that cannot be drawn stays empty. Its numbers are next to it.
                let _ = plot.borrow().draw();
            }
        });
        Self { plot, is_waiting, paint }
    }

    fn request(&self) {
        if page_is_visible() && !self.is_waiting.replace(true) {
            if let Some(window) = window() {
                let _ = window.request_animation_frame(self.paint.as_ref().unchecked_ref());
            }
        }
    }
}

/// Follows the size of the chart until it is removed.
struct SizeObserver {
    observer: ResizeObserver,
    _handler: Closure<dyn FnMut()>,
}

impl Drop for SizeObserver {
    fn drop(&mut self) {
        self.observer.disconnect();
    }
}

fn observe_size(painter: &Rc<Painter>, area: web_sys::Element) -> Option<SizeObserver> {
    let handler = Closure::<dyn FnMut()>::new({
        let (painter, area) = (painter.clone(), area.clone());
        move || {
            let size = (f64::from(area.client_width()), f64::from(area.client_height()));
            let mut plot = painter.plot.borrow_mut();
            if (plot.width, plot.height) != size {
                (plot.width, plot.height) = size;
                painter.request();
            }
        }
    });
    let observer = ResizeObserver::new(handler.as_ref().unchecked_ref()).ok()?;
    observer.observe(&area);
    Some(SizeObserver { observer, _handler: handler })
}

#[component]
pub fn ThroughputChart(
    throughput: ReadSignal<Option<Throughput>>,
    is_active: ReadSignal<bool>,
) -> Element {
    let painter = use_hook(|| Rc::new(Painter::new()));
    let mut size = use_signal(|| None::<SizeObserver>);
    let mut sampler = use_signal(|| None::<Repeater>);
    let mut scale = use_signal(|| SCALES[0]);
    // Samples are only taken while a tunnel is up, and every connection starts with an empty chart.
    use_effect({
        let painter = painter.clone();
        move || {
            let is_active = is_active();
            {
                let mut plot = painter.plot.borrow_mut();
                plot.clear();
                plot.is_active = is_active;
            }
            scale.set(SCALES[0]);
            painter.request();
            let painter = painter.clone();
            let sample = move || {
                let mut plot = painter.plot.borrow_mut();
                if page_is_visible() {
                    plot.push(*throughput.peek());
                } else {
                    plot.clear();
                }
                if *scale.peek() != plot.scale {
                    scale.set(plot.scale);
                }
                painter.request();
            };
            sampler.set(
                is_active
                    .then(|| Repeater::new(Duration::from_secs(1) / SAMPLES_PER_SECOND, sample)),
            );
        }
    });
    let labels = [1.0, 0.75, 0.5, 0.25, 0.0].map(|part| scale_label(scale() * part));
    rsx! {
        div {
            class: "relative h-full w-full",
            onmounted: {
                let painter = painter.clone();
                move |event: MountedEvent| size.set(event.data().try_as_web_event().and_then(|area| observe_size(&painter, area)))
            },
            canvas {
                class: "absolute inset-0 h-full w-full",
                onmounted: move |event| {
                    let canvas = event.data().try_as_web_event().and_then(|canvas| canvas.dyn_into().ok());
                    painter.plot.borrow_mut().canvas = canvas;
                },
            }
            if is_active() {
                div { class: "absolute right-[4px] top-0 bottom-0 flex flex-col justify-between items-end pointer-events-none py-[2px]",
                    for label in labels {
                        span { key: "{label}", class: "text-[8px] font-semibold text-black/40 tabular-nums leading-none", "{label}" }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scale_has_room_for_peaks_and_does_not_jump() {
        assert_eq!(fitting_scale(0.0, 1.0), 1.0);
        assert_eq!(fitting_scale(23.4e6, 1.0), 50.0);
        // 1.08 times 40 Mbit/s still fits below 92 percent of 50.
        assert_eq!(fitting_scale(40e6, 50.0), 50.0);
        assert_eq!(fitting_scale(47e6, 50.0), 100.0);
        assert_eq!(fitting_scale(27e6, 50.0), 50.0);
        assert_eq!(fitting_scale(9e6, 50.0), 10.0);
        assert_eq!(fitting_scale(18e9, 1.0), 20_000.0);
        assert_eq!(fitting_scale(1e15, 1.0), 100_000.0);
    }

    #[test]
    fn scale_labels_name_the_unit() {
        let labels = [0.0, 0.25, 1.0, 12.5, 50.0, 1000.0, 1500.0].map(scale_label);
        assert_eq!(
            labels,
            ["0", "250 Kbit/s", "1 Mbit/s", "12.5 Mbit/s", "50 Mbit/s", "1 Gbit/s", "1.5 Gbit/s"]
        );
    }

    fn plot() -> Plot {
        Plot { scale: 1.0, width: 100.0, height: 112.0, ..Plot::default() }
    }

    #[test]
    fn a_rate_is_as_high_as_its_label_in_both_directions() {
        let mut plot = plot();
        for _ in 0..400 {
            plot.push(Some(Throughput { down: 5e6, up: 5e6 }));
        }
        assert_eq!(plot.scale, 10.0);
        let (down, up) = (plot.points(|sample| sample.0), plot.points(|sample| sample.1));
        assert_eq!(down, up);
        let Some(Some((x, y))) = down.last() else { panic!("the newest sample is drawn") };
        // The labels stand at 6 (10 Mbit/s), 56 (5) and 106 (0).
        assert!((x - 80.0).abs() < 1e-9 && (y - 56.0).abs() < 1e-6, "{x} {y}");
    }

    #[test]
    fn the_newest_sample_is_drawn_and_never_too_many() {
        for count in [1, 2, 719, 720, 721, 1439, 1440, MAX_SAMPLES, MAX_SAMPLES + 5] {
            let mut plot = plot();
            for index in 0..count {
                plot.push(Some(Throughput { down: index as f64, up: 0.0 }));
            }
            let points = plot.points(|sample| sample.0);
            assert_eq!(plot.samples.len(), count.min(MAX_SAMPLES));
            assert!(points.len() <= MAX_POINTS, "{count}: {}", points.len());
            let end = if count == 1 { 0.0 } else { 80.0 };
            assert_eq!(points.last().copied().flatten().map(|(x, _)| x), Some(end), "{count}");
        }
        assert!(plot().points(|sample| sample.0).is_empty());
    }

    #[test]
    fn an_unknown_rate_is_a_gap_and_no_zero() {
        let mut plot = plot();
        for rate in [Some(1e6), Some(1e6), None, None, Some(0.0)] {
            plot.push(rate.map(|down| Throughput { down, up: 0.0 }));
        }
        let known: Vec<_> = plot.points(|sample| sample.0).iter().map(Option::is_some).collect();
        assert_eq!(known, [true, true, false, false, true]);
    }
}
