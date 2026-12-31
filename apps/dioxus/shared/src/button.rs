use dioxus::prelude::*;
use dioxus::web::WebEventExt;
use wasm_bindgen::JsCast;
use web_sys::Element as Node;

/// The look of a button. All of it is in `packages/theme/buttons.css`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum ButtonKind {
    /// Indigo, the main action.
    Primary,
    /// Black, a side action.
    #[default]
    Dark,
    /// White.
    Light,
    /// Orange, ends or deletes something.
    Alert,
    /// Orange, opens and closes the connection.
    Connect,
    /// Black and only wide enough for an icon.
    Icon,
}

impl ButtonKind {
    const fn class(self) -> &'static str {
        match self {
            Self::Primary => "action-save-btn disabled:opacity-55",
            Self::Dark => "action-refresh-btn disabled:opacity-55",
            Self::Light => "action-neutral-btn disabled:opacity-55",
            Self::Alert => "action-disconnect-btn disabled:opacity-55",
            Self::Connect => "connect-action-btn disabled:opacity-40",
            Self::Icon => "action-refresh-btn w-[32px] shrink-0 disabled:opacity-45",
        }
    }
}

/// The one button of both interfaces.
#[component]
pub fn Button(
    #[props(default)] kind: ButtonKind,
    /// Only place and size, never colors.
    #[props(default)]
    class: &'static str,
    #[props(default)] disabled: bool,
    #[props(default)] label: Option<String>,
    #[props(default)] title: Option<&'static str>,
    onclick: EventHandler<MouseEvent>,
    #[props(default)] onpointerdown: EventHandler<PointerEvent>,
    children: Element,
) -> Element {
    let mut ripple = use_signal(Vec::new);
    rsx! {
        button {
            r#type: "button",
            class: "{kind.class()} {class}",
            disabled,
            title,
            "aria-label": label,
            onclick: move |event| onclick.call(event),
            onpointerdown: move |event| {
                start_ripple(&mut ripple, &event, RippleColor::Matching);
                onpointerdown.call(event);
            },
            {children}
            Ripple { circles: ripple }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RippleColor {
    Light,
    /// Dark on a light background and the other way around.
    Matching,
}

/// One wave that spreads from the point of a press.
#[derive(Clone, Copy, PartialEq)]
pub struct Circle {
    id: usize,
    left: f64,
    top: f64,
    diameter: f64,
    color: &'static str,
}

const LIGHT: &str = "rgba(255, 255, 255, 0.35)";
const DARK: &str = "rgba(0, 0, 0, 0.12)";

fn matching_color(element: &Node) -> &'static str {
    let background = crate::browser::window()
        .and_then(|window| window.get_computed_style(element).ok().flatten())
        .and_then(|style| style.get_property_value("background-color").ok())
        .unwrap_or_default();
    let channels: Vec<f64> = background
        .split(|character: char| !character.is_ascii_digit() && character != '.')
        .filter_map(|number| number.parse().ok())
        .collect();
    match channels[..] {
        [red, green, blue, ..] if 0.299 * red + 0.587 * green + 0.114 * blue > 128.0 => DARK,
        _ => LIGHT,
    }
}

/// Start a wave where the pointer went down on a button.
pub fn start_ripple(circles: &mut Signal<Vec<Circle>>, event: &PointerEvent, color: RippleColor) {
    let Some(pressed) = event.data().try_as_web_event() else { return };
    let target = pressed.target().and_then(|target| target.dyn_into::<Node>().ok());
    let Some(button) = target.and_then(|target| target.closest("button").ok().flatten()) else {
        return;
    };
    let area = button.get_bounding_client_rect();
    let (x, y) =
        (f64::from(pressed.client_x()) - area.left(), f64::from(pressed.client_y()) - area.top());
    // Far enough to reach the most distant corner.
    let diameter = x.max(area.width() - x).hypot(y.max(area.height() - y)) * 2.0;
    let color = match color {
        RippleColor::Light => LIGHT,
        RippleColor::Matching => matching_color(&button),
    };
    let mut circles = circles.write();
    let id = circles.last().map_or(0, |circle| circle.id + 1);
    circles.push(Circle { id, left: x - diameter / 2.0, top: y - diameter / 2.0, diameter, color });
}

/// Draws the waves of the button around it.
#[component]
pub fn Ripple(circles: Signal<Vec<Circle>>) -> Element {
    rsx! {
        span { class: "ripple",
            for circle in circles() {
                span {
                    key: "{circle.id}",
                    class: "ripple-circle",
                    style: "left: {circle.left}px; top: {circle.top}px; width: {circle.diameter}px; height: {circle.diameter}px; background-color: {circle.color}",
                    onanimationend: move |event| {
                        event.stop_propagation();
                        circles.write().retain(|each| each.id != circle.id);
                    },
                }
            }
        }
    }
}
