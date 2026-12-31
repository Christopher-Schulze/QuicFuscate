//! What the interfaces need from the browser itself.
use dioxus::core::{Runtime, ScopeId};
use std::cell::{Cell, RefCell};
use std::future::poll_fn;
use std::rc::Rc;
use std::task::{Poll, Waker};
use std::time::Duration;
use wasm_bindgen::{closure::Closure, prelude::wasm_bindgen, JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Document, Element, EventTarget, HtmlElement, Window};

pub fn window() -> Option<Window> {
    web_sys::window()
}

pub fn document() -> Option<Document> {
    window()?.document()
}

/// Everything but an explicitly hidden page counts as visible.
pub fn page_is_visible() -> bool {
    document()
        .is_none_or(|document| document.visibility_state() != web_sys::VisibilityState::Hidden)
}

/// Milliseconds of a clock that never jumps.
pub fn monotonic_ms() -> f64 {
    window().and_then(|window| window.performance()).map_or(0.0, |performance| performance.now())
}

pub async fn sleep(duration: Duration) {
    let milliseconds = i32::try_from(duration.as_millis()).unwrap_or(i32::MAX);
    let elapsed = js_sys::Promise::new(&mut |resolve, _| {
        if let Some(window) = window() {
            let _ = window
                .set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, milliseconds);
        }
    });
    let _ = JsFuture::from(elapsed).await;
}

/// Wait until the browser draws the next picture. Returns the time of the clock that never jumps.
pub async fn next_frame() -> f64 {
    let drawn = js_sys::Promise::new(&mut |resolve, _| {
        if let Some(window) = window() {
            let _ = window.request_animation_frame(&resolve);
        }
    });
    let _ = JsFuture::from(drawn).await;
    monotonic_ms()
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_name = setInterval)]
    fn set_interval(handler: &js_sys::Function, milliseconds: f64) -> f64;
    #[wasm_bindgen(js_name = clearInterval)]
    fn clear_interval(id: f64);
}

/// Calls a function at fixed distances until it is dropped.
pub struct Repeater {
    id: f64,
    _handler: Closure<dyn FnMut()>,
}

impl Repeater {
    pub fn new(period: Duration, mut handler: impl FnMut() + 'static) -> Self {
        let runtime = Runtime::current();
        let handler =
            Closure::<dyn FnMut()>::new(move || runtime.in_scope(ScopeId::ROOT, &mut handler));
        let id = set_interval(handler.as_ref().unchecked_ref(), period.as_secs_f64() * 1000.0);
        Self { id, _handler: handler }
    }
}

impl Drop for Repeater {
    fn drop(&mut self) {
        clear_interval(self.id);
    }
}

#[derive(Default)]
struct Ticks {
    is_due: Cell<bool>,
    waiting: RefCell<Option<Waker>>,
}

/// Ticks at fixed distances, however long the work between two ticks takes. Ticks nobody waited for become one.
pub struct Interval {
    ticks: Rc<Ticks>,
    _repeater: Repeater,
}

impl Interval {
    pub fn new(period: Duration) -> Self {
        let ticks = Rc::new(Ticks::default());
        let repeater = Repeater::new(period, {
            let ticks = ticks.clone();
            move || {
                ticks.is_due.set(true);
                if let Some(waiting) = ticks.waiting.take() {
                    waiting.wake();
                }
            }
        });
        Self { ticks, _repeater: repeater }
    }

    pub async fn tick(&mut self) {
        poll_fn(|context| {
            if self.ticks.is_due.take() {
                return Poll::Ready(());
            }
            self.ticks.waiting.replace(Some(context.waker().clone()));
            Poll::Pending
        })
        .await;
    }
}

/// Handle an event of the window or the page for as long as the program runs.
pub fn listen<Event: JsCast + 'static>(
    target: &EventTarget,
    name: &str,
    mut handler: impl FnMut(Event) + 'static,
) {
    let runtime = Runtime::current();
    let handler = Closure::<dyn FnMut(JsValue)>::new(move |event: JsValue| {
        runtime.in_scope(ScopeId::ROOT, || handler(event.unchecked_into()));
    });
    let _ = target.add_event_listener_with_callback(name, handler.as_ref().unchecked_ref());
    handler.forget();
}

pub fn focused_element() -> Option<HtmlElement> {
    document()?.active_element()?.dyn_into().ok()
}

/// Controls inside of `area` that the tab key reaches, in their order.
pub fn tab_stops(area: &Element) -> Vec<HtmlElement> {
    const CONTROLS: &str = "a[href], button, input, select, textarea, [tabindex]";
    let Ok(found) = area.query_selector_all(CONTROLS) else {
        return Vec::new();
    };
    (0..found.length())
        .filter_map(|index| found.item(index)?.dyn_into::<HtmlElement>().ok())
        .filter(|element| element.tab_index() >= 0 && !element.has_attribute("disabled"))
        .collect()
}

pub async fn copy_text(text: &str) -> bool {
    let Some(window) = window() else { return false };
    let clipboard = window.navigator().clipboard();
    // Missing outside of secure pages.
    !clipboard.is_undefined() && JsFuture::from(clipboard.write_text(text)).await.is_ok()
}

pub async fn read_clipboard() -> Option<String> {
    let clipboard = window()?.navigator().clipboard();
    if clipboard.is_undefined() {
        return None;
    }
    JsFuture::from(clipboard.read_text()).await.ok()?.as_string()
}
