use crate::browser::{document, listen};
use crate::{Icon, IconShape};
use dioxus::prelude::*;
use dioxus::web::WebEventExt;
use wasm_bindgen::JsCast;
use web_sys::{ScrollIntoViewOptions, ScrollLogicalPosition};

/// A value and the text it is shown as.
pub type SelectOption = (&'static str, &'static str);

/// The open list. It is drawn by [`SelectLayer`] above everything else, where no surrounding card cuts it off.
#[derive(Clone, PartialEq)]
struct OpenList {
    label: &'static str,
    options: Vec<SelectOption>,
    value: String,
    max_height: Option<u32>,
    highlighted: usize,
    center: f64,
    top: f64,
    onchange: EventHandler<&'static str>,
}

impl OpenList {
    fn choose(&self, index: usize) {
        if let Some((value, _)) = self.options.get(index) {
            self.onchange.call(value);
        }
    }
}

static OPEN: GlobalSignal<Option<OpenList>> = Signal::global(|| None);

fn close() {
    *OPEN.write() = None;
}

/// A field that shows one of several values and opens a list of them.
#[component]
pub fn Select(
    label: &'static str,
    options: Vec<SelectOption>,
    value: String,
    #[props(default)] class: &'static str,
    /// The name of the control also says what is chosen.
    #[props(default)]
    names_value: bool,
    /// Height in pixels from which on the list scrolls.
    #[props(default)]
    max_height: Option<u32>,
    onchange: EventHandler<&'static str>,
) -> Element {
    let mut trigger = use_signal(|| None::<web_sys::Element>);
    let text = options
        .iter()
        .find(|(each, _)| *each == value)
        .map_or(value.as_str(), |(_, text)| text)
        .to_owned();
    let name = if names_value { format!("{label} {text}") } else { label.to_owned() };
    let is_open = OPEN.read().as_ref().is_some_and(|list| list.label == label);
    use_drop(move || {
        if OPEN.peek().as_ref().is_some_and(|list| list.label == label) {
            close();
        }
    });
    let open = use_callback({
        let (options, value) = (options.clone(), value.clone());
        move |()| {
            let Some(area) =
                trigger.peek().as_ref().map(web_sys::Element::get_bounding_client_rect)
            else {
                return;
            };
            let highlighted = options.iter().position(|(each, _)| *each == value).unwrap_or(0);
            *OPEN.write() = Some(OpenList {
                label,
                options: options.clone(),
                value: value.clone(),
                max_height,
                highlighted,
                center: area.left() + area.width() / 2.0,
                top: area.bottom() + 4.0,
                onchange,
            });
        }
    });
    rsx! {
        button {
            r#type: "button",
            class: "h-8 min-h-8 px-2.5 rounded-md dashboard-heading-sans glass-nav-pill glass-select-edge inline-flex items-center justify-between gap-1 text-[11px] text-black cursor-pointer focus:outline-none {class}",
            "aria-label": "{name}",
            "aria-haspopup": "listbox",
            "aria-expanded": "{is_open}",
            onmounted: move |event| trigger.set(event.data().try_as_web_event()),
            onpointerdown: move |event| {
                if event.trigger_button() == Some(dioxus::html::input_data::MouseButton::Primary) {
                    if is_open { close() } else { open.call(()) }
                }
            },
            onkeydown: move |event| handle_key(&event, is_open, open),
            span { class: "truncate", "{text}" }
            Icon { shape: IconShape::ChevronDown, class: "h-3 w-3 text-black shrink-0" }
        }
    }
}

fn handle_key(event: &KeyboardEvent, is_open: bool, open: Callback) {
    let key = event.key();
    if !is_open {
        let opens = matches!(key, Key::Enter | Key::ArrowDown | Key::ArrowUp)
            || key == Key::Character(" ".to_owned());
        if opens {
            event.prevent_default();
            open.call(());
        }
        return;
    }
    let Some(list) = OPEN.peek().clone() else { return };
    let last = list.options.len().saturating_sub(1);
    let highlight = |index: usize| {
        if let Some(list) = OPEN.write().as_mut() {
            list.highlighted = index;
        }
    };
    match key {
        Key::Escape => close(),
        Key::Tab => {}
        Key::Enter => {
            close();
            list.choose(list.highlighted);
        }
        Key::ArrowDown => highlight((list.highlighted + 1).min(last)),
        Key::ArrowUp => highlight(list.highlighted.saturating_sub(1)),
        Key::Home => highlight(0),
        Key::End => highlight(last),
        Key::Character(character) if character == " " => {
            close();
            list.choose(list.highlighted);
        }
        Key::Character(character) => {
            // The next option that starts with the letter, beginning behind the present one.
            let start = character.to_lowercase();
            let next = (1..=list.options.len())
                .map(|step| (list.highlighted + step) % list.options.len())
                .find(|index| list.options[*index].1.to_lowercase().starts_with(&start));
            if let Some(next) = next {
                highlight(next);
            }
        }
        _ => return,
    }
    event.prevent_default();
    // A dialog around the control would close as well.
    event.stop_propagation();
}

/// Scroll no further than needed.
fn nearest() -> ScrollIntoViewOptions {
    let options = ScrollIntoViewOptions::new();
    options.set_block(ScrollLogicalPosition::Nearest);
    options
}

/// Whether a press outside belongs to the open list.
pub fn select_is_open() -> bool {
    OPEN.peek().is_some()
}

/// Draws the open list. Every interface has exactly one, behind its other content.
#[component]
pub fn SelectLayer() -> Element {
    let mut width = use_signal(|| 0.0);
    // A press next to the list closes it.
    use_hook(|| {
        if let Some(document) = document() {
            listen(&document, "pointerdown", |event: web_sys::PointerEvent| {
                let target =
                    event.target().and_then(|target| target.dyn_into::<web_sys::Element>().ok());
                let is_part = |target: web_sys::Element| {
                    target
                        .closest("[role=listbox], [aria-haspopup=listbox]")
                        .ok()
                        .flatten()
                        .is_some()
                };
                if OPEN.peek().is_some() && !target.is_some_and(is_part) {
                    close();
                }
            });
        }
    });
    let Some(list) = OPEN() else { return rsx! {} };
    let left = (list.center - width() / 2.0).round();
    let height = list
        .max_height
        .map(|height| format!("max-height: {height}px; overflow-y: auto"))
        .unwrap_or_default();
    let (is_scrolling, first) = (list.max_height.is_some(), list.highlighted);
    let choose = {
        let list = list.clone();
        use_callback(move |index: usize| {
            close();
            list.choose(index);
        })
    };
    rsx! {
        div {
            role: "listbox",
            tabindex: "-1",
            class: "fixed z-[9999] flex flex-col min-w-max rounded-lg p-1 outline-none animate-in fade-in-0 zoom-in-95 duration-200 dashboard-heading-sans",
            style: "left: {left}px; top: {list.top.round()}px; background: rgba(255,255,255,0.82); border: 1px solid rgba(255,255,255,0.70); box-shadow: 0 8px 24px rgba(18,26,44,0.14), 0 2px 6px rgba(0,0,0,0.06); {height}",
            onmounted: move |event| {
                // The layout width, which the opening animation does not change.
                let element = event.data().try_as_web_event();
                if let Some(element) = element.and_then(|element| element.dyn_into::<web_sys::HtmlElement>().ok()) {
                    width.set(f64::from(element.offset_width()));
                }
            },
            for (index, (option, text)) in list.options.iter().copied().enumerate() {
                div {
                    key: "{option}",
                    role: "option",
                    onmounted: move |event| {
                        let option = event.data().try_as_web_event();
                        if let Some(option) = option.filter(|_| is_scrolling && index == first) {
                            option.scroll_into_view_with_scroll_into_view_options(&nearest());
                        }
                    },
                    "aria-selected": (option == list.value).then_some("true"),
                    class: "relative flex items-center gap-1.5 text-[11px] text-black px-2 py-1.5 rounded-md cursor-pointer select-none transition-colors duration-100",
                    class: if index == list.highlighted { "bg-white/50" },
                    class: if option == list.value { "font-semibold" },
                    onpointermove: move |_| {
                        if let Some(list) = OPEN.write().as_mut().filter(|list| list.highlighted != index) {
                            list.highlighted = index;
                        }
                    },
                    // The focus stays on the control.
                    onpointerdown: |event| event.prevent_default(),
                    onpointerup: move |_| choose.call(index),
                    span { class: "w-3 h-3 flex items-center justify-center shrink-0",
                        if option == list.value {
                            Icon { shape: IconShape::Check, class: "h-3 w-3 text-black", stroke_width: 2.5 }
                        }
                    }
                    "{text}"
                }
            }
        }
    }
}
