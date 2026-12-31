use dioxus::prelude::*;
use dioxus::web::WebEventExt;
use qf_ui_shared::browser::sleep;
use std::time::Duration;
use wasm_bindgen::JsCast;
use web_sys::HtmlInputElement;

pub const MAX_NAME: usize = 96;
pub const MAX_REMOTE: usize = 320;
pub const LABEL: &str =
    "block text-[11px] font-semibold text-black dashboard-heading-sans leading-[1.2]";
/// Frame of everything a user can type into, and of the fields that only look like it.
pub const FIELD: &str =
    "h-8 w-full px-3 rounded-md glass-nav-pill glass-select-edge text-[11px] text-black";

/// One line of text.
#[component]
pub fn TextField(
    id: &'static str,
    value: Signal<String>,
    max: usize,
    /// Ready to be overwritten as soon as the dialog is open.
    #[props(default)]
    selected: bool,
    oninput: EventHandler,
) -> Element {
    rsx! {
        input {
            id,
            r#type: "text",
            value: "{value}",
            maxlength: "{max}",
            class: "{FIELD} outline-none focus:border-edge-accent transition-colors",
            onmounted: move |event| async move {
                let input = event.data().try_as_web_event().and_then(|element| element.dyn_into::<HtmlInputElement>().ok());
                if let Some(input) = input.filter(|_| selected) {
                    sleep(Duration::from_millis(10)).await;
                    let _ = input.focus();
                    input.select();
                }
            },
            oninput: move |event| {
                value.set(event.value().chars().take(max).collect());
                oninput.call(());
            },
        }
    }
}

/// Why the form was refused.
#[component]
pub fn Problem(message: ReadSignal<Option<String>>) -> Element {
    rsx! {
        if let Some(message) = message() {
            p { class: "text-[10px] text-negative px-1", "{message}" }
        }
    }
}
