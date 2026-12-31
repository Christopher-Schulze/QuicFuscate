use crate::browser::next_frame;
use dioxus::prelude::*;
use dioxus::web::WebEventExt;
use wasm_bindgen::JsCast;
use web_sys::HtmlInputElement;

/// A line of text with its name above it.
#[component]
pub fn Field(
    id: &'static str,
    label: &'static str,
    /// By this name password managers know the field.
    #[props(default)]
    name: Option<&'static str>,
    value: Signal<String>,
    #[props(default = "text")] kind: &'static str,
    max: usize,
    #[props(default)] autocomplete: Option<&'static str>,
    /// Ready to be overwritten as soon as it appears.
    #[props(default)]
    selected: bool,
    #[props(default)] invalid: bool,
    #[props(default)] class: &'static str,
    #[props(default)] oninput: EventHandler,
) -> Element {
    rsx! {
        div { class: "flex flex-col gap-1 {class}",
            label { r#for: id, class: "text-[11px] tracking-wider font-semibold text-black dashboard-heading-sans", "{label}" }
            input {
                id,
                name: name.unwrap_or(id),
                r#type: kind,
                value: "{value}",
                maxlength: "{max}",
                autocomplete,
                "aria-invalid": invalid.then_some("true"),
                class: "h-8 px-3 rounded-md text-[12px] text-text-primary focus:outline-none transition-all duration-120",
                onmounted: move |event| async move {
                    let input = event.data().try_as_web_event().and_then(|input| input.dyn_into::<HtmlInputElement>().ok());
                    if let Some(input) = input.filter(|_| selected) {
                        next_frame().await;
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
}
