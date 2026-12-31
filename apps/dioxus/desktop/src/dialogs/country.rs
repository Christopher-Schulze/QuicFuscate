use crate::countries::COUNTRIES;
use dioxus::prelude::*;
use dioxus::web::WebEventExt;
use qf_ui_shared::browser::{monotonic_ms, sleep};
use qf_ui_shared::format::flag;
use std::time::Duration;
use wasm_bindgen::JsCast;
use web_sys::{Element as Node, HtmlElement, ScrollIntoViewOptions, ScrollLogicalPosition};

/// A pause that starts a new search word.
const TYPING_PAUSE_MS: f64 = 1400.0;
const DISTANCE: f64 = 6.0;

/// Code and name of an entry. The first one removes the flag.
fn entry(index: usize) -> (&'static str, &'static str) {
    index.checked_sub(1).and_then(|index| COUNTRIES.get(index)).copied().unwrap_or(("", "No Flag"))
}

fn position(code: &str) -> usize {
    COUNTRIES
        .iter()
        .position(|(each, _)| each.eq_ignore_ascii_case(code))
        .map_or(0, |index| index + 1)
}

fn find(word: &str) -> Option<usize> {
    let starts = |text: &str| text.to_lowercase().starts_with(word);
    (0..=COUNTRIES.len()).find(|index| {
        let (code, name) = entry(*index);
        starts(name) || (*index > 0 && starts(code))
    })
}

/// Shows a flag and opens the list of all countries.
#[component]
pub fn CountrySelect(value: Signal<String>, onchange: EventHandler) -> Element {
    let mut trigger = use_signal(|| None::<Node>);
    let mut open = use_signal(|| false);
    rsx! {
        button {
            r#type: "button",
            class: "h-8 min-h-8 w-[64px] rounded-md flex items-center justify-center glass-nav-pill glass-select-edge text-[14px] leading-none cursor-pointer focus:outline-none",
            "aria-haspopup": "dialog",
            "aria-expanded": "{open}",
            onmounted: move |event| trigger.set(event.data().try_as_web_event()),
            onclick: move |_| open.toggle(),
            if value.read().is_empty() {
                span { class: "text-black/48", "-" }
            } else {
                span { "{flag(&value.read())}" }
            }
        }
        if open() {
            CountryList {
                value,
                trigger,
                onclose: move |chosen: Option<&'static str>| {
                    open.set(false);
                    if let Some(chosen) = chosen {
                        value.set(chosen.to_owned());
                        onchange.call(());
                    }
                    if let Some(trigger) = trigger.peek().as_ref().and_then(|trigger| trigger.dyn_ref::<HtmlElement>()) {
                        let _ = trigger.focus();
                    }
                },
            }
        }
    }
}

#[component]
fn CountryList(
    value: Signal<String>,
    trigger: Signal<Option<Node>>,
    onclose: EventHandler<Option<&'static str>>,
) -> Element {
    let mut highlighted = use_signal(|| position(&value.peek()));
    let mut word = use_signal(|| (String::new(), 0.0));
    let mut place = use_signal(|| (0.0, 0.0));
    let mut options = use_signal(|| None::<Node>);
    use_effect(move || {
        let index = u32::try_from(highlighted()).unwrap_or(0);
        if let Some(option) = options.read().as_ref().and_then(|list| list.children().item(index)) {
            let nearest = ScrollIntoViewOptions::new();
            nearest.set_block(ScrollLogicalPosition::Nearest);
            option.scroll_into_view_with_scroll_into_view_options(&nearest);
        }
    });
    let on_key = move |event: KeyboardEvent| {
        match event.key() {
            Key::ArrowDown => highlighted.set((highlighted() + 1).min(COUNTRIES.len())),
            Key::ArrowUp => highlighted.set(highlighted().saturating_sub(1)),
            Key::Enter => onclose.call(Some(entry(highlighted()).0)),
            Key::Escape => onclose.call(None),
            Key::Backspace => {
                word.write().0.pop();
            }
            Key::Character(character) if character == " " => {
                onclose.call(Some(entry(highlighted()).0))
            }
            Key::Character(character)
                if character.len() == 1
                    && character.is_ascii()
                    && event.modifiers().difference(Modifiers::SHIFT).is_empty() =>
            {
                if !character.as_bytes()[0].is_ascii_alphabetic() {
                    return;
                }
                let now = monotonic_ms();
                let mut word = word.write();
                if now - word.1 > TYPING_PAUSE_MS {
                    word.0.clear();
                }
                word.0.push_str(&character.to_ascii_lowercase());
                word.1 = now;
                if let Some(index) = find(&word.0) {
                    highlighted.set(index);
                }
            }
            _ => return,
        }
        event.prevent_default();
        event.stop_propagation();
    };
    rsx! {
        // A press next to the list only closes it.
        div { class: "fixed -inset-full z-40", onpointerdown: move |_| onclose.call(None) }
        div {
            class: "fixed z-50",
            style: "left: {place().0}px; top: {place().1}px; min-width: max-content",
            onmounted: move |event| {
                let list = event.data().try_as_web_event().and_then(|list| list.dyn_into::<HtmlElement>().ok());
                let trigger = trigger.peek();
                let (Some(list), Some(trigger)) = (list, trigger.as_ref()) else { return };
                // The dialog moves its content, so it is the origin and not the window.
                let Some(dialog) = trigger.closest("[role=dialog]").ok().flatten() else { return };
                let (origin, trigger) = (dialog.get_bounding_client_rect(), trigger.get_bounding_client_rect());
                let border = f64::from(dialog.client_left());
                let left = trigger.right() - f64::from(list.offset_width()) - origin.left() - border;
                place.set((left.round(), (trigger.bottom() + DISTANCE - origin.top() - border).round()));
            },
            div {
                class: "glass-nav-pill rounded-lg shadow-lg animate-in fade-in-0 zoom-in-95 duration-200",
                style: "backdrop-filter: none; -webkit-backdrop-filter: none",
                div {
                    role: "listbox",
                    tabindex: "0",
                    class: "max-h-[320px] overflow-y-auto p-1 outline-none",
                    onkeydown: on_key,
                    onmounted: move |event| async move {
                        let Some(list) = event.data().try_as_web_event() else { return };
                        options.set(Some(list.clone()));
                        sleep(Duration::from_millis(10)).await;
                        if let Some(list) = list.dyn_ref::<HtmlElement>() {
                            let _ = list.focus();
                        }
                    },
                    for index in 0..=COUNTRIES.len() {
                        CountryOption {
                            key: "{index}",
                            index,
                            is_highlighted: highlighted() == index,
                            is_selected: position(&value.read()) == index,
                            onhighlight: move |index| highlighted.set(index),
                            onchoose: move |index| onclose.call(Some(entry(index).0)),
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn CountryOption(
    index: usize,
    is_highlighted: bool,
    is_selected: bool,
    onhighlight: EventHandler<usize>,
    onchoose: EventHandler<usize>,
) -> Element {
    let (code, name) = entry(index);
    let look = match (is_selected, is_highlighted) {
        (true, _) => "bg-accent/20 font-semibold text-accent",
        (false, true) => "bg-accent/10 text-black/90",
        (false, false) => "text-black/90",
    };
    rsx! {
        button {
            r#type: "button",
            role: "option",
            "data-option": "",
            "aria-selected": "{is_selected}",
            tabindex: if is_highlighted { "0" } else { "-1" },
            onclick: move |_| onchoose.call(index),
            onmouseenter: move |_| onhighlight.call(index),
            class: "flex items-center gap-2.5 px-2.5 py-1.5 rounded-md cursor-pointer transition-colors text-[11px] w-full text-left {look}",
            span { class: "text-[14px] leading-none w-[18px] flex-shrink-0 text-center",
                if code.is_empty() { "-" } else { "{flag(code)}" }
            }
            span { class: "whitespace-nowrap", "{name}" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typing_finds_a_country_by_name_or_code() {
        let name = |word| find(word).map(|index| entry(index).1);
        assert_eq!(
            [name("no f"), name("germ"), name("xx")],
            [Some("No Flag"), Some("Germany"), None]
        );
        assert_eq!(entry(position("de")).1, "Germany");
        assert_eq!(position(""), 0);
    }

    #[test]
    fn countries_have_unique_codes() {
        let codes: std::collections::HashSet<_> = COUNTRIES.iter().map(|(code, _)| code).collect();
        assert_eq!(codes.len(), COUNTRIES.len());
        assert!(codes
            .iter()
            .all(|code| code.len() == 2 && code.bytes().all(|letter| letter.is_ascii_uppercase())));
    }
}
