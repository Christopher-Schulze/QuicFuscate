use crate::browser::{focused_element, next_frame, sleep, tab_stops};
use crate::select::select_is_open;
use crate::{Button, ButtonKind};
use dioxus::prelude::*;
use dioxus::web::WebEventExt;
use std::rc::Rc;
use std::time::Duration;
use web_sys::HtmlElement;

/// Buttons act after their wave has become visible.
pub const ACTION_DELAY: Duration = Duration::from_millis(88);

/// What a dialog covers.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum DialogArea {
    #[default]
    Stage,
    Window,
}

/// A dialog that keeps the focus until it closes and then gives it back.
#[component]
pub fn Dialog(
    title: String,
    #[props(default)] area: DialogArea,
    /// Shakes when this number changes, to refuse an input.
    #[props(default)]
    refusals: usize,
    /// Width and height limits.
    class: &'static str,
    onclose: EventHandler,
    /// Head, body and foot of the dialog. The head contains a [`DialogTitle`].
    children: Element,
) -> Element {
    let mut content = use_signal(|| None::<web_sys::Element>);
    let before = use_hook(|| Rc::new(focused_element()));
    use_drop(move || {
        if let Some(before) = &*before {
            let _ = before.focus();
        }
    });
    let place = match area {
        DialogArea::Stage => "absolute",
        DialogArea::Window => "fixed",
    };
    rsx! {
        div {
            class: "{place} inset-0 z-50 bg-black/18 animate-in fade-in-0 duration-150",
            onpointerdown: move |_| {
                if !select_is_open() {
                    onclose.call(());
                }
            },
        }
        div {
            role: "dialog",
            "aria-modal": "true",
            "aria-label": "{title}",
            tabindex: "-1",
            class: "dialog-surface dialog-typography {place} left-1/2 top-1/2 z-50 -translate-x-1/2 -translate-y-1/2 glass rounded-[18px] outline-none animate-in fade-in-0 zoom-in-95 duration-200 {class}",
            style: "contain: layout style",
            onmounted: move |event| async move {
                let Some(element) = event.data().try_as_web_event() else { return };
                content.set(Some(element.clone()));
                // What is already known a moment later is part of the dialog.
                next_frame().await;
                let is_inside = focused_element().is_some_and(|focused| element.contains(Some(&focused)));
                if let Some(first) = tab_stops(&element).first().filter(|_| !is_inside) {
                    let _ = first.focus();
                }
            },
            onkeydown: move |event| match event.key() {
                Key::Escape => {
                    event.prevent_default();
                    onclose.call(());
                }
                Key::Tab => {
                    if let Some(next) = content.peek().as_ref().and_then(|area| wrapped_focus(area, event.modifiers().shift())) {
                        event.prevent_default();
                        let _ = next.focus();
                    }
                }
                _ => {}
            },
            div { key: "{refusals}", class: if refusals > 0 { "qf-shake" } else { "contents" }, {children} }
        }
    }
}

/// Where the tab key has to go to when it would leave `area`.
fn wrapped_focus(area: &web_sys::Element, backwards: bool) -> Option<HtmlElement> {
    let stops = tab_stops(area);
    let (first, last) = (stops.first()?, stops.last()?);
    let focused = focused_element()?;
    let inside = stops.contains(&focused);
    if backwards && (!inside || focused == *first) {
        Some(last.clone())
    } else if !backwards && (!inside || focused == *last) {
        Some(first.clone())
    } else {
        None
    }
}

#[component]
pub fn DialogTitle(children: Element) -> Element {
    rsx! {
        div {
            role: "heading",
            "aria-level": "2",
            class: "text-[13px] font-semibold text-black dashboard-heading-sans",
            {children}
        }
    }
}

/// Asks before something happens that cannot be taken back easily.
#[component]
pub fn ConfirmDialog(
    title: &'static str,
    message: String,
    confirm: &'static str,
    #[props(default = ButtonKind::Alert)] kind: ButtonKind,
    #[props(default)] area: DialogArea,
    onconfirm: EventHandler,
    oncancel: EventHandler,
) -> Element {
    rsx! {
        Dialog { title, area, class: "w-[340px]", onclose: oncancel,
            div { class: "dialog-header-pad", DialogTitle { "{title}" } }
            div { class: "dialog-body-pad",
                p { class: "text-[12px] text-black leading-relaxed", "{message}" }
            }
            div { class: "dialog-footer-pad",
                Button {
                    class: "flex-1",
                    onclick: move |_| async move {
                        sleep(ACTION_DELAY).await;
                        oncancel.call(());
                    },
                    "Cancel"
                }
                Button {
                    kind,
                    class: "flex-1",
                    onclick: move |_| async move {
                        sleep(ACTION_DELAY).await;
                        onconfirm.call(());
                    },
                    "{confirm}"
                }
            }
        }
    }
}
