use crate::browser::sleep;
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Info,
    Success,
    /// Warnings and errors look the same.
    Problem,
}

struct ToneStyle {
    color: &'static str,
    card: &'static str,
    edge: &'static str,
    sheen: &'static str,
}

const fn style(tone: Tone) -> ToneStyle {
    match tone {
        Tone::Info => ToneStyle {
            color: "rgba(63, 82, 214, 1)",
            card: "border: 1px solid rgba(98, 118, 252, 0.44); background: linear-gradient(180deg, rgba(149, 176, 255, 0.18) 0%, rgba(149, 176, 255, 0.09) 100%); box-shadow: 0 12px 24px rgba(86, 109, 241, 0.18), inset 0 1px 0 rgba(255,255,255,0.36);",
            edge: "background: linear-gradient(90deg, rgba(86, 109, 241, 0.00) 0%, rgba(86, 109, 241, 0.30) 45%, rgba(86, 109, 241, 0.00) 100%);",
            sheen: "background: linear-gradient(104deg, rgba(255,255,255,0.00) 22%, rgba(255,255,255,0.34) 48%, rgba(255,255,255,0.00) 72%);",
        },
        Tone::Success => ToneStyle {
            color: "rgba(18, 145, 90, 1)",
            card: "border: 1px solid rgba(35, 181, 118, 0.46); background: linear-gradient(180deg, rgba(108, 231, 170, 0.18) 0%, rgba(108, 231, 170, 0.09) 100%); box-shadow: 0 12px 24px rgba(34, 166, 111, 0.17), inset 0 1px 0 rgba(255,255,255,0.36);",
            edge: "background: linear-gradient(90deg, rgba(34, 166, 111, 0.00) 0%, rgba(34, 166, 111, 0.28) 45%, rgba(34, 166, 111, 0.00) 100%);",
            sheen: "background: linear-gradient(104deg, rgba(255,255,255,0.00) 22%, rgba(255,255,255,0.30) 48%, rgba(255,255,255,0.00) 72%);",
        },
        Tone::Problem => ToneStyle {
            color: "rgba(205, 42, 78, 1)",
            card: "border: 1px solid rgba(233, 78, 115, 0.50); background: linear-gradient(180deg, rgba(255, 133, 160, 0.20) 0%, rgba(255, 133, 160, 0.10) 100%); box-shadow: 0 12px 24px rgba(225, 51, 92, 0.20), inset 0 1px 0 rgba(255,255,255,0.32);",
            edge: "background: linear-gradient(90deg, rgba(225, 51, 92, 0.00) 0%, rgba(225, 51, 92, 0.30) 45%, rgba(225, 51, 92, 0.00) 100%);",
            sheen: "background: linear-gradient(104deg, rgba(255,255,255,0.00) 20%, rgba(255,255,255,0.32) 46%, rgba(255,255,255,0.00) 72%);",
        },
    }
}

#[derive(Clone, PartialEq)]
struct Toast {
    id: usize,
    message: String,
    tone: Tone,
}

const SHOWN_FOR: Duration = Duration::from_millis(2800);

static TOASTS: GlobalSignal<Vec<Toast>> = Signal::global(Vec::new);
static NEXT_ID: GlobalSignal<usize> = Signal::global(|| 0);

/// Show a short message for a moment.
pub fn notify(tone: Tone, message: impl Into<String>) {
    let id = *NEXT_ID.peek();
    *NEXT_ID.write() = id + 1;
    TOASTS.write().push(Toast { id, message: message.into(), tone });
    spawn_forever(async move {
        sleep(SHOWN_FOR).await;
        TOASTS.write().retain(|toast| toast.id != id);
    });
}

/// The place where messages appear. Only the newest one is visible.
#[component]
pub fn Toasts() -> Element {
    // The last message stays until it has faded out.
    let mut leaving = use_signal(|| None::<Toast>);
    let current = TOASTS.read().last().cloned();
    use_effect(move || {
        if let Some(toast) = TOASTS.read().last() {
            leaving.set(Some(toast.clone()));
        }
    });
    let is_leaving = current.is_none();
    rsx! {
        div {
            role: "region",
            "aria-label": "Notifications",
            "aria-live": "polite",
            "aria-atomic": "true",
            "data-testid": "toast-container",
            class: "qf-notify-host fixed z-[120] pointer-events-none",
            style: "left:50%;top:42px;transform:translate(-50%,0);",
            if let Some(Toast { id, message, tone }) = current.or_else(&*leaving) {
                div {
                    class: if is_leaving { "qf-toast-leave" } else { "qf-toast-enter" },
                    onanimationend: move |event| {
                        if is_leaving && event.animation_name() == "qf-fade-out" {
                            leaving.set(None);
                        }
                    },
                    div {
                        "data-testid": "toast",
                        class: "qf-notify-card qf-toast-card relative isolate overflow-hidden inline-flex items-center h-[32px] min-h-[32px] rounded-[11px] px-3.5 dashboard-heading-sans",
                        style: style(tone).card,
                        span {
                            "aria-hidden": "true",
                            class: "pointer-events-none absolute inset-x-[9px] top-0 h-px",
                            style: style(tone).edge,
                        }
                        // Every new message gets its own sweep of light.
                        for id in [id] {
                            span {
                                key: "{id}",
                                "aria-hidden": "true",
                                class: "pointer-events-none absolute inset-0 qf-toast-sheen",
                                style: style(tone).sheen,
                            }
                        }
                        span {
                            "data-testid": "toast-message",
                            class: "qf-notify-text relative z-[1] whitespace-nowrap text-[11px] font-semibold tracking-[-0.01em] leading-none",
                            style: "--qf-notify-color: {style(tone).color}; color: {style(tone).color};",
                            "{message}"
                        }
                    }
                }
            }
        }
    }
}
