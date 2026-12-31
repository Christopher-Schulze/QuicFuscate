use crate::state::{LogEntry, OpenDialog, DIALOG, LOGS};
use dioxus::prelude::*;
use dioxus::web::WebEventExt;
use qf_ui_contracts::desktop::LogLevel;
use qf_ui_shared::browser::{copy_text, sleep};
use qf_ui_shared::{Button, ButtonKind, Icon, IconShape};
use std::time::Duration;

const COPIED_FOR: Duration = Duration::from_millis(1100);

/// Colors of the level badge, the message and the row.
const fn colors(level: LogLevel) -> (&'static str, &'static str, &'static str) {
    match level {
        LogLevel::Error => {
            ("bg-negative-muted text-negative", "text-negative", "bg-negative/[0.03]")
        }
        LogLevel::Warn => ("bg-warning-muted text-warning", "text-warning", "bg-warning/[0.02]"),
        LogLevel::Info | LogLevel::Debug | LogLevel::Trace => {
            ("bg-surface-3 border border-edge text-text-secondary", "text-text-secondary", "")
        }
    }
}

fn as_text() -> String {
    let line = |entry: &LogEntry| {
        format!("[{}] [{}] {}", entry.time, entry.level.name().to_uppercase(), entry.message)
    };
    LOGS.peek().iter().map(line).collect::<Vec<_>>().join("\n")
}

#[component]
pub fn LogsView() -> Element {
    let mut is_copied = use_signal(|| false);
    let mut list = use_signal(|| None::<web_sys::Element>);
    let count = LOGS.read().len();
    // The newest line stays in sight.
    use_effect(move || {
        let _ = LOGS.read().back();
        if let Some(list) = &*list.read() {
            list.set_scroll_top(list.scroll_height());
        }
    });
    rsx! {
        div { class: "flex-1 h-full min-h-0 overflow-hidden",
            div { class: "h-[calc(100%-13px)] w-full px-6 pt-5 pb-0 flex flex-col self-start",
                div { class: "flex items-center justify-between",
                    div { class: "text-[14px] font-bold text-text-primary", "Logs" }
                }
                section { class: "mt-3 rounded-xl glass flex flex-col flex-1 min-h-0",
                    div { class: "pane-header border-b border-edge flex items-center justify-between",
                        div { class: "text-[11px] font-semibold text-black dashboard-heading-sans", "Live Output" }
                        div { class: "flex items-center gap-3",
                            div { class: "text-[10px] text-text-ghost dashboard-heading-sans",
                                if count == 1 { "1 entry" } else { "{count} entries" }
                            }
                            Button {
                                title: "Copy all logs",
                                disabled: count == 0,
                                onclick: move |_| async move {
                                    is_copied.set(copy_text(&as_text()).await);
                                    sleep(COPIED_FOR).await;
                                    is_copied.set(false);
                                },
                                // The hidden word keeps the width.
                                span { class: "inline-grid [&>*]:[grid-area:1/1]",
                                    for is_copied in [is_copied()] {
                                        span { key: "{is_copied}", class: "inline-flex items-center justify-center qf-enter-lift",
                                            if is_copied {
                                                Icon { shape: IconShape::Check, class: "h-3.5 w-3.5" }
                                            } else {
                                                "Copy"
                                            }
                                        }
                                    }
                                    span { "aria-hidden": "true", class: "invisible", "Copy" }
                                }
                            }
                            Button { kind: ButtonKind::Light, disabled: count == 0, onclick: |_| *DIALOG.write() = Some(OpenDialog::ClearLogs), "Clear" }
                        }
                    }
                    div { class: "pane-body pane-first-item-offset flex-1 min-h-0",
                        div { class: "rounded-xl glass-pane-pill px-3 py-2 h-full min-h-0", style: "will-change: transform, opacity",
                            div {
                                class: "h-full min-h-0 overflow-y-auto",
                                onmounted: move |event| list.set(event.data().try_as_web_event()),
                                if count == 0 {
                                    WaitingForOutput {}
                                } else {
                                    div { class: "py-0.5",
                                        for entry in LOGS.read().iter() {
                                            LogRow { key: "{entry.id}", entry: entry.clone() }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn LogRow(entry: LogEntry) -> Element {
    let (badge, message, row) = colors(entry.level);
    rsx! {
        div { class: "flex items-start gap-3 px-2 py-[3px] rounded text-[11px] qf-enter-fade {row}",
            span { class: "text-text-ghost/60 shrink-0 tabular-nums w-[64px] dashboard-heading-sans", "{entry.time}" }
            span { class: "w-[40px] text-center text-[9px] font-medium py-0.5 rounded shrink-0 dashboard-heading-sans {badge}", "{entry.level.name()}" }
            span { class: "leading-relaxed break-all select-text dashboard-heading-sans {message}", "{entry.message}" }
        }
    }
}

#[component]
fn WaitingForOutput() -> Element {
    rsx! {
        div { class: "flex flex-col gap-4 p-3",
            div { class: "text-center space-y-1 mb-2",
                p { class: "text-[12px] font-medium text-text-secondary dashboard-heading-sans", "Waiting for engine output..." }
                p { class: "text-[11px] text-text-ghost dashboard-heading-sans", "Connect a tunnel to see logs" }
            }
            div { class: "space-y-2.5",
                for width in ["w-full", "w-[90%]", "w-[75%]", "w-[85%]"] {
                    div { role: "status", "aria-label": "Loading", class: "animate-pulse rounded-md bg-surface-3 h-3 {width}" }
                }
            }
        }
    }
}
