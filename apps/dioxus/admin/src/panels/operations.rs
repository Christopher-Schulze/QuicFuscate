use super::Panel;
use crate::api;
use crate::state::{ask, report, report_failed, use_polling};
use dioxus::prelude::*;
use qf_ui_contracts::admin::{DrainStatus, ServiceState};
use qf_ui_shared::{format, notify, Button, ButtonKind, Icon, IconShape, Tone};
use std::time::Duration;

/// Something the whole server can be told to do.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Reload,
    Drain,
    Shutdown,
}

impl Operation {
    const fn path(self) -> &'static str {
        match self {
            Self::Reload => "/api/reload",
            Self::Drain => "/api/drain",
            Self::Shutdown => "/api/shutdown",
        }
    }

    /// What is said when it worked, when the server cannot do it, and when it did not work.
    const fn results(self) -> [&'static str; 3] {
        match self {
            Self::Reload => [
                "Server reloaded",
                "Reload is not enabled on this server",
                "Server could not be reloaded",
            ],
            Self::Drain => [
                "Drain scheduled",
                "Drain is not enabled on this server",
                "Drain could not be scheduled",
            ],
            Self::Shutdown => [
                "Shutdown scheduled",
                "Shutdown is not enabled on this server",
                "Shutdown could not be scheduled",
            ],
        }
    }
}

#[component]
pub fn OperationsPanel() -> Element {
    let mut drain = use_signal(|| None::<DrainStatus>);
    let mut running = use_signal(|| None::<Operation>);
    let read = move || async move {
        match api::get::<DrainStatus>("/api/drain/status").await {
            Ok(status) => drain.set(Some(status)),
            Err(error) if error.is_missing() => drain.set(None),
            Err(error) => report(&error),
        }
    };
    use_polling(Duration::from_millis(5000), read);
    let run = use_callback(move |operation: Operation| {
        if running.peek().is_some() {
            return;
        }
        running.set(Some(operation));
        spawn(async move {
            let [done, missing, failed] = operation.results();
            match api::act(operation.path(), &api::nothing()).await {
                Ok(()) => notify(Tone::Success, done),
                Err(error) if error.is_missing() => notify(Tone::Problem, missing),
                Err(error) => report_failed(&error, failed),
            }
            running.set(None);
            read().await;
        });
    });
    let is_draining =
        drain.read().as_ref().is_some_and(|drain| drain.state == ServiceState::Draining);
    let is_busy = |operation| running() == Some(operation);
    const ICON: &str = "h-3 w-3";
    let light = if is_draining {
        "h-3.5 w-3.5 shrink-0 text-amber-500"
    } else {
        "h-3.5 w-3.5 shrink-0 text-emerald-500"
    };
    rsx! {
        Panel { title: "Server Operations",
            div { class: "pane-body pane-first-item-offset space-y-3",
                if let Some(drain) = drain() {
                    div { class: "flex items-center gap-2 text-[11px] qf-enter-fade",
                        Icon {
                            shape: IconShape::Activity,
                            class: light,
                        }
                        span { class: "text-black/70 dashboard-heading-sans",
                            if is_draining {
                                "Draining {format::short_duration(drain.drain_elapsed_ms / 1000)} · {drain.active_connections} active"
                            } else {
                                "Running · {drain.active_connections} active"
                            }
                        }
                    }
                }
                div { class: "inline-flex items-center gap-2 whitespace-nowrap",
                    Button { kind: ButtonKind::Light, busy: is_busy(Operation::Reload), onclick: move |_| run.call(Operation::Reload),
                        if !is_busy(Operation::Reload) {
                            Icon { shape: IconShape::RefreshCw, class: ICON, stroke_width: 2.5 }
                        }
                        "Reload"
                    }
                    Button {
                        kind: ButtonKind::Light,
                        busy: is_busy(Operation::Drain),
                        disabled: is_draining || is_busy(Operation::Drain),
                        onclick: move |_| {
                            ask(
                                "Drain Server",
                                "Stop accepting new connections and let existing sessions finish. The server will reject new clients until it is restarted.",
                                "Drain",
                                Callback::new(move |()| run.call(Operation::Drain)),
                            );
                        },
                        if !is_busy(Operation::Drain) {
                            Icon { shape: IconShape::Activity, class: ICON, stroke_width: 2.5 }
                        }
                        if is_draining { "Draining" } else { "Drain" }
                    }
                    Button {
                        kind: ButtonKind::Danger,
                        busy: is_busy(Operation::Shutdown),
                        onclick: move |_| {
                            ask(
                                "Shutdown Server",
                                "Schedule a full server shutdown. All connections will be terminated and the server process will exit.",
                                "Shutdown",
                                Callback::new(move |()| run.call(Operation::Shutdown)),
                            );
                        },
                        if !is_busy(Operation::Shutdown) {
                            Icon { shape: IconShape::Power, class: ICON, stroke_width: 2.5 }
                        }
                        "Shutdown"
                    }
                }
            }
        }
    }
}
