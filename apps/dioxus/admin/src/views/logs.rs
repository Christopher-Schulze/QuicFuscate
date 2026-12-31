use super::ViewHeader;
use crate::api::{self, ApiError};
use crate::panels::CopyLabel;
use crate::sidebar::PILL_STYLE;
use crate::state::{
    leave_unsaved, read_status, report, report_failed, update, use_polling, OpenDialog, DIALOG,
    REFRESH, UNSAVED,
};
use dioxus::prelude::*;
use dioxus::web::WebEventExt;
use qf_ui_contracts::admin::{LogLine, LogMode, LogSettings, Logs};
use qf_ui_contracts::log::LogLevel;
use qf_ui_shared::browser::{copy_text, sleep};
use qf_ui_shared::{notify, Button, ButtonKind, Icon, IconShape, Tone};
use std::collections::VecDeque;
use std::time::Duration;

const MODES_PATH: &str = "/api/config/logging";
const SCOPE: &str = "logging";
const MAX_LINES: usize = 500;
const COPIED_FOR: Duration = Duration::from_millis(1100);

struct ModeText {
    name: &'static str,
    description: &'static str,
    icon: IconShape,
    color: &'static str,
}

const MODES: [LogMode; 4] = [LogMode::Verbose, LogMode::Normal, LogMode::Minimal, LogMode::NoLog];

const fn mode_text(mode: LogMode) -> ModeText {
    match mode {
        LogMode::Verbose => ModeText { name: "Verbose", description: "Full debug logging with all metadata. Best for development and troubleshooting.", icon: IconShape::Eye, color: "text-amber-600" },
        LogMode::Normal => ModeText { name: "Normal", description: "Info-level logging. Standard operation mode with reasonable detail.", icon: IconShape::Eye, color: "text-text-secondary" },
        LogMode::Minimal => ModeText { name: "Minimal", description: "Warnings and errors only. Client metadata [IPs, session IDs] stripped from entries.", icon: IconShape::EyeOff, color: "text-text-tertiary" },
        LogMode::NoLog => ModeText { name: "No-Log", description: "Strict zero-log privacy mode.", icon: IconShape::ShieldCheck, color: "text-emerald-600" },
    }
}

/// What the mode without a log means.
const NO_LOG_FEATURES: [(&str, &str); 4] = [
    ("In-Memory Buffer", "Server log buffer is a capped ring in RAM. No log files are written by the app."),
    ("Logs Endpoint Empty", "Admin logs API returns an empty result and resets the cursor."),
    ("Buffer Cleared", "Switching to No-Log clears the in-memory ring buffer immediately."),
    ("App Logging Disabled", "Application logging is set to Off [best-effort]. It does not guarantee OS-level suppression."),
];

fn clock(line: &LogLine) -> String {
    if !line.timestamp_valid || line.ts == 0 {
        return "Time unavailable".to_owned();
    }
    let date = js_sys::Date::new(&(line.ts as f64).into());
    format!("{:02}:{:02}:{:02}", date.get_hours(), date.get_minutes(), date.get_seconds())
}

fn as_text(lines: &VecDeque<LogLine>) -> String {
    let time = |line: &LogLine| {
        let is_valid = line.timestamp_valid && line.ts > 0;
        if is_valid {
            String::from(js_sys::Date::new(&(line.ts as f64).into()).to_iso_string())
        } else {
            "Time unavailable".to_owned()
        }
    };
    let text = |line: &LogLine| {
        format!("[{}] [{}] {}", time(line), line.level.name().to_uppercase(), line.msg)
    };
    lines.iter().map(text).collect::<Vec<_>>().join("\n")
}

/// Set the mode and make sure that the server has it.
async fn save(mode: LogMode) -> Result<(), ApiError> {
    let attempt = || async {
        api::act(MODES_PATH, &LogSettings { mode }).await?;
        let saved = api::get::<LogSettings>(MODES_PATH).await?;
        if saved.mode == mode {
            Ok(())
        } else {
            Err(ApiError { status: None, reason: "The server has another mode.".to_owned() })
        }
    };
    match attempt().await {
        Err(error) if error.is_temporary() => attempt().await,
        result => result,
    }
}

#[component]
pub fn LogsView() -> Element {
    let mut saved_mode = use_signal(LogMode::default);
    let mut mode = use_signal(LogMode::default);
    let mut lines = use_signal(VecDeque::<LogLine>::new);
    let mut cursor = use_signal(|| 0_u64);
    let mut is_loaded = use_signal(|| false);
    let mut is_online = use_signal(|| false);
    let mut is_saving = use_signal(|| false);
    let is_changed = mode() != saved_mode();
    use_effect(move || update(&UNSAVED, (mode() != saved_mode()).then_some(SCOPE)));
    use_drop(|| update(&UNSAVED, None));

    let read_lines = move || async move {
        if *mode.peek() == LogMode::NoLog {
            lines.write().clear();
            cursor.set(0);
            is_loaded.set(true);
            return;
        }
        let asked = *cursor.peek();
        match api::get::<Logs>(&format!("/api/logs?cursor={asked}")).await {
            // Somebody emptied the list meanwhile.
            Ok(_) if *cursor.peek() != asked => {}
            Ok(answer) => {
                if !answer.lines.is_empty() {
                    let mut lines = lines.write();
                    if asked == 0 {
                        lines.clear();
                    }
                    lines.extend(answer.lines);
                    let surplus = lines.len().saturating_sub(MAX_LINES);
                    lines.drain(..surplus);
                }
                cursor.set(answer.cursor);
            }
            Err(error) => report(&error),
        }
        is_loaded.set(true);
    };
    use_resource(move || async move {
        let _ = REFRESH();
        match api::get::<LogSettings>(MODES_PATH).await {
            Ok(settings) => {
                // A choice that was made meanwhile stays.
                if *mode.peek() == *saved_mode.peek() {
                    mode.set(settings.mode);
                }
                saved_mode.set(settings.mode);
            }
            Err(error) => report(&error),
        }
    });
    use_polling(Duration::from_millis(1200), read_lines);
    use_polling(Duration::from_millis(5000), move || async move {
        let answer = read_status().await;
        if let Err(error) = &answer {
            report(error);
        }
        is_online.set(answer.is_ok());
    });
    let save = move |_| async move {
        is_saving.set(true);
        let new = *mode.peek();
        match save(new).await {
            Ok(()) => {
                saved_mode.set(new);
                notify(Tone::Success, "Changes saved");
                cursor.set(0);
                read_lines().await;
            }
            Err(error) => {
                if error.is_sign_in() {
                    report_failed(&error, "")
                } else {
                    notify(Tone::Problem, "Failed to save logging mode")
                }
            }
        }
        is_saving.set(false);
    };
    let clear = use_callback(move |()| {
        let before = lines.peek().clone();
        lines.write().clear();
        spawn(async move {
            match api::act("/api/logs/clear", &api::nothing()).await {
                Ok(()) => {
                    cursor.set(0);
                    read_lines().await;
                }
                Err(error) => {
                    lines.set(before);
                    report_failed(&error, "Logs could not be cleared");
                }
            }
        });
    });
    rsx! {
        div { class: "flex flex-1 min-h-0 overflow-hidden dashboard-heading-sans",
            div { class: "w-full h-full min-h-0 px-6 pt-6 pb-0 flex flex-col gap-5",
                ViewHeader { title: "Logs", is_online: is_online(),
                    Button { kind: ButtonKind::Primary, busy: is_saving(), disabled: is_saving() || !is_changed, onclick: save, "Save" }
                    Button {
                        onclick: move |_| {
                            leave_unsaved("Refresh and discard them?", "Discard", Callback::new(move |()| {
                                notify(Tone::Info, "Refreshed");
                                mode.set(saved_mode());
                                cursor.set(0);
                                *REFRESH.write() += 1;
                            }));
                        },
                        "Refresh"
                    }
                }
                ModeChoice { mode }
                for is_silent in [mode() == LogMode::NoLog] {
                    div { key: "{is_silent}", class: if is_silent { "panel-enter space-y-5" } else { "panel-enter flex flex-col flex-1 min-h-0" },
                        if is_silent {
                            NoLogExplanation {}
                        } else {
                            LiveOutput { lines, is_loaded: is_loaded(), is_minimal: mode() == LogMode::Minimal, onclear: move |()| *DIALOG.write() = Some(OpenDialog::ClearLogs(clear)) }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn ModeChoice(mode: Signal<LogMode>) -> Element {
    let index = MODES.iter().position(|each| *each == mode()).unwrap_or(0);
    const ENTRY: &str = "relative w-full flex items-center gap-3 px-4 py-3 rounded-lg text-left cursor-pointer border select-none";
    rsx! {
        section { class: "rounded-xl glass",
            div { class: "pane-header border-b border-edge",
                div { class: "text-[11px] text-black font-semibold dashboard-heading-sans", "Logging Mode" }
            }
            div { class: "pane-body pane-first-item-offset",
                div { role: "radiogroup", "aria-label": "Logging mode selection", class: "relative",
                    // All entries are equally high.
                    div {
                        "aria-hidden": "true",
                        class: "absolute left-0 right-0 top-0 h-1/4 rounded-lg pointer-events-none z-0",
                        style: "transition: transform 340ms cubic-bezier(0.22, 1.36, 0.38, 1); will-change: top, opacity; {PILL_STYLE} transform: translateY({index * 100}%)",
                    }
                    for each in MODES {
                        ModeEntry { key: "{mode_text(each).name}", mode: each, is_selected: each == mode(), entry: ENTRY, onselect: move |()| mode.set(each) }
                    }
                }
            }
        }
    }
}

#[component]
fn ModeEntry(
    mode: LogMode,
    is_selected: bool,
    entry: &'static str,
    onselect: EventHandler,
) -> Element {
    let text = mode_text(mode);
    let icon_color = if is_selected { text.color } else { "text-text-ghost" };
    rsx! {
        button {
            r#type: "button",
            role: "radio",
            "aria-checked": "{is_selected}",
            "aria-label": text.name,
            "data-testid": "log-mode-{text.name.to_lowercase()}",
            class: "block w-full cursor-pointer text-left",
            onfocus: move |_| onselect.call(()),
            onclick: move |_| onselect.call(()),
            div { class: "{entry} border-transparent",
                span { class: "relative z-10 h-4 w-4 shrink-0 {icon_color}", Icon { shape: text.icon, class: "h-4 w-4" } }
                div { class: "relative z-10 flex-1 min-w-0",
                    div {
                        class: "text-[12px] font-medium dashboard-heading-sans",
                        class: if is_selected { "text-text-primary" } else { "text-text-secondary" },
                        "{text.name}"
                    }
                    div { class: "text-[10px] text-text-tertiary leading-snug", "{text.description}" }
                }
            }
        }
    }
}

#[component]
fn NoLogExplanation() -> Element {
    rsx! {
        section { class: "rounded-xl glass",
            div { class: "px-5 pt-4 pb-4 flex items-start gap-3.5",
                div { class: "mt-0.5 p-2 rounded-lg bg-emerald-500/10 shrink-0",
                    Icon { shape: IconShape::Shield, class: "h-5 w-5 text-emerald-600" }
                }
                div { class: "flex-1 min-w-0 space-y-3",
                    div { class: "text-[13px] font-semibold text-text-primary", "Zero-Log Privacy Mode" }
                    div { class: "text-[11px] text-text-secondary leading-relaxed",
                        "When enabled, the admin logs endpoint is disabled and the in-memory log buffer is cleared. The server also sets application logging to Off. This is best-effort and does not guarantee suppression of OS-level logging outside the application."
                    }
                    div { class: "grid grid-cols-2 gap-x-5 gap-y-2.5",
                        for (name, text) in NO_LOG_FEATURES {
                            div { key: "{name}", class: "flex items-start gap-2",
                                Icon { shape: IconShape::ShieldCheck, class: "h-3 w-3 text-emerald-500 mt-0.5 shrink-0", stroke_width: 2.5 }
                                div {
                                    div { class: "text-[11px] font-medium text-text-primary", "{name}" }
                                    div { class: "text-[10px] text-text-tertiary leading-snug", "{text}" }
                                }
                            }
                        }
                    }
                }
            }
            div { class: "px-5 py-3 border-t border-edge/70 flex items-start gap-2",
                Icon { shape: IconShape::TriangleAlert, class: "h-3 w-3 text-amber-500 shrink-0 mt-[2px]", stroke_width: 2.5 }
                div { class: "text-[11px] text-text-tertiary leading-relaxed",
                    "No-Log mode disables all diagnostic output. Server issues will not produce visible logs. Use only when privacy is the absolute priority."
                }
            }
        }
        section { class: "rounded-xl glass",
            div { class: "pane-body pt-4 text-center",
                div { class: "text-[11px] text-text-tertiary dashboard-heading-sans",
                    "Log output is disabled in No-Log mode. Switch to Normal or Verbose to view server logs."
                }
            }
        }
    }
}

#[component]
fn LiveOutput(
    lines: ReadSignal<VecDeque<LogLine>>,
    is_loaded: bool,
    is_minimal: bool,
    onclear: EventHandler,
) -> Element {
    let mut is_copied = use_signal(|| false);
    let mut is_rotating = use_signal(|| false);
    let mut end = use_signal(|| None::<web_sys::Element>);
    let count = lines.read().len();
    // The newest line stays in sight.
    use_effect(move || {
        let _ = lines.read().back();
        if let Some(end) = &*end.read() {
            end.scroll_into_view();
        }
    });
    rsx! {
        section { class: "rounded-xl glass flex flex-col flex-1 min-h-0",
            div { class: "pane-header border-b border-edge flex items-center justify-between",
                div { class: "text-[11px] text-black font-semibold dashboard-heading-sans", "Live Output" }
                div { class: "flex items-center gap-3",
                    div { class: "text-[10px] text-text-ghost dashboard-heading-sans", if count == 1 { "1 entry" } else { "{count} entries" } }
                    Button {
                        disabled: count == 0,
                        onclick: move |_| async move {
                            is_copied.set(copy_text(&as_text(&lines.peek())).await);
                            sleep(COPIED_FOR).await;
                            is_copied.set(false);
                        },
                        CopyLabel { text: "Copy", is_copied: is_copied() }
                    }
                    Button {
                        kind: ButtonKind::Light,
                        title: "Rotate log file",
                        busy: is_rotating(),
                        onclick: move |_| async move {
                            is_rotating.set(true);
                            match api::act("/api/logs/rotate", &api::nothing()).await {
                                Ok(()) => notify(Tone::Success, "Log rotation triggered"),
                                Err(error) => report_failed(&error, "Log could not be rotated"),
                            }
                            is_rotating.set(false);
                        },
                        if !is_rotating() {
                            Icon { shape: IconShape::RotateCw, class: "h-3 w-3", stroke_width: 2.5 }
                        }
                        "Rotate"
                    }
                    Button { kind: ButtonKind::Light, disabled: count == 0, onclick: move |_| onclear.call(()), "Clear" }
                }
            }
            div { class: "pane-body pane-first-item-offset flex-1 min-h-0",
                div { class: "rounded-xl glass-pane-pill px-3 py-2 h-full min-h-0", style: "will-change: transform, opacity",
                    div { class: "h-full min-h-0 overflow-y-auto",
                        if count == 0 && !is_loaded {
                            div { class: "px-2 py-2 space-y-2",
                                for index in 0..8 {
                                    div { key: "{index}", role: "status", "aria-label": "Loading", class: "animate-pulse rounded-md bg-surface-3 w-full h-[14px]" }
                                }
                            }
                        } else if count == 0 {
                            div { class: "text-[12px] text-text-tertiary py-8 text-center dashboard-heading-sans",
                                if is_minimal { "Only warnings and errors will appear here." } else { "Waiting for log entries..." }
                            }
                        } else {
                            for (index, line) in lines.read().iter().enumerate() {
                                LogRow { key: "{line.ts}-{index}", line: line.clone() }
                            }
                            div { onmounted: move |event| end.set(event.data().try_as_web_event()) }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn LogRow(line: LogLine) -> Element {
    let (row, level) = match line.level {
        LogLevel::Error => ("bg-negative-muted/30", "text-negative"),
        LogLevel::Warn => ("bg-warning-muted/30", "text-warning"),
        LogLevel::Debug => ("", "text-text-ghost"),
        LogLevel::Info | LogLevel::Trace => ("", "text-text-tertiary"),
    };
    rsx! {
        div { class: "flex items-start gap-3 px-2 py-[3px] rounded text-[11px] {row}",
            span { class: "text-text-ghost/60 shrink-0 tabular-nums w-[64px] dashboard-heading-sans", "{clock(&line)}" }
            span { class: "w-[40px] text-center text-[9px] font-medium py-0.5 rounded shrink-0 dashboard-heading-sans {level}", "{line.level.name()}" }
            span { class: "text-text-secondary flex-1 break-words dashboard-heading-sans", "{line.msg}" }
        }
    }
}
