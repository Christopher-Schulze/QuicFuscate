//! What happens after an error nobody expected.
use crate::browser::{listen, window};
use crate::{Button, ButtonKind};
use dioxus::prelude::*;
use js_sys::{Error, Reflect};
use serde_json::json;
use wasm_bindgen::JsCast;
use web_sys::{Request, RequestInit, Url};

/// A panic ends the program. Its message waits here for the restarted one.
const LAST_PANIC: &str = "qf-last-panic";
/// Harmless messages that some browsers report as errors.
const IGNORED: [&str; 2] = ["ResizeObserver loop", "Script error."];

static FATAL: GlobalSignal<Option<String>> = Signal::global(|| None);

/// Where errors are sent to. Only set in builds that were made with an address.
#[derive(Clone)]
pub struct Reporting {
    pub sentry_dsn: Option<&'static str>,
    pub environment: &'static str,
}

/// Watch for errors. Belongs to the start of the program.
pub fn watch_errors(reporting: Reporting) {
    let Some(window) = window() else { return };
    if let Some(storage) = window.session_storage().ok().flatten() {
        if let Some(message) = storage.get_item(LAST_PANIC).ok().flatten() {
            let _ = storage.remove_item(LAST_PANIC);
            *FATAL.write() = Some(message);
        }
    }
    std::panic::set_hook(Box::new({
        let reporting = reporting.clone();
        move |panic| {
            let message = panic.to_string();
            report(&reporting, &message, "panic");
            let Some(window) = web_sys::window() else { return };
            if let Some(storage) = window.session_storage().ok().flatten() {
                let _ = storage.set_item(LAST_PANIC, &message);
            }
            let _ = window.location().reload();
        }
    }));
    for (event, field) in [("error", "error"), ("unhandledrejection", "reason")] {
        let reporting = reporting.clone();
        listen(&window, event, move |event: web_sys::Event| {
            let cause = Reflect::get(&event, &field.into()).unwrap_or_default();
            let Some(error) = cause.dyn_ref::<Error>() else { return };
            let message = String::from(error.message());
            report(&reporting, &message, field);
            if !IGNORED.iter().any(|ignored| message.contains(ignored)) {
                *FATAL.write() = Some(message);
            }
        });
    }
}

/// Send one error. It never waits for an answer and never fails itself.
fn report(reporting: &Reporting, message: &str, source: &str) {
    let Some(address) = reporting.sentry_dsn.and_then(store_address) else { return };
    let Some(window) = web_sys::window() else { return };
    let id =
        window.crypto().map(|crypto| crypto.random_uuid().replace('-', "")).unwrap_or_default();
    let body = json!({
        "event_id": id,
        "timestamp": js_sys::Date::now() / 1000.0,
        "platform": "javascript",
        "environment": reporting.environment,
        "exception": { "values": [{ "type": "Error", "value": message }] },
        "tags": { "source": source },
    });
    let options = RequestInit::new();
    options.set_method("POST");
    options.set_body(&body.to_string().into());
    if let Ok(request) = Request::new_with_str_and_init(&address, &options) {
        let _ = request.headers().set("content-type", "application/json");
        let _ = window.fetch_with_request(&request);
    }
}

fn store_address(dsn: &str) -> Option<String> {
    let url = Url::new(dsn.trim()).ok()?;
    let (key, project) = (url.username(), url.pathname().trim_matches('/').to_owned());
    let is_valid = url.protocol() == "https:"
        && !key.is_empty()
        && key.chars().all(|letter| letter.is_ascii_alphanumeric() || "._-".contains(letter))
        && !project.is_empty()
        && project.bytes().all(|digit| digit.is_ascii_digit());
    is_valid.then(|| format!("https://{}/api/{project}/store/?sentry_key={key}", url.host()))
}

/// Shows `children`, or the last error in their place.
#[component]
pub fn ErrorBoundary(
    title: &'static str,
    body: &'static str,
    restart: &'static str,
    onretry: EventHandler,
    children: Element,
) -> Element {
    let Some(error) = FATAL() else { return children };
    rsx! {
        div { class: "flex h-full min-h-[300px] flex-col items-center justify-center gap-4 p-8",
            div { class: "flex h-16 w-16 items-center justify-center rounded-2xl border border-negative/20 bg-negative-muted",
                svg {
                    class: "h-8 w-8 text-negative",
                    fill: "none",
                    view_box: "0 0 24 24",
                    stroke: "currentColor",
                    stroke_width: "1.5",
                    "aria-hidden": "true",
                    path {
                        stroke_linecap: "round",
                        stroke_linejoin: "round",
                        d: "M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126zM12 15.75h.007v.008H12v-.008z",
                    }
                }
            }
            div { class: "space-y-2 text-center",
                h2 { class: "text-[14px] font-semibold text-text-primary", "{title}" }
                p { class: "max-w-[320px] text-[12px] text-text-secondary", "{body}" }
                p { class: "max-w-[400px] break-words font-mono text-[11px] text-text-ghost", "{error}" }
            }
            div { class: "flex items-center gap-3",
                Button {
                    onclick: move |_| {
                        *FATAL.write() = None;
                        onretry.call(());
                    },
                    "Try Again"
                }
                Button {
                    kind: ButtonKind::Primary,
                    onclick: |_| {
                        if let Some(window) = window() {
                            let _ = window.location().reload();
                        }
                    },
                    "{restart}"
                }
            }
        }
    }
}
