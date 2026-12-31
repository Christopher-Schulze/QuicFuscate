//! The desktop interface, running in the web view of the Tauri host.
mod banner;
mod countries;
mod dialogs;
mod endpoint;
mod engine;
mod host;
mod policy;
mod shortcuts;
mod sidebar;
mod state;
mod storage;
mod tunnel;
mod views;

use banner::Banner;
use dialogs::Dialogs;
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use qf_ui_shared::browser::document;
use qf_ui_shared::{watch_errors, ErrorBoundary, Reporting, SelectLayer, Toasts};
use sidebar::Sidebar;
use state::{Storage, ERROR, STORAGE};
use views::Views;

pub const LOGO: &str = "/logo.png";

fn main() {
    dioxus::web::launch::launch_cfg(App, dioxus::web::Config::new().rootname("root"));
}

#[component]
fn App() -> Element {
    use_hook(|| {
        watch_errors(Reporting {
            sentry_dsn: option_env!("PUBLIC_SENTRY_DSN"),
            environment: "desktop",
        });
        storage::start();
        engine::start();
        shortcuts::start();
    });
    storage::use_autosave();
    engine::use_policies();
    // The page stays invisible until there is something to show.
    use_effect(|| {
        if let Some(body) = document().and_then(|document| document.body()) {
            let _ = body.style().set_property("visibility", "visible");
        }
    });
    rsx! {
        div {
            id: "qf-app-stage",
            "data-hydrated": "true",
            class: "desktop-stage flex flex-col h-full w-full bg-transparent overflow-hidden text-text-primary select-none",
            Toasts {}
            div { class: "flex flex-1 min-h-0",
                Sidebar {}
                main { class: "flex-1 flex flex-col min-h-0 bg-transparent",
                    Problems {}
                    div { class: "flex flex-col flex-1 min-h-0 content-typography",
                        ErrorBoundary {
                            title: "Something went wrong",
                            body: "An unexpected desktop UI error occurred. Retry the view or restart the app.",
                            restart: "Restart App",
                            onretry: |()| *ERROR.write() = None,
                            Views {}
                        }
                    }
                }
            }
            Dialogs {}
        }
        SelectLayer {}
    }
}

/// Problems of the connection and of the saved state.
#[component]
fn Problems() -> Element {
    rsx! {
        if let Some(message) = ERROR() {
            Banner { message, ondismiss: |()| *ERROR.write() = None }
        }
        match STORAGE() {
            Storage::LoadFailed(reason) => rsx! {
                Banner {
                    message: "Stored desktop state could not be loaded: {reason}. Retry loading or explicitly replace it with the current state.",
                    actions: vec![
                        ("Retry Load", EventHandler::new(|()| { spawn_forever(storage::load()); })),
                        ("Use Current State", EventHandler::new(|()| { spawn_forever(storage::replace_with_current()); })),
                    ],
                }
            },
            Storage::SaveFailed(reason) => rsx! {
                Banner {
                    message: "Changes are not saved: {reason}",
                    actions: vec![("Retry Save", EventHandler::new(|()| { spawn_forever(async { drop(storage::flush().await) }); }))],
                }
            },
            Storage::Loading | Storage::Browser | Storage::Ready => rsx! {},
        }
    }
}
