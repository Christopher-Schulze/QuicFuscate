//! The admin interface, delivered by the server it controls.
mod account;
mod api;
mod config_file;
mod login;
mod panels;
mod sidebar;
mod state;
mod views;

use dioxus::prelude::*;
use login::LoginDialog;
use panels::Dialogs;
use qf_ui_contracts::admin::Account;
use qf_ui_shared::browser::{document, listen, window};
use qf_ui_shared::ButtonKind;
use qf_ui_shared::{watch_errors, ConfirmDialog, ErrorBoundary, Reporting, SelectLayer, Toasts};
use sidebar::Sidebar;
use state::{ask, update, Tab, ACTIVE_TAB, PASSWORD_CHANGE_REQUIRED, QUESTION, REFRESH, UNSAVED};
use views::{AboutView, ConfigurationView, DashboardView, LogsView};

pub const LOGO: &str = "/logo.png";

fn main() {
    dioxus::web::launch::launch_cfg(App, dioxus::web::Config::new().rootname("root"));
}

/// Unsaved changes are never lost without a question.
fn guard_unsaved_changes() {
    let Some(window) = window() else { return };
    listen(&window, "keydown", |event: web_sys::KeyboardEvent| {
        let key = event.key().to_lowercase();
        let is_command = event.meta_key() || event.ctrl_key();
        let is_reload = key == "f5" || (is_command && key == "r");
        let is_close = is_command && key == "w";
        let Some(scope) = UNSAVED.peek().filter(|_| is_reload || is_close) else { return };
        event.prevent_default();
        event.stop_propagation();
        let verb = if is_reload { "Reload" } else { "Close" };
        let message = format!("You have unsaved {scope} changes. {verb} without saving?");
        ask(
            "Unsaved Changes",
            message,
            verb,
            Callback::new(move |()| {
                update(&UNSAVED, None);
                let Some(window) = web_sys::window() else { return };
                let _ = if is_reload { window.location().reload() } else { window.close() };
            }),
        );
    });
    listen(&window, "beforeunload", |event: web_sys::BeforeUnloadEvent| {
        if UNSAVED.peek().is_some() {
            event.prevent_default();
            event.set_return_value("");
        }
    });
}

#[component]
fn App() -> Element {
    use_hook(|| {
        watch_errors(Reporting {
            sentry_dsn: option_env!("PUBLIC_SENTRY_DSN"),
            environment: "web-admin",
        });
        guard_unsaved_changes();
        if let Some(document) = document() {
            listen(&document, "visibilitychange", |_: web_sys::Event| *REFRESH.write() += 1);
        }
    });
    // The page stays invisible until there is something to show.
    use_effect(|| {
        if let Some(body) = document().and_then(|document| document.body()) {
            let _ = body.style().set_property("visibility", "visible");
        }
    });
    use_future(|| async {
        if let Ok(account) = api::get::<Account>("/api/admin/auth").await {
            update(&PASSWORD_CHANGE_REQUIRED, account.requires_password_change);
        }
    });
    use_effect(|| {
        if PASSWORD_CHANGE_REQUIRED() {
            update(&ACTIVE_TAB, Tab::Configuration);
        }
    });
    rsx! {
        div {
            id: "qf-app-stage",
            "data-hydrated": "true",
            class: "desktop-stage flex flex-col bg-transparent overflow-hidden",
            Toasts {}
            div { class: "flex flex-1 min-h-0",
                Sidebar {}
                main { class: "flex-1 flex flex-col min-h-0 bg-transparent overflow-hidden",
                    div { class: "flex flex-col flex-1 min-h-0 content-typography",
                        ErrorBoundary {
                            title: "Something went wrong",
                            body: "An unexpected admin UI error occurred. Retry the page, copy the details, or reload the app.",
                            restart: "Reload App",
                            onretry: |()| {},
                            match ACTIVE_TAB() {
                                Tab::Dashboard => rsx! { DashboardView {} },
                                Tab::Configuration => rsx! { ConfigurationView {} },
                                Tab::Logs => rsx! { LogsView {} },
                                Tab::About => rsx! { AboutView {} },
                            }
                        }
                    }
                }
            }
            Dialogs {}
            if let Some(question) = QUESTION() {
                ConfirmDialog {
                    title: question.title,
                    message: question.message,
                    confirm: question.confirm,
                    kind: ButtonKind::Primary,
                    oncancel: |()| *QUESTION.write() = None,
                    onconfirm: move |()| {
                        *QUESTION.write() = None;
                        question.onconfirm.call(());
                    },
                }
            }
            LoginDialog {}
        }
        SelectLayer {}
    }
}
