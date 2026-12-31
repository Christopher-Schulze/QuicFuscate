use crate::account::{username_problem, MAX_PASSWORD, MAX_USERNAME};
use crate::api;
use crate::state::{update, Tab, ACTIVE_TAB, LOGIN_PROBLEM, LOGIN_REQUIRED};
use dioxus::prelude::*;
use qf_ui_contracts::admin::{Account, Login};
use qf_ui_shared::browser::{document, next_frame, sleep};
use qf_ui_shared::{Button, ButtonKind, Field};
use std::time::Duration;
use wasm_bindgen::JsCast;

const REFUSAL_LASTS: Duration = Duration::from_millis(520);
const PASSWORD_FIELD: &str = "admin-login-password";

/// Covers everything until somebody has logged in.
#[component]
pub fn LoginDialog() -> Element {
    if !LOGIN_REQUIRED() {
        return rsx! {};
    }
    rsx! {
        div { class: "absolute inset-0 z-50 bg-black/18 animate-in fade-in-0 duration-150" }
        LoginForm {}
    }
}

#[component]
fn LoginForm() -> Element {
    let username = use_signal(|| "admin".to_owned());
    let password = use_signal(String::new);
    let mut is_busy = use_signal(|| false);
    let mut is_refused = use_signal(|| false);
    // Counts refusals, because the animation has to start again with each one.
    let mut refusals = use_signal(|| 0_usize);
    let problem = LOGIN_PROBLEM();
    let is_complete = !username.read().trim().is_empty()
        && username_problem(&username.read()).is_none()
        && !password.read().is_empty();
    let edited = |()| update(&LOGIN_PROBLEM, None);
    use_effect(move || {
        if LOGIN_PROBLEM.read().is_none() {
            return;
        }
        is_refused.set(true);
        refusals += 1;
        spawn(async move {
            next_frame().await;
            let field = document().and_then(|document| document.get_element_by_id(PASSWORD_FIELD));
            if let Some(field) =
                field.and_then(|field| field.dyn_into::<web_sys::HtmlInputElement>().ok())
            {
                let _ = field.focus();
                field.select();
            }
            sleep(REFUSAL_LASTS).await;
            is_refused.set(false);
        });
    });
    let submit = move |event: FormEvent| async move {
        event.prevent_default();
        if !is_complete || is_busy() {
            return;
        }
        is_busy.set(true);
        update(&LOGIN_PROBLEM, None);
        let login = Login {
            username: username.peek().trim().to_owned(),
            password: password.peek().clone(),
        };
        match api::post::<Account>("/api/login", &login).await {
            Ok(account) => {
                if account.requires_password_change {
                    *ACTIVE_TAB.write() = Tab::Configuration;
                }
                update(&LOGIN_REQUIRED, false);
            }
            Err(error) => {
                let problem = match error.explanation() {
                    Some(reason) => reason,
                    None if error.is_temporary() => {
                        "Server unreachable. Check that backend is running and reachable."
                    }
                    None => "Login failed",
                };
                update(&LOGIN_PROBLEM, Some(problem.to_owned()));
                is_busy.set(false);
            }
        }
    };
    rsx! {
        div {
            role: "dialog",
            "aria-modal": "true",
            tabindex: "-1",
            "data-auth-feedback": if is_refused() { "reject" } else { "idle" },
            class: "qf-login-dialog-shell dialog-surface absolute left-1/2 top-1/2 z-50 -translate-x-1/2 -translate-y-1/2 rounded-[18px] w-[min(22.75rem,calc(100vw-2rem))] outline-none animate-in fade-in-0 zoom-in-95 duration-200",
            style: "contain: layout style",
            div { class: "qf-login-motion-shell w-full", class: if refusals() > 0 { "qf-refuse" }, "data-refusal": "{refusals() % 2}",
                form { class: "flex w-full min-w-0 flex-col", autocomplete: "on", onsubmit: submit,
                    span { class: "sr-only", "aria-live": "polite", "aria-atomic": "true",
                        if problem.is_some() { "Login failed. Check your credentials and try again." }
                    }
                    div { class: "dialog-header-pad flex flex-col gap-1",
                        div { class: "text-[14px] font-semibold text-text-primary dashboard-heading-sans", "Admin Login" }
                        div { class: "text-[11px] text-black dashboard-heading-sans", "Enter admin credentials to access server configuration." }
                    }
                    div { class: "dialog-body-pad space-y-3",
                        Field {
                            id: "admin-login-username",
                            label: "Username",
                            name: "username",
                            value: username,
                            max: MAX_USERNAME,
                            autocomplete: "username",
                            selected: true,
                            invalid: is_refused(),
                            class: "qf-login-field",
                            oninput: edited,
                        }
                        Field {
                            id: PASSWORD_FIELD,
                            label: "Password",
                            name: "password",
                            kind: "password",
                            value: password,
                            max: MAX_PASSWORD,
                            autocomplete: "current-password",
                            invalid: is_refused(),
                            class: "qf-login-field",
                            oninput: edited,
                        }
                    }
                    div { class: "dialog-footer-pad",
                        Button { kind: ButtonKind::Primary, submits: true, busy: is_busy(), disabled: !is_complete, class: "qf-login-submit w-full", "Login" }
                    }
                }
            }
        }
    }
}
