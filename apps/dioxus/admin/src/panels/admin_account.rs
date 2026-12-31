use super::{close_dialog, soon, Panel};
use crate::account::{password_problem, username_problem, MAX_PASSWORD, MAX_USERNAME};
use crate::api;
use crate::state::{update, OpenDialog, DIALOG, LOGIN_REQUIRED, PASSWORD_CHANGE_REQUIRED, REFRESH};
use dioxus::prelude::*;
use qf_ui_contracts::admin::{Account, AccountUpdate};
use qf_ui_shared::{notify, Button, ButtonKind, Dialog, DialogTitle, Field, Tone};

/// Who is logged in, and changing it.
#[component]
pub fn AccountPanel() -> Element {
    let account = use_resource(|| async {
        let _ = REFRESH();
        api::get::<Account>("/api/admin/auth").await.ok()
    });
    let needs_password = PASSWORD_CHANGE_REQUIRED();
    let user = account.read().as_ref().map(|account| {
        account.as_ref().map_or_else(|| "admin".to_owned(), |account| account.user.clone())
    });
    // The first password has to be replaced, so the dialog comes by itself and stays.
    use_effect(|| {
        if PASSWORD_CHANGE_REQUIRED() {
            *DIALOG.write() = Some(OpenDialog::Password);
        }
    });
    rsx! {
        Panel { title: "Admin",
            div { class: "pane-body pane-first-item-offset space-y-4",
                if needs_password {
                    div { class: "px-3 py-2 rounded-md bg-warning-muted border border-warning/20 text-[12px] text-warning",
                        "Default credentials detected. Please change your password."
                    }
                }
                div { class: "inline-flex flex-col items-stretch gap-3.5",
                    div { class: "inline-flex items-center rounded-md glass-nav-pill px-2.5 py-1 text-[11px] font-medium text-black min-h-[28px]",
                        if let Some(user) = user {
                            span { class: "truncate", "{user}" }
                        } else {
                            div { role: "status", "aria-label": "Loading", class: "animate-pulse rounded-md bg-surface-3 w-[72px] h-[11px]" }
                        }
                    }
                    div { class: "inline-flex items-center gap-2 whitespace-nowrap",
                        if !needs_password {
                            Button { kind: ButtonKind::Light, onclick: |_| soon(Some(OpenDialog::Username)), "Change Username" }
                        }
                        Button {
                            kind: ButtonKind::Primary,
                            onclick: |_| soon(Some(OpenDialog::Password)),
                            if needs_password { "Set Password Now" } else { "Change Password" }
                        }
                    }
                }
            }
        }
    }
}

/// Send a change. A refused password is a problem of the form and not of the session.
async fn change(change: AccountUpdate, otherwise: &str) -> Result<(), String> {
    match api::act("/api/admin/auth", &change).await {
        Ok(()) => {
            close_dialog();
            update(&LOGIN_REQUIRED, true);
            Ok(())
        }
        Err(error) if error.is_sign_in() => Err("Invalid current password.".to_owned()),
        Err(error) => {
            let reason = error.explanation().unwrap_or(otherwise).to_owned();
            notify(Tone::Problem, reason.clone());
            Err(reason)
        }
    }
}

#[component]
fn Problem(message: ReadSignal<Option<String>>) -> Element {
    rsx! {
        if let Some(message) = message() {
            div { class: "text-[11px] text-negative font-medium", "{message}" }
        }
    }
}

#[component]
pub fn UsernameDialog() -> Element {
    let name = use_signal(String::new);
    let password = use_signal(String::new);
    let mut problem = use_signal(|| None::<String>);
    let mut refusals = use_signal(|| 0_usize);
    let mut is_busy = use_signal(|| false);
    let edited = move |()| problem.set(None);
    let is_complete = !name.read().trim().is_empty()
        && username_problem(&name.read()).is_none()
        && !password.read().is_empty();
    let save = move |_| async move {
        is_busy.set(true);
        problem.set(None);
        let update = AccountUpdate {
            new_username: Some(name.peek().trim().to_owned()),
            current_password: password.peek().clone(),
            new_password: None,
        };
        match change(update, "Username update failed").await {
            Ok(()) => notify(Tone::Success, "Username updated. Please login again."),
            Err(reason) => {
                problem.set(Some(reason));
                refusals += 1;
                is_busy.set(false);
            }
        }
    };
    rsx! {
        Dialog { title: "Change Username", class: "w-[340px]", refusals: refusals(), onclose: |()| close_dialog(),
            div { class: "dialog-header-pad", DialogTitle { "Change Username" } }
            div { class: "dialog-body-pad space-y-3",
                Field { id: "admin-change-username", label: "New Username", value: name, max: MAX_USERNAME, autocomplete: "username", selected: true, oninput: edited }
                Field { id: "admin-change-username-current-password", label: "Current Password", kind: "password", value: password, max: MAX_PASSWORD, autocomplete: "current-password", oninput: edited }
                Problem { message: problem }
                div { class: "text-[11px] text-black", "Username changes require the current password and will log out all sessions." }
            }
            div { class: "dialog-footer-pad",
                Button { class: "flex-1", disabled: is_busy(), onclick: |_| soon(None), "Cancel" }
                Button { kind: ButtonKind::Primary, class: "flex-1", disabled: !is_complete, busy: is_busy(), onclick: save, "Save" }
            }
        }
    }
}

#[component]
pub fn PasswordDialog() -> Element {
    let current = use_signal(String::new);
    let new = use_signal(String::new);
    let repeated = use_signal(String::new);
    let mut problem = use_signal(|| None::<String>);
    let mut refusals = use_signal(|| 0_usize);
    let mut is_busy = use_signal(|| false);
    let is_required = PASSWORD_CHANGE_REQUIRED();
    let edited = move |()| problem.set(None);
    let is_complete = !current.read().is_empty()
        && password_problem(&new.read()).is_none()
        && *new.read() == *repeated.read();
    let save = move |_| async move {
        is_busy.set(true);
        problem.set(None);
        let update = AccountUpdate {
            new_username: None,
            current_password: current.peek().clone(),
            new_password: Some(new.peek().clone()),
        };
        match change(update, "Password update failed").await {
            Ok(()) => {
                *PASSWORD_CHANGE_REQUIRED.write() = false;
                notify(Tone::Success, "Password updated. Please login again.");
            }
            Err(reason) => {
                problem.set(Some(reason));
                refusals += 1;
                is_busy.set(false);
            }
        }
    };
    let close = move |()| {
        if !is_required {
            close_dialog();
        }
    };
    rsx! {
        Dialog { title: "Change Password", class: "w-[340px]", refusals: refusals(), onclose: close,
            div { class: "dialog-header-pad", DialogTitle { "Change Password" } }
            div { class: "dialog-body-pad space-y-3",
                Field { id: "admin-change-current-password", label: "Current Password", kind: "password", value: current, max: MAX_PASSWORD, autocomplete: "off", selected: !is_required, oninput: edited }
                Field { id: "admin-change-new-password", label: "New Password", kind: "password", value: new, max: MAX_PASSWORD, autocomplete: "off", selected: is_required, oninput: edited }
                Field { id: "admin-change-confirm-password", label: "Confirm Password", kind: "password", value: repeated, max: MAX_PASSWORD, autocomplete: "off", oninput: edited }
                Problem { message: problem }
                div { class: "text-[11px] text-black", "Minimum 6 characters. Updating password logs out all sessions." }
            }
            div { class: "dialog-footer-pad",
                if !is_required {
                    Button { class: "flex-1", disabled: is_busy(), onclick: |_| soon(None), "Cancel" }
                }
                Button { kind: ButtonKind::Primary, class: "flex-1", disabled: !is_complete, busy: is_busy(), onclick: save, "Save" }
            }
        }
    }
}
