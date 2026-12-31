//! Dialogs over the stage. `DIALOG` names the open one.
mod configure;
mod country;
mod create;
mod fields;
mod qkey;

use crate::engine;
use crate::state::{active_tunnel_id, find_tunnel, OpenDialog, BUSY_TUNNEL, DIALOG};
use configure::ConfigureDialog;
use create::CreateDialog;
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use qf_ui_shared::browser::sleep;
use qf_ui_shared::{ButtonKind, ConfirmDialog, DialogArea, ACTION_DELAY};
use qkey::{EditQKeyDialog, ImportDialog};

fn close() {
    *DIALOG.write() = None;
}

/// Act a moment after a press, when its wave is visible.
pub fn open_soon(dialog: OpenDialog) {
    spawn_forever(async {
        sleep(ACTION_DELAY).await;
        *DIALOG.write() = Some(dialog);
    });
}

#[component]
pub fn Dialogs() -> Element {
    let Some(dialog) = DIALOG() else { return rsx! {} };
    match dialog {
        OpenDialog::Create => rsx! { CreateDialog {} },
        OpenDialog::Import => rsx! { ImportDialog {} },
        OpenDialog::EditQKey(id) => match find_tunnel(&id) {
            Some(tunnel) => {
                rsx! { EditQKeyDialog { tunnel_id: id, replaces: !tunnel.qkey.trim().is_empty() } }
            }
            None => rsx! {},
        },
        OpenDialog::Configure(id) => match find_tunnel(&id) {
            Some(tunnel) => rsx! { ConfigureDialog { key: "{id}", tunnel } },
            None => rsx! {},
        },
        OpenDialog::Disconnect(id) => match find_tunnel(&id) {
            Some(tunnel) => rsx! {
                ConfirmDialog {
                    title: "Disconnect Tunnel",
                    message: "Disconnect \"{tunnel.name}\" now?",
                    confirm: "Disconnect",
                    oncancel: move |()| close(),
                    onconfirm: move |()| {
                        close();
                        spawn_forever(engine::disconnect(id.clone()));
                    },
                }
            },
            None => rsx! {},
        },
        OpenDialog::Switch(id) => match find_tunnel(&id) {
            Some(target) => {
                let message = match active_tunnel_id().and_then(|id| find_tunnel(&id)) {
                    Some(active) => format!(
                        "Switch from \"{}\" to \"{}\"? Current connection will disconnect and reconnect to the selected tunnel.",
                        active.name, target.name
                    ),
                    None => "Switch to selected tunnel now?".to_owned(),
                };
                rsx! {
                    ConfirmDialog {
                        title: "Switch Tunnel Connection",
                        message,
                        confirm: "Switch",
                        kind: ButtonKind::Primary,
                        oncancel: move |()| {
                            if BUSY_TUNNEL.peek().is_none() {
                                close();
                            }
                        },
                        onconfirm: move |()| {
                            close();
                            spawn_forever(engine::switch_to(id.clone()));
                        },
                    }
                }
            }
            None => rsx! {},
        },
        OpenDialog::ClearLogs => rsx! {
            ConfirmDialog {
                title: "Clear Live Output",
                message: "This removes all currently visible log entries from the live output panel. Do you want to continue?",
                confirm: "Clear",
                kind: ButtonKind::Primary,
                area: DialogArea::Window,
                oncancel: |()| close(),
                onconfirm: |()| {
                    close();
                    spawn_forever(engine::clear_logs());
                },
            }
        },
    }
}
