//! Parts of the views, and the dialogs that belong to them.
mod admin_account;
mod bandwidth;
mod ip_access;
mod operations;
mod presets;
mod qkeys;
mod reference;

use crate::state::{OpenDialog, DIALOG};
use admin_account::{PasswordDialog, UsernameDialog};
use bandwidth::BandwidthDialog;
use dioxus::prelude::*;
use qf_ui_shared::browser::sleep;
use qf_ui_shared::{Button, ButtonKind, Dialog, DialogTitle, ACTION_DELAY};
use qkeys::{CreateQKeyDialog, IssuedQKeyDialog};

pub use admin_account::AccountPanel;
pub use ip_access::IpAccessPanel;
pub use operations::OperationsPanel;
pub use presets::{Presets, PresetsPanel};
pub use qkeys::{CopyLabel, QKeyPanel};
pub use reference::ReferenceGuide;

fn close_dialog() {
    *DIALOG.write() = None;
}

/// Open or close a dialog a moment after a press, when its wave is visible.
async fn soon(dialog: Option<OpenDialog>) {
    sleep(ACTION_DELAY).await;
    *DIALOG.write() = dialog;
}

#[component]
pub fn Dialogs() -> Element {
    match DIALOG() {
        None => rsx! {},
        Some(OpenDialog::Bandwidth(client)) => rsx! { BandwidthDialog { client } },
        Some(OpenDialog::CreateQKey) => rsx! { CreateQKeyDialog {} },
        Some(OpenDialog::IssuedQKey(issued, name)) => rsx! { IssuedQKeyDialog { issued, name } },
        Some(OpenDialog::Username) => rsx! { UsernameDialog {} },
        Some(OpenDialog::Password) => rsx! { PasswordDialog {} },
        Some(OpenDialog::ClearLogs(onconfirm)) => rsx! { ClearLogsDialog { onconfirm } },
    }
}

#[component]
fn ClearLogsDialog(onconfirm: Callback) -> Element {
    rsx! {
        Dialog { title: "Clear Live Output", class: "w-[340px]", onclose: |()| close_dialog(),
            div { class: "dialog-header-pad", DialogTitle { "Clear Live Output" } }
            div { class: "dialog-body-pad space-y-2",
                div { class: "text-[12px] text-black", "This removes all currently visible log entries from the live output panel." }
                div { class: "text-[11px] text-black", "Do you want to continue?" }
            }
            div { class: "dialog-footer-pad",
                Button { class: "flex-1", onclick: |_| soon(None), "Cancel" }
                Button {
                    kind: ButtonKind::Light,
                    class: "flex-1",
                    onclick: move |_| async move {
                        soon(None).await;
                        onconfirm.call(());
                    },
                    "Clear"
                }
            }
        }
    }
}

/// Card with a headline and a line below it.
#[component]
fn Panel(
    title: &'static str,
    #[props(default)] actions: Option<Element>,
    children: Element,
) -> Element {
    rsx! {
        section { class: "rounded-xl glass",
            div { class: "pane-header border-b border-edge flex items-center justify-between",
                div { class: "text-[11px] font-semibold text-black dashboard-heading-sans", "{title}" }
                {actions}
            }
            {children}
        }
    }
}
