use super::close;
use super::country::CountrySelect;
use super::fields::{Problem, TextField, FIELD, LABEL, MAX_NAME, MAX_REMOTE};
use crate::endpoint::{country_code, Endpoint};
use crate::engine;
use crate::state::change_tunnel;
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use qf_ui_contracts::desktop::PersistedTunnel;
use qf_ui_shared::browser::sleep;
use qf_ui_shared::format::flag;
use qf_ui_shared::{
    notify, Button, ButtonKind, ConfirmDialog, Dialog, DialogTitle, Icon, IconShape, Tone,
    ACTION_DELAY,
};

#[component]
pub fn ConfigureDialog(tunnel: PersistedTunnel) -> Element {
    let name = use_signal(|| tunnel.name.clone());
    let remote = use_signal(|| tunnel.remote.clone());
    let country =
        use_signal(|| tunnel.country_code.clone().unwrap_or_default().to_ascii_uppercase());
    let mut problem = use_signal(|| None::<String>);
    let mut is_changed = use_signal(|| false);
    let mut is_deleting = use_signal(|| false);
    let id = use_signal(|| tunnel.id.clone());
    let save = move || -> Result<(), String> {
        let name = name.peek().trim().to_owned();
        if name.is_empty() {
            return Err("Name is required.".to_owned());
        }
        if remote.peek().trim().is_empty() {
            return Err("Remote is required.".to_owned());
        }
        let endpoint = Endpoint::parse(&remote.peek())
            .ok_or("Invalid remote. Use IP-Address:Port or [IPv6]:Port.")?;
        let country_code = country_code(&country.peek())?;
        change_tunnel(&id.peek(), |tunnel| {
            tunnel.name = name;
            tunnel.remote = endpoint.authority();
            tunnel.country_code = country_code;
        });
        notify(Tone::Success, "Tunnel configuration saved");
        Ok(())
    };
    let edited = move |()| {
        is_changed.set(true);
        problem.set(None);
    };
    if is_deleting() {
        return rsx! {
            ConfirmDialog {
                title: "Delete Tunnel",
                message: "Permanently delete \"{tunnel.name}\"? This cannot be undone.",
                confirm: "Delete",
                oncancel: move |()| is_deleting.set(false),
                onconfirm: move |()| {
                    close();
                    spawn_forever(engine::delete_tunnel(id()));
                },
            }
        };
    }
    rsx! {
        Dialog { title: "Tunnel Configuration", class: "w-[min(92vw,520px)] max-h-[calc(100vh-2rem)] overflow-hidden", onclose: move |()| close(),
            div { class: "dialog-header-pad flex items-center justify-between gap-3",
                div { class: "flex flex-col gap-0.5",
                    div { class: "flex items-center gap-2",
                        DialogTitle { "Tunnel Configuration" }
                        if !country.read().is_empty() {
                            span { class: "text-[13px] leading-none", "{flag(&country.read())}" }
                        }
                    }
                    div { class: "text-[10px] text-black", "{tunnel.name} · {tunnel.remote}" }
                }
                Button {
                    kind: ButtonKind::Primary,
                    disabled: !is_changed() || problem.read().is_some(),
                    onclick: move |_| async move {
                        sleep(ACTION_DELAY).await;
                        match save() {
                            Ok(()) => close(),
                            Err(reason) => problem.set(Some(reason)),
                        }
                    },
                    "Save"
                }
            }
            div { class: "dialog-body-pad overflow-y-auto",
                div { class: "space-y-4",
                    div { class: "grid grid-cols-[minmax(0,1fr)_max-content] gap-3 items-start",
                        div { class: "flex flex-col gap-1.5",
                            label { r#for: "config-name", class: LABEL, "Name of the Connection" }
                            TextField { id: "config-name", value: name, max: MAX_NAME, oninput: edited }
                        }
                        div { class: "flex flex-col items-start gap-1.5",
                            span { class: LABEL, "Country" }
                            CountrySelect { value: country, onchange: edited }
                        }
                    }
                    div { class: "flex flex-col gap-1.5",
                        label { r#for: "config-remote", class: LABEL, "Remote [IP-Address:Port]" }
                        TextField { id: "config-remote", value: remote, max: MAX_REMOTE, oninput: edited }
                        p { class: "text-[9px] text-black mt-0.5 leading-tight", "IPv4 or IPv6 with port" }
                    }
                    Problem { message: problem }
                    ServerPolicy {}
                }
            }
            div { class: "dialog-footer-pad",
                div { class: "w-full flex items-center justify-end gap-2",
                    Button {
                        onclick: move |_| async move {
                            sleep(ACTION_DELAY).await;
                            close();
                        },
                        "Cancel"
                    }
                    Button {
                        kind: ButtonKind::Alert,
                        onclick: move |_| async move {
                            sleep(ACTION_DELAY).await;
                            is_deleting.set(true);
                        },
                        "Delete"
                    }
                }
            }
        }
    }
}

/// What only the server decides.
#[component]
fn ServerPolicy() -> Element {
    let locked = |label: &'static str| {
        rsx! {
            span { class: "text-[11px] font-semibold text-black dashboard-heading-sans", "{label}" }
            div { class: "{FIELD} flex items-center cursor-not-allowed select-none", style: "background-color: rgb(0 0 0 / 0.03)", "Policy Enforced" }
        }
    };
    rsx! {
        div { class: "rounded-[10px] border border-edge/60 bg-black/[0.02] px-3 py-2.5",
            div { class: "flex items-center gap-1.5 mb-2",
                Icon { shape: IconShape::Lock, class: "h-[10px] w-[10px] text-black" }
                span { class: "text-[10px] font-semibold text-black tracking-[0.03em]", "Server policy [read-only]" }
            }
            div { class: "grid grid-cols-2 gap-3",
                div { class: "flex flex-col gap-1", {locked("Stealth")} }
                div { class: "flex flex-col gap-1", {locked("FEC")} }
            }
            div { class: "flex flex-col gap-1 mt-2.5", {locked("SNI [Server Name Indication]")} }
            p { class: "text-[9px] text-black mt-2 leading-tight",
                "Stealth, FEC and SNI modes are controlled by server policy embedded in QKeys. Configure these in the Web Admin panel."
            }
        }
    }
}
