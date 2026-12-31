use super::close;
use super::country::CountrySelect;
use super::fields::{Problem, TextField, LABEL, MAX_NAME, MAX_REMOTE};
use crate::endpoint::{country_code, Endpoint};
use crate::tunnel::{add_tunnel, new_tunnel};
use dioxus::prelude::*;
use qf_ui_shared::browser::sleep;
use qf_ui_shared::{Button, ButtonKind, Dialog, DialogTitle, ACTION_DELAY};

/// A tunnel that a user describes by hand. It can connect after it got a QKey.
#[component]
pub fn CreateDialog() -> Element {
    let name = use_signal(String::new);
    let remote = use_signal(String::new);
    let country = use_signal(String::new);
    let mut problem = use_signal(|| None::<String>);
    let is_complete = !name.read().trim().is_empty()
        && !remote.read().trim().is_empty()
        && problem.read().is_none();
    let create = move || -> Result<(), String> {
        let endpoint = Endpoint::parse(&remote.peek())
            .ok_or("Invalid remote. Use IP-Address:Port or [IPv6]:Port [no spaces].")?;
        let mut tunnel =
            new_tunnel(name.peek().trim(), endpoint.authority(), endpoint.cover_name());
        tunnel.country_code = country_code(&country.peek())?;
        add_tunnel(tunnel);
        Ok(())
    };
    let edited = move |()| problem.set(None);
    rsx! {
        Dialog { title: "Create Tunnel", class: "w-[min(92vw,720px)] max-h-[calc(100vh-2rem)] overflow-hidden", onclose: move |()| close(),
            div { class: "dialog-header-pad flex flex-col gap-1",
                DialogTitle { "Create Tunnel" }
                p { class: "text-[11px] text-black", "Enter the tunnel configuration manually" }
            }
            div { class: "dialog-body-pad overflow-y-auto",
                div { class: "space-y-5",
                    div { class: "grid grid-cols-[minmax(0,1fr)_max-content] gap-2 items-start",
                        div { class: "flex-1 flex flex-col gap-2",
                            label { r#for: "create-tunnel-name", class: LABEL, "Name of the Connection" }
                            TextField { id: "create-tunnel-name", value: name, max: MAX_NAME, selected: true, oninput: edited }
                        }
                        div { class: "flex flex-col gap-2",
                            span { class: LABEL, "Country" }
                            CountrySelect { value: country, onchange: edited }
                        }
                    }
                    div { class: "flex flex-col gap-2 pt-1",
                        label { r#for: "create-tunnel-remote", class: LABEL, "Remote [IP-Address:Port]" }
                        TextField { id: "create-tunnel-remote", value: remote, max: MAX_REMOTE, oninput: edited }
                    }
                    Problem { message: problem }
                    div { class: "rounded-lg border border-edge bg-white/72 px-3 py-2.5 shadow-[inset_0_1px_0_rgba(255,255,255,0.8),0_1px_3px_rgba(0,0,0,0.04)]",
                        p { class: "text-[10px] font-semibold text-black/80 dashboard-heading-sans", "SNI shown here is local placeholder metadata" }
                        p { class: "mt-1 text-[10px] leading-relaxed text-black/65",
                            "Authoritative cover-SNI policy is embedded in server-issued QKeys. Manual shell entries become connect-ready only after importing a QKey."
                        }
                    }
                }
            }
            div { class: "dialog-footer-pad",
                Button {
                    onclick: move |_| async move {
                        sleep(ACTION_DELAY).await;
                        close();
                    },
                    "Cancel"
                }
                Button {
                    kind: ButtonKind::Primary,
                    disabled: !is_complete,
                    onclick: move |_| async move {
                        sleep(ACTION_DELAY).await;
                        match create() {
                            Ok(()) => close(),
                            Err(reason) => problem.set(Some(reason)),
                        }
                    },
                    "Create Tunnel"
                }
            }
        }
    }
}
