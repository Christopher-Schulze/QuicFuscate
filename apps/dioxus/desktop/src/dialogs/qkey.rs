use super::close;
use super::fields::Problem;
use crate::endpoint::{clean_pasted_text, find_qkey, is_sni_host, Endpoint};
use crate::host;
use crate::state::change_tunnel;
use crate::tunnel::{add_tunnel, new_tunnel};
use dioxus::prelude::*;
use qf_ui_shared::browser::sleep;
use qf_ui_shared::{Button, ButtonKind, Dialog, DialogTitle, ACTION_DELAY};

const MAX_QKEY: usize = 16_384;
const DIALOG_SIZE: &str = "w-[min(92vw,720px)] max-h-[calc(100vh-2rem)] overflow-hidden";
const LABEL: &str = "text-[11px] font-semibold text-black dashboard-heading-sans";

/// A QKey that the host has read.
struct ReadQKey {
    qkey: String,
    endpoint: Option<Endpoint>,
    sni: String,
    has_token: bool,
}

async fn read(text: &str) -> Result<ReadQKey, String> {
    let qkey = find_qkey(text).ok_or("Invalid QKey")?;
    let parsed = host::parse_qkey(&qkey).await.map_err(|error| format!("Error: {error}"))?;
    let endpoint = Endpoint::parse(&parsed.remote);
    if endpoint.is_none() && !parsed.remote.trim().is_empty() {
        return Err("QKey contains invalid remote endpoint".to_owned());
    }
    let sni = parsed.sni.trim().to_owned();
    if !sni.is_empty() && !is_sni_host(&sni) {
        return Err("QKey contains invalid SNI".to_owned());
    }
    Ok(ReadQKey { qkey, endpoint, sni, has_token: parsed.has_token })
}

/// Replace the text with that of the clipboard.
async fn paste(mut text: Signal<String>, mut problem: Signal<Option<String>>) {
    if let Some(pasted) = host::clipboard_text().await {
        text.set(clean_pasted_text(&pasted).chars().take(MAX_QKEY).collect());
        problem.set(None);
    }
}

#[component]
fn QKeyText(id: &'static str, text: Signal<String>, problem: Signal<Option<String>>) -> Element {
    rsx! {
        textarea {
            id,
            value: "{text}",
            rows: "8",
            maxlength: "{MAX_QKEY}",
            autocomplete: "off",
            spellcheck: "false",
            class: "w-full px-3 py-2.5 rounded-md resize-none glass-nav-pill glass-select-edge text-[11px] text-black leading-relaxed dashboard-heading-sans qkey-text-input outline-none focus:border-edge-accent transition-colors",
            oninput: move |event| {
                text.set(event.value());
                problem.set(None);
            },
        }
    }
}

/// Makes a new tunnel out of a QKey.
#[component]
pub fn ImportDialog() -> Element {
    let text = use_signal(String::new);
    let mut problem = use_signal(|| None::<String>);
    let can_import = host::is_available() && find_qkey(&text.read()).is_some();
    let import = move || async move {
        let read = read(&text.peek().clone()).await?;
        let endpoint = read.endpoint.ok_or("QKey contains invalid remote endpoint")?;
        if read.sni.is_empty() {
            return Err("QKey contains invalid SNI".to_owned());
        }
        let mut tunnel = new_tunnel(&endpoint.host, endpoint.authority(), read.sni);
        tunnel.qkey = read.qkey;
        tunnel.has_token = read.has_token;
        add_tunnel(tunnel);
        Ok(())
    };
    rsx! {
        Dialog { title: "Import QKey", class: DIALOG_SIZE, onclose: move |()| close(),
            div { class: "dialog-header-pad flex flex-col gap-1", DialogTitle { "Import QKey" } }
            div { class: "dialog-body-pad overflow-y-auto",
                div { class: "space-y-4",
                    div { class: "flex flex-col gap-2",
                        div { class: "flex items-center justify-between",
                            label { r#for: "import-qkey-text", class: LABEL, "QKey String" }
                            Button { onclick: move |_| paste(text, problem), "Paste" }
                        }
                        QKeyText { id: "import-qkey-text", text, problem }
                    }
                    Problem { message: problem }
                    p { class: "text-[10px] text-black px-1 leading-relaxed",
                        "QKeys are bearer credentials."
                        br {}
                        "Treat them like passwords."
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
                    disabled: !can_import,
                    onclick: move |_| async move {
                        sleep(ACTION_DELAY).await;
                        match import().await {
                            Ok(()) => close(),
                            Err(reason) => problem.set(Some(reason)),
                        }
                    },
                    "Import"
                }
            }
        }
    }
}

/// Gives a tunnel its first or another QKey.
#[component]
pub fn EditQKeyDialog(tunnel_id: String, replaces: bool) -> Element {
    let text = use_signal(String::new);
    let mut problem = use_signal(|| None::<String>);
    let mut is_busy = use_signal(|| false);
    let id = use_signal(|| tunnel_id);
    let can_save = host::is_available()
        && !is_busy()
        && problem.read().is_none()
        && find_qkey(&text.read()).is_some();
    let save = move || async move {
        let read = read(&text.peek().clone()).await?;
        change_tunnel(&id.peek(), |tunnel| {
            if let Some(endpoint) = read.endpoint {
                tunnel.remote = endpoint.authority();
            }
            if !read.sni.is_empty() {
                tunnel.sni = read.sni;
            }
            tunnel.qkey = read.qkey;
            tunnel.has_token = read.has_token;
            tunnel.debug_sni_override = None;
        });
        Ok::<_, String>(())
    };
    let title = if replaces { "Replace QKey" } else { "Set QKey" };
    rsx! {
        Dialog { title, class: DIALOG_SIZE, onclose: move |()| close(),
            div { class: "dialog-header-pad flex flex-col gap-1",
                DialogTitle { "{title}" }
                p { class: "text-[11px] text-black", "Paste a server-issued QKey to enable connecting this tunnel." }
            }
            div { class: "dialog-body-pad overflow-y-auto",
                div { class: "space-y-4",
                    div { class: "flex items-center justify-end",
                        Button { onclick: move |_| paste(text, problem), "Paste" }
                    }
                    div { class: "flex flex-col gap-2",
                        label { r#for: "edit-qkey-text", class: LABEL, "QKey String" }
                        QKeyText { id: "edit-qkey-text", text, problem }
                    }
                    Problem { message: problem }
                    p { class: "text-[10px] text-black px-1 leading-relaxed",
                        if replaces {
                            "Replacing a QKey overwrites the stored credential. Treat QKeys like passwords."
                        } else {
                            "QKeys are bearer credentials. Treat them like passwords."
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
                    disabled: !can_save,
                    onclick: move |_| async move {
                        sleep(ACTION_DELAY).await;
                        is_busy.set(true);
                        match save().await {
                            Ok(()) => close(),
                            Err(reason) => {
                                problem.set(Some(reason));
                                is_busy.set(false);
                            }
                        }
                    },
                    if is_busy() { "..." } else { "Save" }
                }
            }
        }
    }
}
