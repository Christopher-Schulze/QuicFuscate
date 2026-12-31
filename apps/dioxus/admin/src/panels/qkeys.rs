use super::{close_dialog, soon, Panel};
use crate::api;
use crate::sidebar::PILL_STYLE;
use crate::state::{report_failed, OpenDialog, DIALOG, QKEYS, REFRESH};
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use qf_ui_contracts::admin::{IssuedQKey, QKeyEntry, QKeyId, QKeyList, QKeyRequest, SniStrategy};
use qf_ui_shared::browser::{copy_text, sleep};
use qf_ui_shared::{
    notify, start_ripple, use_presence, Button, ButtonKind, Dialog, DialogTitle, Field, Icon,
    IconShape, Present, Ripple, RippleColor, Select, SelectOption, Tone,
};
use std::time::Duration;

const MAX_NAME: usize = 64;
const PORT_DIGITS: usize = 5;
const LONGEST_ID: usize = 60;
const COPIED_FOR: Duration = Duration::from_millis(1100);

/// Names a QKey may show in its TLS handshake. The server accepts the same list.
const COVER_NAMES: [&str; 36] = [
    "cdn.cloudflare.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "warp.plus",
    "workers.dev",
    "cdn.fastly.net",
    "fastly.com",
    "fastlylb.net",
    "fsly.net",
    "akamaized.net",
    "akamai.net",
    "akamaihd.net",
    "akamaitechnologies.com",
    "edgesuite.net",
    "cloudfront.net",
    "amazonaws.com",
    "aws.amazon.com",
    "awsstatic.com",
    "googleapis.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gstatic.com",
    "google.com",
    "azureedge.net",
    "azure.microsoft.com",
    "windows.net",
    "msecnd.net",
    "stackpathdns.com",
    "stackpathcdn.com",
    "bootstrapcdn.com",
    "kxcdn.com",
    "keycdn.com",
    "b-cdn.net",
    "bunnycdn.com",
    "incapdns.net",
    "imperva.com",
];
const COVER_MODES: [SelectOption; 3] =
    [("auto", "Auto [Rotating]"), ("off", "Off"), ("manual", "Manual")];
const STEALTH_MODES: [SelectOption; 4] =
    [("dynamic", "dynamic"), ("Stealth MAX", "Stealth MAX"), ("manual", "manual"), ("off", "off")];
const FEC_MODES: [SelectOption; 2] = [("auto", "Auto"), ("off", "Off")];

/// Date and time in the way of the user's system.
fn local_date(unix_seconds: u64) -> Option<String> {
    let date = js_sys::Date::new(&(unix_seconds as f64 * 1000.0).into());
    let is_valid = unix_seconds > 0 && !date.get_time().is_nan();
    is_valid.then(|| date.to_locale_string("default", &wasm_bindgen::JsValue::UNDEFINED).into())
}

fn describe(
    created_at: u64,
    expires_at: Option<u64>,
    stealth: Option<&str>,
    fec: Option<&str>,
) -> String {
    let date = |name: &str, at: u64| {
        format!("{name} {}", local_date(at).unwrap_or_else(|| "unavailable".to_owned()))
    };
    let named = |name: &str, value: Option<&str>| {
        value.filter(|value| !value.is_empty()).map(|value| format!("{name} {value}"))
    };
    let parts = [
        Some(date("Created", created_at)),
        expires_at.map(|at| date("Expires", at)),
        named("Stealth", stealth),
        named("FEC", fec),
    ];
    parts.into_iter().flatten().collect::<Vec<_>>().join(" · ")
}

async fn read_list() {
    if let Ok(answer) = api::get::<QKeyList>("/api/qkeys").await {
        *QKEYS.write() = Some(answer.keys);
    } else {
        QKEYS.write().get_or_insert_default();
    }
}

fn take_from_list(ids: &[String]) {
    if let Some(keys) = QKEYS.write().as_mut() {
        keys.retain(|key| !ids.contains(&key.id));
    }
}

#[component]
pub fn QKeyPanel() -> Element {
    let mut selected = use_signal(Vec::<String>::new);
    let mut is_revoking = use_signal(|| false);
    let mut presence = use_presence(|key: &QKeyEntry| key.id.as_str());
    // Entries only move once the list was there.
    let mut is_moving = use_signal(|| false);
    use_resource(move || async move {
        let _ = REFRESH();
        read_list().await;
        is_moving.set(true);
    });
    let revoke = use_callback(move |ids: Vec<String>| {
        if ids.is_empty() || is_revoking() {
            return;
        }
        let is_single = ids.len() == 1 && selected.peek().is_empty();
        take_from_list(&ids);
        selected.write().retain(|id| !ids.contains(id));
        is_revoking.set(!is_single);
        spawn(async move {
            let mut failed = 0;
            for id in &ids {
                if let Err(error) = api::act("/api/qkeys/revoke", &QKeyId { id: id.clone() }).await
                {
                    failed += 1;
                    if is_single {
                        report_failed(&error, "QKey could not be revoked");
                    }
                }
            }
            is_revoking.set(false);
            let revoked = ids.len() - failed;
            if failed > 0 {
                if !is_single {
                    notify(Tone::Problem, format!("{revoked} revoked, {failed} failed"));
                }
                read_list().await;
            } else if !is_single {
                notify(
                    Tone::Success,
                    format!("{revoked} QKey{} revoked", if revoked == 1 { "" } else { "s" }),
                );
            }
        });
    });
    let is_loading = QKEYS.read().is_none();
    let keys = presence.update(QKEYS.read().clone().unwrap_or_default());
    let present: Vec<String> =
        keys.iter().filter(|key| !key.is_leaving).map(|key| key.item.id.clone()).collect();
    let all_selected = !present.is_empty() && present.iter().all(|id| selected.read().contains(id));
    let has_keys = !present.is_empty();
    let actions = rsx! {
        div { class: "flex items-center gap-2",
            if !selected.read().is_empty() || is_revoking() {
                Button { kind: ButtonKind::Danger, busy: is_revoking(), onclick: move |_| revoke.call(selected()), "Revoke [{selected.read().len()}]" }
            }
            Button {
                kind: ButtonKind::Light,
                disabled: !has_keys,
                onclick: move |_| selected.set(if all_selected { Vec::new() } else { present.clone() }),
                if all_selected { "Deselect All" } else { "Select All" }
            }
            Button { kind: ButtonKind::Primary, onclick: |_| soon(Some(OpenDialog::CreateQKey)), "Generate" }
        }
    };
    rsx! {
        Panel { title: "QKeys", actions,
            div { class: "pane-body",
                div { class: "pb-3 text-[10px] leading-relaxed text-black/70",
                    "Issued credentials are revealed once at creation time. The list below is metadata-only and cannot recover raw QKeys later."
                }
                div { class: "min-h-[40px]",
                    if is_loading {
                        div { role: "status", "aria-label": "Loading", class: "animate-pulse rounded-md bg-surface-3 w-full h-[40px]" }
                    }
                    for (id, Present { item: entry, is_leaving }) in keys.into_iter().map(|key| (key.item.id.clone(), key)) {
                        div {
                            key: "{id}",
                            class: if is_leaving { "fold" } else if is_moving() { "unfold" },
                            onanimationend: move |event| {
                                if event.animation_name() == "fold" {
                                    presence.remove(&id);
                                }
                            },
                            QKeyRow {
                                is_selected: selected.read().contains(&entry.id),
                                entry,
                                ontoggle: move |id: String| {
                                    let mut selected = selected.write();
                                    if selected.contains(&id) { selected.retain(|each| *each != id) } else { selected.push(id) }
                                },
                                onrevoke: move |id| revoke.call(vec![id]),
                            }
                        }
                    }
                    if !is_loading && !has_keys {
                        div { class: if is_moving() { "unfold" },
                            div { class: "pb-2",
                                div { class: "rounded-lg px-3 py-2.5 text-[11px] font-semibold text-black dashboard-heading-sans", style: PILL_STYLE, "No Keys created" }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn QKeyRow(
    entry: QKeyEntry,
    is_selected: bool,
    ontoggle: EventHandler<String>,
    onrevoke: EventHandler<String>,
) -> Element {
    let mut ripple = use_signal(Vec::new);
    let id = use_signal(|| entry.id.clone());
    let short_id = if entry.id.len() > LONGEST_ID {
        format!("{}...", entry.id.chars().take(LONGEST_ID).collect::<String>())
    } else {
        entry.id.clone()
    };
    let description = describe(
        entry.created_at,
        entry.expires_at,
        entry.stealth.as_deref(),
        entry.fec.as_deref(),
    );
    rsx! {
        div { class: "pb-2",
            div {
                "data-testid": "qkey-row",
                "data-qkey-id": "{id}",
                class: "rounded-lg px-3 py-2.5",
                style: "{PILL_STYLE}",
                style: if is_selected { "background: rgba(232,226,246,0.7)" },
                div { class: "flex items-center justify-between gap-3",
                    button {
                        r#type: "button",
                        "aria-pressed": "{is_selected}",
                        class: "relative overflow-hidden min-w-0 flex-1 space-y-1 text-left cursor-pointer",
                        onclick: move |_| ontoggle.call(id()),
                        onpointerdown: move |event| start_ripple(&mut ripple, &event, RippleColor::Light),
                        if let Some(name) = entry.name.filter(|name| !name.is_empty()) {
                            div { class: "text-[12px] font-bold text-accent", "{name}" }
                        }
                        div { class: "text-[10px] font-semibold uppercase tracking-[0.12em] text-black/55", "Registry ID" }
                        div { class: "text-[12px] font-normal text-accent min-w-0 truncate", title: "{id}", "{short_id}" }
                        div { class: "text-[10px] leading-relaxed text-black/65", "{description}" }
                        Ripple { circles: ripple }
                    }
                    Button { kind: ButtonKind::Danger, class: "shrink-0", onclick: move |_| onrevoke.call(id()), "Revoke" }
                }
            }
        }
    }
}

/// Nothing for an empty text, or an error.
fn parse_port(text: &str) -> Result<Option<u16>, ()> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let is_number = text.bytes().all(|digit| digit.is_ascii_digit());
    text.parse().ok().filter(|port| is_number && *port > 0).map(Some).ok_or(())
}

#[component]
pub fn CreateQKeyDialog() -> Element {
    let name = use_signal(String::new);
    let port = use_signal(String::new);
    let mut cover_mode = use_signal(|| "auto");
    let mut cover_name = use_signal(|| COVER_NAMES[0]);
    let mut is_advanced = use_signal(|| false);
    let mut stealth = use_signal(|| "dynamic");
    let mut fec = use_signal(|| "auto");
    let mut is_busy = use_signal(|| false);
    let is_valid = parse_port(&port.read()).is_ok()
        && !name.read().trim().chars().any(|letter| letter.is_ascii_control());
    let create = move |event: FormEvent| async move {
        event.prevent_default();
        let Ok(port) = parse_port(&port.peek()) else { return };
        if !is_valid || is_busy() {
            return;
        }
        is_busy.set(true);
        let name = name.peek().trim().to_owned();
        let is_fixed = *cover_mode.peek() == "manual";
        let is_advanced = *is_advanced.peek();
        let request = QKeyRequest {
            name: Some(name.clone()).filter(|name| !name.is_empty()),
            port,
            sni_strategy: match *cover_mode.peek() {
                "manual" => SniStrategy::Fixed,
                "off" => SniStrategy::Off,
                _ => SniStrategy::AutoRotating,
            },
            sni_domain: is_fixed.then(|| (*cover_name.peek()).to_owned()),
            stealth: is_advanced.then(|| (*stealth.peek()).to_owned()),
            fec: is_advanced.then(|| (*fec.peek()).to_owned()),
        };
        match api::post::<IssuedQKey>("/api/qkey", &request).await {
            Ok(issued) => {
                notify(
                    Tone::Success,
                    if name.is_empty() {
                        "QKey created".to_owned()
                    } else {
                        format!("QKey created: {name}")
                    },
                );
                spawn_forever(read_list());
                *DIALOG.write() = Some(OpenDialog::IssuedQKey(issued, name));
            }
            Err(error) => {
                report_failed(&error, "QKey could not be created");
                is_busy.set(false);
            }
        }
    };
    const NAME: &str = "text-[11px] font-semibold text-black dashboard-heading-sans";
    const LINE: &str = "flex items-center justify-between";
    rsx! {
        Dialog { title: "Generate QKey", class: "w-[340px]", onclose: |()| close_dialog(),
            form { class: "contents", onsubmit: create,
                div { class: "dialog-header-pad", DialogTitle { "Generate QKey" } }
                div { class: "dialog-body-pad space-y-3",
                    Field { id: "input-name-of-the-connection", label: "Name of the Connection", value: name, max: MAX_NAME, selected: true }
                    Field { id: "input-port", label: "Port [1-65535]", value: port, max: PORT_DIGITS }
                    div { class: "space-y-2",
                        div { class: LINE,
                            div { class: NAME, "Cover SNI" }
                            Select { label: "Cover SNI mode", options: COVER_MODES.to_vec(), value: cover_mode(), class: "w-[120px]", onchange: move |mode| cover_mode.set(mode) }
                        }
                        if cover_mode() == "manual" {
                            div { class: "unfold",
                                div { class: "space-y-2",
                                    Select {
                                        label: "Fixed SNI domain",
                                        options: COVER_NAMES.map(|name| (name, name)).to_vec(),
                                        value: cover_name(),
                                        class: "w-full",
                                        max_height: 180,
                                        onchange: move |name| cover_name.set(name),
                                    }
                                    p { class: "text-[10px] text-black leading-relaxed", "Select a fixed allowlisted cover-SNI domain." }
                                }
                            }
                        }
                    }
                    div { class: "space-y-2",
                        button {
                            r#type: "button",
                            onclick: move |_| is_advanced.toggle(),
                            class: "{LINE} w-full {NAME} cursor-pointer",
                            span { "Advanced" }
                            span { class: "text-[10px] text-black/50", if is_advanced() { "Hide" } else { "Show" } }
                        }
                        if is_advanced() {
                            div { class: "unfold",
                                div { class: "space-y-2.5",
                                    div { class: LINE,
                                        div { class: NAME, "Stealth" }
                                        Select { label: "Stealth mode", options: STEALTH_MODES.to_vec(), value: stealth(), class: "w-[120px]", onchange: move |mode| stealth.set(mode) }
                                    }
                                    div { class: LINE,
                                        div { class: NAME, "FEC" }
                                        Select { label: "FEC mode", options: FEC_MODES.to_vec(), value: fec(), class: "w-[120px]", onchange: move |mode| fec.set(mode) }
                                    }
                                }
                            }
                        }
                    }
                }
                div { class: "dialog-footer-pad",
                    Button { class: "flex-1", disabled: is_busy(), onclick: |_| soon(None), "Cancel" }
                    Button { kind: ButtonKind::Primary, submits: true, class: "flex-1 min-w-[108px]", disabled: !is_valid, busy: is_busy(), "Generate" }
                }
            }
        }
    }
}

/// Shows a new QKey for the only time.
#[component]
pub fn IssuedQKeyDialog(issued: IssuedQKey, name: String) -> Element {
    let mut is_copied = use_signal(|| false);
    let qkey = use_signal(|| issued.qkey.clone());
    rsx! {
        Dialog { title: "Issued QKey", class: "w-[380px]", onclose: |()| close_dialog(),
            div { class: "dialog-header-pad", DialogTitle { "Issued QKey" } }
            div { class: "dialog-body-pad space-y-3",
                div { class: "text-[11px] leading-relaxed text-black", "This credential is shown only once. Save it now before closing this dialog." }
                if !name.is_empty() {
                    div { class: "inline-flex items-center rounded-md glass-nav-pill px-2.5 py-1 text-[11px] font-medium text-black",
                        span { class: "truncate", "{name}" }
                    }
                }
                div { class: "rounded-lg border border-edge/70 bg-white/70 px-3 py-2.5 text-[11px] leading-relaxed text-black mono break-all", "{qkey}" }
                div { class: "text-[10px] leading-relaxed text-black/65", {describe(issued.created_at, issued.expires_at, None, None)} }
            }
            div { class: "dialog-footer-pad",
                Button { class: "flex-1", onclick: |_| soon(None), "Done" }
                Button {
                    class: "min-w-[120px] flex-1",
                    onclick: move |_| async move {
                        is_copied.set(copy_text(&qkey.peek()).await);
                        sleep(COPIED_FOR).await;
                        is_copied.set(false);
                    },
                    CopyLabel { text: "Copy QKey", is_copied: is_copied() }
                }
            }
        }
    }
}

/// Turns into a check mark for a moment. The hidden text keeps the width.
#[component]
pub fn CopyLabel(text: &'static str, is_copied: bool) -> Element {
    rsx! {
        span { class: "inline-grid [&>*]:[grid-area:1/1]",
            for is_copied in [is_copied] {
                span { key: "{is_copied}", class: "inline-flex items-center justify-center qf-enter-lift",
                    if is_copied {
                        Icon { shape: IconShape::Check, class: "h-3.5 w-3.5" }
                    } else {
                        "{text}"
                    }
                }
            }
            span { "aria-hidden": "true", class: "invisible", "{text}" }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_is_a_number_or_missing() {
        assert_eq!(
            [parse_port(""), parse_port(" 443 "), parse_port("65535")],
            [Ok(None), Ok(Some(443)), Ok(Some(65535))]
        );
        assert_eq!(["0", "65536", "+1", "x"].map(parse_port), [Err(()); 4]);
    }
}
