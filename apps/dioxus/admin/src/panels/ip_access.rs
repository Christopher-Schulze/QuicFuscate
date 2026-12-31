use super::Panel;
use crate::api::{self, ApiError};
use crate::state::{report, report_failed, use_polling, OpenDialog, DIALOG};
use dioxus::prelude::*;
use qf_ui_contracts::admin::{Address, BlockedAddresses, Client};
use qf_ui_shared::{
    notify, start_ripple, use_presence, Icon, IconShape, Presence, Present, Ripple, RippleColor,
    Tone,
};
use std::collections::HashMap;
use std::time::Duration;

/// What is being done with an address. The lists already show the result.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Block,
    Unblock,
}

fn with_changes(mut blocked: Vec<String>, changes: &HashMap<String, Change>) -> Vec<String> {
    for (address, change) in changes {
        blocked.retain(|each| each != address);
        if *change == Change::Block {
            blocked.push(address.clone());
        }
    }
    blocked
}

const ROW: &str = "glass-firewall-row rounded-[10px] w-full px-3 py-[7px] flex items-center justify-between gap-2";
const ADDRESS: &str =
    "text-[11.5px] font-semibold dashboard-heading-sans tracking-[0.01em] truncate";
const NO_ENTRY: &str = "text-[11px] text-black/40 text-center py-4";

#[component]
pub fn IpAccessPanel() -> Element {
    // Missing until they were read once.
    let mut clients = use_signal(|| None::<Vec<Client>>);
    let mut blocked = use_signal(|| None::<Vec<String>>);
    let mut changes = use_signal(HashMap::<String, Change>::new);
    // Counts on with every change, so an answer from before a change is recognized.
    let mut edition = use_signal(|| 0_u32);
    let mut leaving = use_signal(Vec::<String>::new);
    let read_clients = move || async move {
        match api::get::<Vec<Client>>("/api/clients").await {
            Ok(answer) => clients.set(Some(answer)),
            Err(error) => {
                report(&error);
                clients.write().get_or_insert_default();
            }
        }
    };
    let read_blocked = move || async move {
        let asked = *edition.peek();
        let answer = api::get::<BlockedAddresses>("/api/blocked").await;
        if asked != *edition.peek() {
            return;
        }
        match answer {
            Ok(answer) => blocked.set(Some(with_changes(answer.ips, &changes.peek()))),
            Err(error) => {
                report(&error);
                blocked.write().get_or_insert_default();
            }
        }
    };
    use_polling(Duration::from_millis(5000), read_clients);
    use_polling(Duration::from_millis(5000), read_blocked);

    let change = use_callback(move |(address, change): (String, Change)| {
        if changes.peek().contains_key(&address) {
            return;
        }
        changes.write().insert(address.clone(), change);
        let before = blocked.peek().clone();
        blocked.set(before.clone().map(|blocked| with_changes(blocked, &changes.peek())));
        spawn(async move {
            let (path, done) = match change {
                Change::Block => ("/api/block", "Blocked"),
                Change::Unblock => ("/api/unblock", "Unblocked"),
            };
            match api::act(path, &Address { ip: address.clone() }).await {
                Ok(()) => notify(Tone::Success, format!("{done} {address}")),
                Err(error) => {
                    blocked.set(before);
                    crate::state::sign_in_again(Some(&error));
                }
            }
            changes.write().remove(&address);
            *edition.write() += 1;
            read_blocked().await;
        });
    });
    let kick = use_callback(move |client: Client| {
        if leaving.peek().contains(&client.id) {
            return;
        }
        leaving.write().push(client.id.clone());
        spawn(async move {
            let result: Result<(), ApiError> =
                api::act(&format!("/api/clients/{}/kick", client.id), &api::nothing()).await;
            match result {
                Ok(()) => {
                    notify(Tone::Success, format!("Disconnected {}", client.ip));
                    read_clients().await;
                }
                Err(error) => report_failed(&error, "Client could not be disconnected"),
            }
            leaving.write().retain(|id| *id != client.id);
        });
    });

    let mut shown_clients = use_presence(|client: &Client| client.id.as_str());
    let mut shown_blocked = use_presence(|address: &String| address.as_str());
    let is_loading = clients.read().is_none() || blocked.read().is_none();
    let blocked = blocked.read().clone().unwrap_or_default();
    let connected = clients
        .read()
        .clone()
        .unwrap_or_default()
        .into_iter()
        .filter(|client| !blocked.contains(&client.ip));
    let connected = shown_clients.update(connected);
    let blocked = shown_blocked.update(blocked);
    rsx! {
        Panel { title: "IP Access Control",
            div { class: "pane-body pt-3",
                if is_loading {
                    div { class: "space-y-2",
                        for (index, width) in ["w-full", "w-full", "w-full", "w-full", "w-full", "w-3/4"].into_iter().enumerate() {
                            div { key: "{index}", role: "status", "aria-label": "Loading", class: "animate-pulse rounded-md bg-surface-3 h-3 {width}" }
                        }
                    }
                } else if connected.is_empty() && blocked.is_empty() {
                    div { class: "text-[12px] font-medium text-black text-center py-8 opacity-50 flex items-center justify-center gap-2",
                        Icon { shape: IconShape::Activity, class: "w-4 h-4" }
                        "No IP activity detected"
                    }
                } else {
                    div { class: "grid grid-cols-2 gap-4",
                        Column { title: "Connected",
                            if connected.is_empty() {
                                div { class: NO_ENTRY, "No active connections" }
                            }
                            for Present { item: client, is_leaving } in connected {
                                ConnectedRow {
                                    key: "{client.id}",
                                    is_leaving,
                                    presence: shown_clients,
                                    is_kicked: leaving.read().contains(&client.id),
                                    client,
                                    onblock: move |address| change.call((address, Change::Block)),
                                    onkick: move |client| kick.call(client),
                                }
                            }
                        }
                        Column { title: "Blocked",
                            if blocked.is_empty() {
                                div { class: NO_ENTRY, "No blocked IPs" }
                            }
                            for Present { item: address, is_leaving } in blocked {
                                BlockedRow {
                                    key: "{address}",
                                    is_leaving,
                                    presence: shown_blocked,
                                    address,
                                    onunblock: move |address| change.call((address, Change::Unblock)),
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn Column(title: &'static str, children: Element) -> Element {
    rsx! {
        div { class: "flex flex-col min-h-[60px] max-h-[320px]",
            div { class: "text-[9px] uppercase tracking-[0.08em] font-semibold text-black/40 dashboard-heading-sans px-1 pb-1.5 shrink-0", "{title}" }
            div { class: "flex flex-col gap-1.5 overflow-y-auto overflow-x-hidden ip-scroll-col flex-1", {children} }
        }
    }
}

#[component]
fn ConnectedRow(
    client: Client,
    is_leaving: bool,
    presence: Presence<Client>,
    is_kicked: bool,
    onblock: EventHandler<String>,
    onkick: EventHandler<Client>,
) -> Element {
    let id = client.id.clone();
    let address = client.ip.clone();
    let kicked = client.clone();
    let opened = client.clone();
    rsx! {
        div {
            class: "{ROW}",
            class: if is_leaving { "address-leave" } else { "address-enter" },
            onanimationend: move |event| {
                if event.animation_name() == "address-shrink" {
                    presence.remove(&id);
                }
            },
            div { class: "flex items-center gap-2 min-w-0",
                div { class: "w-4 h-4 flex items-center justify-center shrink-0",
                    div { class: "w-2 h-2 rounded-full bg-cyan-400 pulse-signal" }
                }
                span { class: "{ADDRESS} text-black", "{client.ip}" }
            }
            div { class: "flex items-center gap-1 shrink-0",
                RowButton {
                    label: "Bandwidth settings",
                    title: "Bandwidth & Quota",
                    shape: IconShape::Gauge,
                    size: "w-[16px] h-[16px]",
                    color: "text-accent/60 hover:text-accent hover:shadow-[0_0_12px_rgba(124,58,237,0.20)]",
                    onclick: move |()| *DIALOG.write() = Some(OpenDialog::Bandwidth(opened.clone())),
                }
                RowButton {
                    label: "Disconnect client",
                    title: "Disconnect",
                    shape: IconShape::LogOut,
                    size: "w-[16px] h-[16px]",
                    color: "text-orange-500/60 hover:text-orange-500 hover:shadow-[0_0_12px_rgba(249,115,22,0.25)]",
                    is_busy: is_kicked,
                    onclick: move |()| onkick.call(kicked.clone()),
                }
                RowButton {
                    label: "Block IP",
                    shape: IconShape::ShieldAlert,
                    size: "w-[18px] h-[18px]",
                    color: "text-red-500/60 hover:text-red-500 hover:shadow-[0_0_12px_rgba(239,68,68,0.25)]",
                    onclick: move |()| onblock.call(address.clone()),
                }
            }
        }
    }
}

#[component]
fn BlockedRow(
    address: String,
    is_leaving: bool,
    presence: Presence<String>,
    onunblock: EventHandler<String>,
) -> Element {
    let id = address.clone();
    let unblocked = address.clone();
    rsx! {
        div {
            class: "{ROW}",
            class: if is_leaving { "address-leave" } else { "address-enter" },
            onanimationend: move |event| {
                if event.animation_name() == "address-shrink" {
                    presence.remove(&id);
                }
            },
            div { class: "flex items-center gap-2 min-w-0",
                div { class: "w-4 h-4 flex items-center justify-center shrink-0",
                    Icon { shape: IconShape::Lock, class: "w-4 h-4 text-red-500/75", stroke_width: 2.5 }
                }
                span { class: "{ADDRESS} text-black/40 line-through decoration-[rgba(0,0,0,0.35)] decoration-[1.5px]", "{address}" }
            }
            RowButton {
                label: "Unblock IP",
                shape: IconShape::ShieldCheck,
                size: "w-[18px] h-[18px]",
                color: "text-green-600/70 hover:text-green-600 hover:shadow-[0_0_12px_rgba(34,197,94,0.25)]",
                onclick: move |()| onunblock.call(unblocked.clone()),
            }
        }
    }
}

/// Small round-cornered button with only an icon.
#[component]
fn RowButton(
    label: &'static str,
    #[props(default)] title: Option<&'static str>,
    shape: IconShape,
    size: &'static str,
    color: &'static str,
    #[props(default)] is_busy: bool,
    onclick: EventHandler,
) -> Element {
    let mut ripple = use_signal(Vec::new);
    rsx! {
        button {
            r#type: "button",
            "aria-label": label,
            title,
            disabled: is_busy,
            onclick: move |_| onclick.call(()),
            onpointerdown: move |event| start_ripple(&mut ripple, &event, RippleColor::Matching),
            class: "relative w-8 h-8 rounded-[10px] flex items-center justify-center glass-pane-pill cursor-pointer overflow-hidden shrink-0 transition-all duration-200 ease-[cubic-bezier(0.22,1,0.36,1)] disabled:opacity-40 disabled:cursor-not-allowed {color}",
            if is_busy {
                div { class: "w-4 h-4 border-2 border-current border-t-transparent rounded-full animate-spin" }
            } else {
                Icon { shape, class: size }
            }
            Ripple { circles: ripple }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_change_is_kept_when_the_list_is_read_again() {
        let list = || vec!["a".to_owned(), "b".to_owned()];
        let changes = |entries: &[(&str, Change)]| {
            entries.iter().map(|(address, change)| ((*address).to_owned(), *change)).collect()
        };
        assert_eq!(with_changes(list(), &changes(&[("c", Change::Block)])), ["a", "b", "c"]);
        assert_eq!(with_changes(list(), &changes(&[("a", Change::Unblock)])), ["b"]);
        assert_eq!(with_changes(list(), &changes(&[("b", Change::Block)])), ["a", "b"]);
    }
}
