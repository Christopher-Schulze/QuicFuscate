mod card;
mod chart;
mod connection;

use crate::dialogs::open_soon;
use crate::state::{OpenDialog, POLICIES, SELECTED, TUNNELS};
use card::TunnelCard;
use connection::ConnectionPanel;
use dioxus::prelude::*;
use qf_ui_contracts::desktop::PersistedTunnel;
use qf_ui_shared::{use_presence, Button, ButtonKind, Present};

/// Small white capsule around a value.
pub const PILL: &str = "inline-flex items-center rounded-full border border-[rgba(255,255,255,0.60)] bg-[rgba(255,255,255,0.72)] px-2 py-0.5 shadow-[inset_0_1px_0_0.5px_rgba(255,255,255,0.55),0_3px_10px_rgba(0,0,0,0.06),0_1px_2px_rgba(0,0,0,0.03)] backdrop-blur-[24px] backdrop-saturate-[200%]";

/// A short name and its value inside of one capsule.
#[component]
pub fn ValuePill(
    name: &'static str,
    value: String,
    #[props(default)] class: &'static str,
    #[props(default)] title: Option<String>,
) -> Element {
    rsx! {
        span { title, class: "{PILL} gap-1.5 overflow-hidden {class}",
            span { class: "text-[8px] font-bold text-black/50 shrink-0", "{name}" }
            span { class: "min-w-0 truncate text-[9px] font-semibold text-black tabular-nums", "{value}" }
        }
    }
}

#[component]
pub fn CountryPill(country_code: Option<String>, #[props(default)] class: &'static str) -> Element {
    let flag = qf_ui_shared::format::flag(country_code.as_deref().unwrap_or_default());
    rsx! {
        span { class: "{PILL} shrink-0 gap-1 {class}",
            span { class: "text-[10px] leading-none", if flag.is_empty() { "🌐" } else { "{flag}" } }
            span { class: "text-[8px] font-semibold tracking-[0.08em] dashboard-heading-sans text-black/75",
                {country_code.unwrap_or_else(|| "XX".to_owned())}
            }
        }
    }
}

#[component]
pub fn TunnelsView() -> Element {
    let tunnels = TUNNELS.read();
    let mut presence = use_presence(|tunnel: &PersistedTunnel| tunnel.id.as_str());
    let shown = presence.update(tunnels.iter().cloned());
    rsx! {
        div { class: "flex flex-1 h-full min-h-0 overflow-x-hidden",
            div { class: "flex flex-col flex-1 min-h-0 pl-1",
                div { class: "px-5 pt-6 pb-3 flex items-center justify-between",
                    div { class: "flex items-center gap-3",
                        span { class: "text-lg font-bold text-black dashboard-heading-sans tracking-tight", "Tunnels" }
                        span {
                            class: "text-[10px] font-semibold text-black/75 tabular-nums inline-flex items-center rounded-md px-2 py-[1px] leading-none",
                            style: "background: rgba(255,255,255,0.65); backdrop-filter: blur(24px) saturate(200%); -webkit-backdrop-filter: blur(24px) saturate(200%); border: 1px solid rgba(255,255,255,0.60); box-shadow: inset 0 1px 0.5px rgba(255,255,255,0.55), 0 3px 10px rgba(0,0,0,0.06), 0 1px 2px rgba(0,0,0,0.03);",
                            "{tunnels.len()}"
                        }
                    }
                    div { class: "flex items-center gap-2",
                        Button {
                            kind: ButtonKind::Primary,
                            label: "Open tunnel composer",
                            onclick: |_| open_soon(OpenDialog::Create),
                            "Create"
                        }
                        Button { label: "Open QKey vault", onclick: |_| open_soon(OpenDialog::Import), "Import QKey" }
                    }
                }
                div { class: "flex-1 min-h-0 px-5 pb-[13px] flex flex-col gap-3",
                    div { class: "flex-1 min-h-0 overflow-y-auto overflow-x-hidden",
                        if shown.is_empty() {
                            div { class: "flex h-full flex-col items-center justify-center gap-1 px-4",
                                span { class: "text-[32px] font-light text-text-ghost/30 leading-none tabular-nums", "0" }
                                span { class: "text-[11px] font-semibold text-text-ghost dashboard-heading-sans", "Tunnels" }
                            }
                        } else {
                            div { class: "grid grid-cols-2 gap-3 auto-rows-[1fr]",
                                for (id, Present { item: tunnel, is_leaving }) in shown.into_iter().map(|each| (each.item.id.clone(), each)) {
                                    div {
                                        key: "{tunnel.id}",
                                        class: if is_leaving { "tunnel-leave" } else { "tunnel-enter" },
                                        onanimationend: move |event| {
                                            if event.animation_name() == "tunnel-shrink" {
                                                presence.remove(&id);
                                            }
                                        },
                                        TunnelCard {
                                            is_selected: SELECTED.read().as_deref() == Some(&*tunnel.id),
                                            policy: POLICIES.read().get(&tunnel.id).cloned().unwrap_or_default(),
                                            tunnel,
                                        }
                                    }
                                }
                            }
                        }
                    }
                    ConnectionPanel {}
                }
            }
        }
    }
}
