use super::{CountryPill, ValuePill, PILL};
use crate::endpoint::Endpoint;
use crate::policy::{fec_is_off, Policy};
use crate::state::{update, OpenDialog, DIALOG, SELECTED};
use dioxus::prelude::*;
use qf_ui_contracts::desktop::PersistedTunnel;
use qf_ui_shared::{start_ripple, Icon, IconShape, Ripple, RippleColor};

/// One saved tunnel. A press selects it.
#[component]
pub fn TunnelCard(tunnel: PersistedTunnel, is_selected: bool, policy: Policy) -> Element {
    let mut card_ripple = use_signal(Vec::new);
    let mut settings_ripple = use_signal(Vec::new);
    let id = use_signal(|| tunnel.id.clone());
    let sni = if tunnel.sni.is_empty() {
        Endpoint::parse(&tunnel.remote).map_or_else(|| "-".to_owned(), |endpoint| endpoint.host)
    } else {
        tunnel.sni
    };
    let values = [
        ("Stealth", policy.stealth.as_str()),
        ("FEC", if fec_is_off(&policy.fec) { "Off" } else { "Auto" }),
        ("CC", policy.congestion_control),
        ("MTU", policy.mtu.as_str()),
    ];
    rsx! {
        div { "data-tunnel-card": "", "data-tunnel-id": "{id}", class: "relative h-full text-left tunnel-card-shell",
            button {
                r#type: "button",
                "data-selected": is_selected.then_some("true"),
                onclick: move |_| update(&SELECTED, Some(id())),
                onpointerdown: move |event| start_ripple(&mut card_ripple, &event, RippleColor::Light),
                class: "relative z-10 flex h-full w-full flex-col overflow-hidden rounded-[12px] glass-pane-pill px-3 py-3 cursor-pointer text-left",
                div { class: "relative min-w-0 w-full flex h-full flex-col justify-between pr-[40px]",
                    div { class: "flex items-start gap-2",
                        div { class: "min-w-0",
                            div { class: "text-[12px] font-semibold text-black dashboard-heading-sans truncate pl-1", "{tunnel.name}" }
                            div { class: "mt-1 flex items-center gap-1.5 min-w-0",
                                CountryPill { country_code: tunnel.country_code }
                                ValuePill { name: "IP", value: tunnel.remote }
                            }
                            div { class: "mt-1 flex items-center gap-1.5 min-w-0", ValuePill { name: "SNI", value: sni } }
                        }
                    }
                    div { class: "flex items-end gap-2 pt-1",
                        div { class: "pb-0.5 flex items-center gap-1.5 min-w-0",
                            span { class: "{PILL} max-w-full gap-1 text-[9px]",
                                for (index, (name, value)) in values.into_iter().enumerate() {
                                    if index > 0 {
                                        span { class: "text-black/20", "|" }
                                    }
                                    span { class: "text-[8px] font-bold text-black/50", "{name}" }
                                    span { class: "font-semibold text-black", "{value}" }
                                }
                            }
                        }
                    }
                }
                Ripple { circles: card_ripple }
            }
            span {
                class: "absolute right-[16px] top-[12px] z-20 flex h-[20px] w-[20px] items-center justify-center pointer-events-none",
                class: if is_selected { "mark-enter" } else { "mark-leave" },
                span {
                    class: "absolute h-[18px] w-[18px] rounded-[7px] bg-[rgba(95,103,246,0.22)] blur-[1px]",
                    class: if is_selected { "mark-glow-enter" } else { "mark-glow-leave" },
                }
                span { class: "tunnel-card-indicator", class: if is_selected { "mark-dot-enter" } else { "mark-dot-leave" } }
            }
            button {
                r#type: "button",
                "aria-label": "Open configuration",
                title: "Configuration",
                onclick: move |_| *DIALOG.write() = Some(OpenDialog::Configure(id())),
                onpointerdown: move |event| start_ripple(&mut settings_ripple, &event, RippleColor::Light),
                class: "absolute right-[16px] bottom-[12px] z-20 shrink-0 inline-flex h-[20px] w-[20px] items-center justify-center overflow-hidden rounded-[7px] cursor-pointer border border-[rgba(255,255,255,0.76)] bg-[rgba(255,255,255,0.75)] shadow-[inset_0_1px_0_rgba(255,255,255,0.85),0_1px_2px_rgba(18,26,44,0.08)]",
                Icon { shape: IconShape::SlidersHorizontal, class: "h-[10px] w-[10px] text-black" }
                Ripple { circles: settings_ripple }
            }
        }
    }
}
