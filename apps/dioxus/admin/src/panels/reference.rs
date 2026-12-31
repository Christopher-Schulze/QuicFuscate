use dioxus::prelude::*;

const STEALTH: [(&str, &str); 6] = [
    ("dynamic", "Starts like performance and escalates."),
    ("performance", "Cheap browser baseline. Costly stealth stays off."),
    ("stealth", "Balanced masking with adaptive padding."),
    ("Stealth MAX", "Aggressive anti-censorship and detection resistance."),
    ("manual", "Feature flags controlled explicitly."),
    ("off", "No stealth features."),
];
const CONGESTION_CONTROL: [(&str, &str); 3] = [
    ("Reno", "TCP New Reno (RFC 6582) - conservative AIMD baseline."),
    ("BBR2", "BBR v2 (IETF draft) - loss-aware model-based CC."),
    ("BBR3", "Stealth-BBR3 with browser profile shaping (recommended)."),
];

#[component]
fn Headline(text: &'static str) -> Element {
    rsx! {
        div { class: "text-[11px] font-bold tracking-[0.08em] text-accent/70 mb-2.5 dashboard-heading-sans", "{text}" }
    }
}

#[component]
fn Explanation(
    name: &'static str,
    text: &'static str,
    #[props(default = "w-[72px]")] width: &'static str,
) -> Element {
    rsx! {
        div { class: "flex items-baseline gap-1.5 py-[3px]",
            span { class: "text-[10px] font-semibold text-black/75 shrink-0 dashboard-heading-sans {width}", "{name}" }
            span { class: "text-[10px] text-black/40 leading-[14px] dashboard-heading-sans", "{text}" }
        }
    }
}

/// What the presets mean.
#[component]
pub fn ReferenceGuide() -> Element {
    rsx! {
        section { class: "rounded-xl glass",
            div { class: "px-5 pt-4 pb-4 dashboard-heading-sans",
                div { class: "flex items-center gap-2 mb-4",
                    div { class: "text-[11px] font-semibold text-black dashboard-heading-sans", "Reference Guide" }
                    div { class: "h-px flex-1 bg-edge/55" }
                }
                div { class: "grid grid-cols-2 gap-0",
                    div { class: "pr-5 border-r border-white/50",
                        Headline { text: "Stealth" }
                        for (name, text) in STEALTH {
                            Explanation { key: "{name}", name, text, width: "w-[92px]" }
                        }
                    }
                    div { class: "pl-5",
                        Headline { text: "Congestion Control" }
                        for (name, text) in CONGESTION_CONTROL {
                            Explanation { key: "{name}", name, text }
                        }
                    }
                }
                div { class: "grid grid-cols-2 gap-0 mt-3 pt-3 border-t border-white/50",
                    div { class: "pr-5 border-r border-white/50",
                        Headline { text: "FEC" }
                        Explanation { name: "Auto", text: "Adaptive FEC tunes redundancy." }
                    }
                    div { class: "pl-5",
                        div { class: "h-[22px] mb-1", "aria-hidden": "true" }
                        Explanation { name: "Off", text: "FEC fully deactivated." }
                    }
                }
            }
        }
    }
}
