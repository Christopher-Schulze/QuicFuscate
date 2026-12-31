use crate::state::{Tab, ACTIVE_TAB};
use crate::LOGO;
use dioxus::prelude::*;
use qf_ui_shared::{Icon, IconShape};

const TABS: [(Tab, &str, IconShape); 4] = [
    (Tab::Tunnels, "Tunnels", IconShape::Lock),
    (Tab::Configuration, "Configuration", IconShape::SlidersHorizontal),
    (Tab::Logs, "Logs", IconShape::Terminal),
    (Tab::About, "About", IconShape::Info),
];
const TAB_HEIGHT: usize = 32;
const TAB_GAP: usize = 4;
const PILL_STYLE: &str = "transition: top 340ms cubic-bezier(0.22, 1.36, 0.38, 1); background: rgba(255,255,255,0.65); backdrop-filter: blur(24px) saturate(200%); -webkit-backdrop-filter: blur(24px) saturate(200%); border: 1px solid rgba(255,255,255,0.60); box-shadow: inset 0 1px 0.5px rgba(255,255,255,0.55), 0 3px 10px rgba(0,0,0,0.06), 0 1px 2px rgba(0,0,0,0.03); will-change: top; transform: translateZ(0);";

#[component]
pub fn Sidebar() -> Element {
    let active = ACTIVE_TAB();
    let index = TABS.iter().position(|(tab, ..)| *tab == active).unwrap_or(0);
    let pill_top = index * (TAB_HEIGHT + TAB_GAP);
    rsx! {
        nav {
            "aria-label": "Primary",
            "data-ripple": "off",
            class: "w-[152px] shrink-0 glass-sidebar px-3 py-4 flex flex-col h-[calc(100%-13px)] self-start rounded-b-[16px] overflow-hidden",
            div { "data-tauri-drag-region": "", class: "h-3 shrink-0" }
            div { class: "px-2 pb-4 flex flex-col items-center justify-center gap-1",
                img {
                    src: LOGO,
                    alt: "QuicFuscate logo",
                    class: "h-[44px] w-[44px] object-contain select-none",
                    draggable: "false",
                }
            }
            div { class: "flex flex-col gap-1 relative flex-1",
                div {
                    class: "absolute left-0 right-0 h-[32px] rounded-lg pointer-events-none z-0",
                    style: "top: {pill_top}px; {PILL_STYLE}",
                }
                for (tab, label, shape) in TABS {
                    button {
                        key: "{label}",
                        "aria-label": label,
                        onclick: move |_| *ACTIVE_TAB.write() = tab,
                        class: "relative w-full px-3 py-2 rounded-md text-left text-[12px] h-[32px] cursor-pointer flex items-center gap-2 transition-colors z-[1]",
                        class: if tab == active { "text-text-primary font-semibold" } else { "text-text-secondary" },
                        Icon {
                            shape,
                            class: "relative z-10 h-[14px] w-[14px] opacity-80",
                            stroke_width: if tab == active { 2.0 } else { 1.6 },
                        }
                        span { class: "relative z-10", "{label}" }
                    }
                }
            }
        }
    }
}
