use crate::api;
use crate::state::{
    leave_unsaved, update, Tab, ACTIVE_TAB, LOGIN_PROBLEM, LOGIN_REQUIRED, PASSWORD_CHANGE_REQUIRED,
};
use crate::LOGO;
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use qf_ui_shared::{Icon, IconShape};

const TABS: [(Tab, &str, IconShape); 4] = [
    (Tab::Dashboard, "Dashboard", IconShape::LayoutDashboard),
    (Tab::Configuration, "Configuration", IconShape::SlidersHorizontal),
    (Tab::Logs, "Logs", IconShape::Terminal),
    (Tab::About, "About", IconShape::Info),
];
const LINE: &str = "w-full px-3 text-left text-[12px] flex items-center gap-2 transition-colors";
const ENTRY: &str = "relative z-[1] py-2 rounded-md";
pub const PILL_STYLE: &str = "background: rgba(255,255,255,0.65); backdrop-filter: blur(24px) saturate(200%); -webkit-backdrop-filter: blur(24px) saturate(200%); border: 1px solid rgba(255,255,255,0.60); box-shadow: inset 0 1px 0.5px rgba(255,255,255,0.55), 0 3px 10px rgba(0,0,0,0.06), 0 1px 2px rgba(0,0,0,0.03);";

async fn log_out() {
    if let Err(error) = api::act("/api/logout", &api::nothing()).await {
        update(&LOGIN_PROBLEM, error.explanation().map(str::to_owned));
    }
    update(&LOGIN_REQUIRED, true);
}

#[component]
pub fn Sidebar() -> Element {
    let is_locked = PASSWORD_CHANGE_REQUIRED();
    let active = ACTIVE_TAB();
    let index = TABS.iter().position(|(tab, ..)| *tab == active).unwrap_or(0);
    rsx! {
        nav {
            "aria-label": "Primary",
            class: "w-[152px] shrink-0 glass-sidebar px-3 py-4 flex flex-col h-full rounded-b-[16px] overflow-hidden",
            div { class: "h-3 shrink-0" }
            div { class: "px-2 pb-4 flex flex-col items-center justify-center gap-1",
                img {
                    src: LOGO,
                    alt: "QuicFuscate logo",
                    class: "h-[44px] w-[44px] object-contain select-none",
                    draggable: "false",
                }
            }
            div { class: "flex flex-col gap-1 relative flex-1",
                // As high as an entry, and moved down by its own height and the gap for each one above.
                div {
                    "aria-hidden": "true",
                    class: "{LINE} absolute z-0 left-0 right-0 rounded-lg py-[calc(var(--spacing)*2-1px)] pointer-events-none",
                    style: "transition: transform 340ms cubic-bezier(0.22, 1.36, 0.38, 1); will-change: top, opacity; {PILL_STYLE} transform: translateY(calc({index} * (100% + var(--spacing))))",
                    span { class: "invisible", "\u{a0}" }
                }
                for (tab, label, shape) in TABS {
                    button {
                        key: "{label}",
                        "aria-label": label,
                        disabled: is_locked && tab != Tab::Configuration,
                        onclick: move |_| {
                            if tab != *ACTIVE_TAB.peek() {
                                leave_unsaved("Leave without saving?", "Leave", Callback::new(move |()| *ACTIVE_TAB.write() = tab));
                            }
                        },
                        class: "{LINE} {ENTRY} cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed",
                        class: if tab == active { "text-text-primary font-semibold" } else { "text-text-secondary" },
                        Icon {
                            shape,
                            class: "relative z-10 h-[14px] w-[14px] opacity-80",
                            stroke_width: if tab == active { 2.0 } else { 1.6 },
                        }
                        span { class: "relative z-10", "{label}" }
                    }
                }
                button {
                    onclick: |_| {
                        leave_unsaved("Leave without saving?", "Leave", Callback::new(|()| {
                            spawn_forever(log_out());
                        }));
                    },
                    class: "{LINE} {ENTRY} cursor-pointer text-text-secondary",
                    Icon { shape: IconShape::Power, class: "h-[14px] w-[14px] opacity-80" }
                    span { "Logout" }
                }
            }
        }
    }
}
