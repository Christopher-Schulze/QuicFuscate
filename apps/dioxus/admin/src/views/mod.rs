mod configuration;
mod dashboard;
mod logs;

use crate::LOGO;
use dioxus::prelude::*;
use qf_ui_contracts::VERSION;
use qf_ui_shared::AboutContent;

pub use configuration::ConfigurationView;
pub use dashboard::DashboardView;
pub use logs::LogsView;

/// Name of the view, its actions and whether the server answers.
#[component]
fn ViewHeader(title: &'static str, is_online: bool, children: Element) -> Element {
    let (text, chip, light) = if is_online {
        ("Online", "text-positive", "bg-positive shadow-[0_0_10px_rgba(22,163,74,0.55)]")
    } else {
        ("Offline", "text-negative", "bg-negative shadow-[0_0_10px_rgba(220,38,38,0.55)]")
    };
    rsx! {
        div { class: "flex items-center justify-between",
            div { class: "text-[14px] font-bold text-text-primary", "{title}" }
            div { class: "flex items-center gap-2.5", "data-toast-anchor": "",
                {children}
                div { class: "status-chip dashboard-heading-sans {chip}",
                    span { class: "h-2 w-2 rounded-full {light}" }
                    "{text}"
                }
            }
        }
    }
}

#[component]
pub fn AboutView() -> Element {
    rsx! {
        div { class: "flex-1 h-full min-h-0 overflow-hidden",
            div { class: "flex h-[640px] w-[748px]",
                AboutContent { version: format!("v{VERSION}"), logo: LOGO }
            }
        }
    }
}
