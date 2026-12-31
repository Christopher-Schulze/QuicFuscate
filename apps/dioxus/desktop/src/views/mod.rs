mod about;
mod configuration;
mod logs;
mod tunnels;

use crate::state::{Tab, ACTIVE_TAB};
use about::AboutView;
use configuration::ConfigurationView;
use dioxus::prelude::*;
use logs::LogsView;
use tunnels::TunnelsView;

/// A view on the stage. It stays until it has faded out.
#[derive(Clone, Copy, PartialEq)]
struct Shown {
    id: usize,
    tab: Tab,
    leaving: bool,
}

/// Shows the view of the active tab and fades between two views.
#[component]
pub fn Views() -> Element {
    let mut shown = use_signal(|| vec![Shown { id: 0, tab: *ACTIVE_TAB.peek(), leaving: false }]);
    use_effect(move || {
        let tab = ACTIVE_TAB();
        let mut views = shown.write();
        let next = views.last().map_or(0, |view| view.id + 1);
        if views.last().is_some_and(|view| view.tab == tab) {
            return;
        }
        // Only the last view fades out, however fast the tabs change.
        views.retain(|view| !view.leaving);
        for view in views.iter_mut() {
            view.leaving = true;
        }
        views.push(Shown { id: next, tab, leaving: false });
    });
    rsx! {
        div { class: "relative flex-1 min-h-0",
            for view in shown() {
                div {
                    key: "{view.id}",
                    class: "absolute inset-0 flex flex-col",
                    class: if view.leaving { "qf-leave-fade" } else { "qf-enter-fade" },
                    // It can be seen for a moment, but no longer used.
                    inert: view.leaving.then_some("true"),
                    // Animations inside of the view arrive here as well.
                    onanimationend: move |event| {
                        if view.leaving && event.animation_name() == "qf-fade-out" {
                            shown.write().retain(|each| each.id != view.id);
                        }
                    },
                    match view.tab {
                        Tab::About => rsx! { AboutView {} },
                        Tab::Tunnels => rsx! { TunnelsView {} },
                        Tab::Configuration => rsx! { ConfigurationView {} },
                        Tab::Logs => rsx! { LogsView {} },
                    }
                }
            }
        }
    }
}
