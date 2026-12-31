use dioxus::prelude::*;
use qf_ui_shared::{start_ripple, Button, ButtonKind, Icon, IconShape, Ripple, RippleColor};

/// A problem above the view. It offers what can be done about it.
#[component]
pub fn Banner(
    message: String,
    #[props(default)] ondismiss: Option<EventHandler>,
    /// Name and effect of up to two buttons.
    #[props(default)]
    actions: Vec<(&'static str, EventHandler)>,
) -> Element {
    let mut ripple = use_signal(Vec::new);
    rsx! {
        div { class: "flex justify-center w-full px-6 mb-4",
            div { class: "w-full max-w-[500px]",
                div {
                    role: "alert",
                    "aria-live": "assertive",
                    class: "relative isolate overflow-hidden flex items-start gap-3 rounded-xl border border-negative/30 bg-negative/5 px-4 py-3 shadow-[0_4px_12px_rgba(220,38,38,0.08)] backdrop-blur-md banner-enter",
                    Icon { shape: IconShape::CircleAlert, class: "h-4 w-4 text-negative shrink-0" }
                    div { class: "flex min-w-0 flex-1 flex-col gap-2.5",
                        span { class: "text-[12px] text-negative break-words", "{message}" }
                        if !actions.is_empty() {
                            div { class: "flex flex-wrap items-center gap-2",
                                for (index, (name, action)) in actions.into_iter().enumerate() {
                                    Button {
                                        key: "{name}",
                                        kind: if index == 0 { ButtonKind::Primary } else { ButtonKind::Dark },
                                        onclick: move |_| action.call(()),
                                        "{name}"
                                    }
                                }
                            }
                        }
                    }
                    if let Some(ondismiss) = ondismiss {
                        button {
                            r#type: "button",
                            "aria-label": "Dismiss error",
                            onclick: move |_| ondismiss.call(()),
                            onpointerdown: move |event| start_ripple(&mut ripple, &event, RippleColor::Light),
                            class: "relative overflow-hidden shrink-0 p-1 rounded-md text-negative/60 hover:text-negative hover:bg-negative/10 transition-colors cursor-pointer",
                            Icon { shape: IconShape::X, class: "h-3.5 w-3.5" }
                            Ripple { circles: ripple }
                        }
                    }
                }
            }
        }
    }
}
