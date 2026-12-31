use dioxus::prelude::*;

#[component]
pub fn Switch(
    checked: bool,
    #[props(default)] disabled: bool,
    label: &'static str,
    onchange: EventHandler<bool>,
) -> Element {
    rsx! {
        button {
            r#type: "button",
            role: "switch",
            "aria-checked": "{checked}",
            "aria-label": label,
            disabled,
            onclick: move |_| onchange.call(!checked),
            class: "relative inline-flex h-[18px] w-[32px] shrink-0 rounded-full transition-[background-color,box-shadow] duration-260 ease-[cubic-bezier(0.22,1,0.36,1)] overflow-hidden",
            class: if disabled { "opacity-35 cursor-not-allowed" } else { "cursor-pointer" },
            class: if checked { "bg-accent shadow-[inset_0_1px_0_rgba(255,255,255,0.22),0_0_0_1px_rgba(99,102,241,0.28)]" } else { "bg-surface-4 shadow-[inset_0_1px_2px_rgba(0,0,0,0.08)]" },
            span {
                class: "absolute top-[2px] h-[14px] w-[14px] rounded-full bg-white transition-transform duration-260 ease-[cubic-bezier(0.22,1,0.36,1)] will-change-transform",
                class: if checked { "translate-x-[16px]" } else { "translate-x-[2px]" },
                style: "box-shadow: 0 1px 3px rgba(0,0,0,0.16), inset 0 1px 0 rgba(255,255,255,0.58);",
            }
        }
    }
}
