//! Keys that work everywhere except where a user types.
use crate::dialogs::open_soon;
use crate::engine;
use crate::state::{
    selected_tunnel, tunnel_state, OpenDialog, Tab, TunnelState, ACTIVE_TAB, DIALOG,
};
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use qf_ui_shared::browser::{listen, window};
use qf_ui_shared::{notify, Tone};
use wasm_bindgen::JsCast;
use web_sys::HtmlElement;

const HELP: &str = "Shortcuts: Cmd/Ctrl+1-4 navigate, Cmd/Ctrl+N new tunnel, Cmd/Ctrl+C connect, Cmd/Ctrl+D disconnect.";

fn is_typing(event: &web_sys::KeyboardEvent) -> bool {
    let target = event.target().and_then(|target| target.dyn_into::<HtmlElement>().ok());
    target.is_some_and(|target| {
        matches!(&*target.tag_name(), "INPUT" | "TEXTAREA") || target.is_content_editable()
    })
}

pub fn start() {
    let Some(window) = window() else { return };
    listen(&window, "keydown", |event: web_sys::KeyboardEvent| {
        if !(event.meta_key() || event.ctrl_key()) || is_typing(&event) {
            return;
        }
        let key = event.key().to_lowercase();
        let tab = match &*key {
            "2" => Tab::Configuration,
            "3" => Tab::Logs,
            "4" => Tab::About,
            "1" | "n" | "c" | "d" => Tab::Tunnels,
            "/" => {
                event.prevent_default();
                return notify(Tone::Info, HELP);
            }
            _ => return,
        };
        event.prevent_default();
        if *ACTIVE_TAB.peek() != tab {
            *ACTIVE_TAB.write() = tab;
        }
        match &*key {
            "n" => open_soon(OpenDialog::Create),
            "c" => {
                spawn_forever(engine::toggle_connection());
            }
            "d" => {
                if let Some(tunnel) = selected_tunnel()
                    .filter(|tunnel| tunnel_state(&tunnel.id) == TunnelState::Active)
                {
                    *DIALOG.write() = Some(OpenDialog::Disconnect(tunnel.id));
                }
            }
            _ => {}
        }
    });
}
