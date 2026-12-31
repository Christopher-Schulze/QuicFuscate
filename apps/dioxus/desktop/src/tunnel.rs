//! Making and adding saved tunnels.
use crate::state::{SELECTED, TUNNELS};
use qf_ui_contracts::desktop::PersistedTunnel;
use qf_ui_shared::browser::window;

pub fn new_tunnel(name: &str, remote: String, sni: String) -> PersistedTunnel {
    let id = window().and_then(|window| window.crypto().ok()).map(|crypto| crypto.random_uuid());
    PersistedTunnel {
        id: id.unwrap_or_else(|| format!("tunnel-{}", js_sys::Date::now())),
        name: name.to_owned(),
        remote,
        sni,
        qkey: String::new(),
        created_at: js_sys::Date::now() as u64,
        country_code: None,
        location: None,
        has_token: false,
        debug_sni_override: None,
        circuit: None,
        alternate_circuit: None,
    }
}

/// Add a tunnel and select it.
pub fn add_tunnel(tunnel: PersistedTunnel) {
    *SELECTED.write() = Some(tunnel.id.clone());
    TUNNELS.write().push(tunnel);
}
