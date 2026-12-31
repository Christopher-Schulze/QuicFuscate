//! What the QKey of a tunnel says about its connection, in the words of the interface.
use qf_ui_contracts::desktop::{ParsedQKey, PersistedTunnel};
use serde::Deserialize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub stealth: String,
    pub fec: String,
    pub congestion_control: &'static str,
    pub mtu: String,
    pub sni: String,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            stealth: "dynamic".to_owned(),
            fec: "auto".to_owned(),
            congestion_control: congestion_control(""),
            mtu: tunnel_mtu(""),
            sni: UNKNOWN_SNI.to_owned(),
        }
    }
}

const UNKNOWN_SNI: &str = "QKey Policy";

/// Settings that a QKey carries as JSON text.
#[derive(Default, Deserialize)]
#[serde(default)]
struct Extra {
    mtu: Option<String>,
    cc: Option<String>,
    df_sni_mode: Option<String>,
    df_sni_domain: Option<String>,
}

fn mode(raw: Option<&str>) -> String {
    let mode = raw.unwrap_or_default().trim().to_ascii_lowercase();
    if mode.is_empty() {
        "auto".to_owned()
    } else {
        mode
    }
}

fn congestion_control(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "server" | "bbr3" => "BBR3",
        "reno" => "RENO",
        "cubic" => "CUBIC",
        "bbr2" => "BBR2",
        _ => "Custom",
    }
}

fn tunnel_mtu(raw: &str) -> String {
    let mtu = raw.trim();
    let is_number = !mtu.is_empty() && mtu.bytes().all(|digit| digit.is_ascii_digit());
    if is_number { mtu } else { "1200" }.to_owned()
}

impl From<ParsedQKey> for Policy {
    fn from(qkey: ParsedQKey) -> Self {
        let extra: Extra = qkey
            .extra
            .as_deref()
            .and_then(|extra| serde_json::from_str(extra).ok())
            .unwrap_or_default();
        let own_name = if qkey.sni.trim().is_empty() { UNKNOWN_SNI } else { qkey.sni.trim() };
        let fixed_name =
            extra.df_sni_domain.as_deref().map(str::trim).filter(|name| !name.is_empty());
        let sni = match extra
            .df_sni_mode
            .as_deref()
            .map(|mode| mode.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("auto_rotating") => "Auto [Rotating]",
            Some("fixed") => fixed_name.unwrap_or(own_name),
            _ => own_name,
        };
        Self {
            stealth: mode(qkey.stealth.as_deref()),
            fec: mode(qkey.fec.as_deref()),
            congestion_control: congestion_control(extra.cc.as_deref().unwrap_or_default()),
            mtu: tunnel_mtu(extra.mtu.as_deref().unwrap_or_default()),
            sni: sni.to_owned(),
        }
    }
}

pub fn fec_is_off(mode: &str) -> bool {
    matches!(mode.trim().to_ascii_lowercase().as_str(), "off" | "zero")
}

/// The key that decides the policy: the exit of a circuit, otherwise the only one.
pub fn deciding_qkey(tunnel: &PersistedTunnel) -> &str {
    let exit = tunnel.circuit.as_ref().and_then(|circuit| circuit.hops.last());
    exit.map_or(tunnel.qkey.as_str(), |hop| hop.qkey.as_str()).trim()
}

/// The key of the first server that is contacted.
pub fn entry_qkey(tunnel: &PersistedTunnel) -> &str {
    let entry = tunnel.circuit.as_ref().and_then(|circuit| circuit.hops.first());
    entry.map_or(tunnel.qkey.as_str(), |hop| hop.qkey.as_str()).trim()
}

/// A tunnel can connect only when every hop has its key.
pub fn has_every_qkey(tunnel: &PersistedTunnel) -> bool {
    let complete = |circuit: &qf_ui_contracts::desktop::PersistedCircuit| {
        !circuit.hops.is_empty() && circuit.hops.iter().all(|hop| !hop.qkey.trim().is_empty())
    };
    match &tunnel.circuit {
        Some(circuit) => {
            complete(circuit) && tunnel.alternate_circuit.as_ref().is_none_or(complete)
        }
        None => !tunnel.qkey.trim().is_empty(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn qkey(extra: Option<&str>) -> ParsedQKey {
        ParsedQKey {
            qkey_id: "0123456789ab".to_owned(),
            remote: "h:1".to_owned(),
            sni: " cdn.example.com ".to_owned(),
            has_token: true,
            stealth: Some(" Stealth ".to_owned()),
            fec: None,
            extra: extra.map(str::to_owned),
        }
    }

    #[test]
    fn a_policy_shows_what_the_qkey_says_and_the_defaults_otherwise() {
        let plain = Policy::from(qkey(None));
        assert_eq!(
            (
                plain.stealth.as_str(),
                plain.fec.as_str(),
                plain.congestion_control,
                plain.mtu.as_str()
            ),
            ("stealth", "auto", "BBR3", "1200")
        );
        assert_eq!(plain.sni, "cdn.example.com");
        let full = Policy::from(qkey(Some(
            r#"{"mtu":"1400","cc":"CUBIC","df_sni_mode":"fixed","df_sni_domain":"a.example"}"#,
        )));
        assert_eq!(
            (full.congestion_control, full.mtu.as_str(), full.sni.as_str()),
            ("CUBIC", "1400", "a.example")
        );
        assert_eq!(
            Policy::from(qkey(Some(r#"{"df_sni_mode":"auto_rotating"}"#))).sni,
            "Auto [Rotating]"
        );
        assert_eq!(Policy::from(qkey(Some("not json"))), plain);
    }
}
