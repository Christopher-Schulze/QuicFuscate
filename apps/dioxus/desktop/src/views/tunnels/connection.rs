use super::chart::ThroughputChart;
use super::{CountryPill, ValuePill};
use crate::engine;
use crate::policy::{fec_is_off, has_every_qkey, Policy};
use crate::state::{
    selected_tunnel, tunnel_state, Throughput, TunnelState, BUSY_TUNNEL, LIVE, POLICIES,
};
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use qf_ui_shared::{format, Button, ButtonKind, Icon, IconShape};

const NOTHING: &str = "-";
/// Loss in percent that deserves attention.
const HIGH_LOSS: f64 = 3.0;

fn first_filled(names: [Option<&str>; 4]) -> String {
    names
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|name| !name.is_empty())
        .unwrap_or(NOTHING)
        .to_owned()
}

/// State, measurements and controls of the selected tunnel.
#[component]
pub fn ConnectionPanel() -> Element {
    let tunnel = selected_tunnel();
    let state = tunnel.as_ref().map(|tunnel| tunnel_state(&tunnel.id)).unwrap_or_default();
    let policy = tunnel
        .as_ref()
        .and_then(|tunnel| POLICIES.read().get(&tunnel.id).cloned())
        .unwrap_or_default();
    let live = LIVE.read();
    let live = live
        .as_ref()
        .filter(|live| tunnel.as_ref().is_some_and(|tunnel| tunnel.id == live.tunnel_id));
    let stats = live.map(|live| &live.stats);
    let sni = tunnel.as_ref().map(|tunnel| {
        let measured = stats.and_then(|stats| stats.current_sni.as_deref());
        first_filled([
            measured,
            tunnel.debug_sni_override.as_deref(),
            Some(&tunnel.sni),
            Some(&policy.sni),
        ])
    });
    let (status, status_color) = match state {
        TunnelState::Active => ("Connected", "text-positive"),
        TunnelState::Activating => ("Connecting", "text-warning"),
        TunnelState::Deactivating => ("Stopping", "text-warning"),
        TunnelState::Inactive => ("Idle", "invisible"),
    };
    rsx! {
        section { class: "relative z-10 flex-none shrink-0 basis-[272px] h-[272px] max-h-[272px] min-h-[272px] overflow-hidden rounded-[14px] glass-pane-pill px-4 py-3",
            div { class: "flex h-full flex-col overflow-hidden",
                div { class: "shrink-0 h-[32px] flex items-center justify-between gap-2 min-w-0 relative",
                    div { class: "flex items-center gap-1.5 min-w-0 overflow-hidden",
                        if let Some(tunnel) = &tunnel {
                            CountryPill { country_code: tunnel.country_code.clone() }
                            span { class: "min-w-0 truncate text-[12px] font-semibold text-black dashboard-heading-sans", "{tunnel.name}" }
                        } else {
                            span { class: "text-[12px] font-semibold text-black/30 dashboard-heading-sans", "No tunnel selected" }
                        }
                    }
                    span { class: "text-[10px] font-semibold shrink-0 min-w-[52px] text-right tabular-nums {status_color}", "{status}" }
                    div {
                        "aria-hidden": "true",
                        class: "absolute bottom-0 left-0 right-0 h-px bg-gradient-to-r from-black/[0.09] via-black/[0.05] to-transparent pointer-events-none",
                    }
                }
                div { class: "grid flex-1 min-h-0 grid-cols-[200px_1fr] items-stretch gap-2.5 pt-2",
                    div { class: "min-w-0 flex flex-col justify-between",
                        div { class: "flex flex-col items-start gap-[5px]",
                            if let (Some(tunnel), Some(sni)) = (&tunnel, sni) {
                                ValuePill { name: "IP", value: tunnel.remote.clone(), title: tunnel.remote.clone(), class: "max-w-full" }
                                ValuePill { name: "SNI", value: sni.clone(), title: sni, class: "max-w-full" }
                                div { class: "flex items-center gap-[5px]",
                                    ValuePill { name: "CC", value: policy.congestion_control, class: "max-w-full" }
                                    ValuePill { name: "MTU", value: policy.mtu.clone(), class: "max-w-full" }
                                }
                            }
                        }
                        Modes {
                            has_tunnel: tunnel.is_some(),
                            stealth: stats.map(|stats| stats.stealth_mode.trim().to_owned()),
                            fec: stats.map(|stats| stats.fec_mode.clone()),
                            fec_activity: stats.map_or(0.0, |stats| stats.fec_activity_percent),
                            loss: stats.map(|stats| stats.loss_percent),
                            policy,
                        }
                        Controls {
                            state,
                            has_qkey: tunnel.as_ref().is_some_and(has_every_qkey),
                            parallel_circuits: tunnel.as_ref().and_then(|tunnel| tunnel.circuit.as_ref()).map(|circuit| circuit.max_parallel_circuits),
                        }
                    }
                    Measurements {
                        state,
                        throughput: live.and_then(|live| live.throughput),
                        uptime: stats.map(|stats| stats.uptime_secs),
                        latency: stats.map(|stats| stats.latency_ms),
                        transferred: stats.map(|stats| (stats.bytes_in, stats.bytes_out)),
                    }
                }
            }
        }
    }
}

/// How the connection hides itself and repairs losses.
#[component]
fn Modes(
    has_tunnel: bool,
    policy: Policy,
    stealth: Option<String>,
    fec: Option<String>,
    fec_activity: f64,
    loss: Option<f64>,
) -> Element {
    let is_dynamic = policy.stealth == "dynamic";
    let running = stealth.filter(|mode| !mode.is_empty()).unwrap_or_else(|| policy.stealth.clone());
    let stealth = match running.as_str() {
        _ if !has_tunnel => NOTHING,
        // The dynamic mode starts with this one until the engine names another.
        "dynamic" if is_dynamic => "performance",
        other => other,
    };
    let fec_off = fec_is_off(&policy.fec) || fec.as_deref().is_some_and(fec_is_off);
    let activity = if has_tunnel && !fec_off {
        format!("{:.1}%", fec_activity.clamp(0.0, 100.0))
    } else {
        NOTHING.to_owned()
    };
    const BADGE: &str = "absolute right-1.5 top-[6px] inline-flex h-[13px] items-center justify-center rounded-[4px] border text-[7px] leading-none border-[rgba(255,255,255,0.82)] bg-white/82 shadow-[inset_0_1px_0_rgba(255,255,255,0.86),0_1px_2px_rgba(18,26,44,0.12)]";
    const HALF: &str =
        "relative flex-1 min-w-0 px-2.5 pt-[8px] pb-[8px] flex flex-col overflow-hidden";
    const NAME: &str =
        "text-[9px] font-semibold text-black tracking-[0.03em] leading-none truncate";
    const VALUE: &str =
        "mt-auto w-full text-[10px] font-semibold text-center text-[#6366f1] leading-none";
    rsx! {
        div { class: "relative h-[64px] w-full rounded-[10px] border border-[rgba(255,255,255,0.82)] bg-white/72 shadow-[inset_0_1px_0_rgba(255,255,255,0.88),0_1px_3px_rgba(18,26,44,0.08)] flex overflow-hidden",
            div { class: HALF,
                if has_tunnel && is_dynamic {
                    span { class: "{BADGE} min-w-[13px] px-[2px] font-bold text-[rgb(22,163,74)]", "D" }
                }
                span { class: "{NAME} pr-4", "Stealth Mode" }
                span { class: "{VALUE} truncate", "{stealth}" }
                span { "aria-hidden": "true", class: "mt-[3px] flex items-center justify-center gap-[2px] leading-none invisible",
                    span { class: "text-[7px] font-semibold", "-" }
                }
            }
            div { "aria-hidden": "true", class: "w-px self-stretch my-[10px] bg-gradient-to-b from-transparent via-black/[0.09] to-transparent shrink-0" }
            div { class: HALF,
                if has_tunnel {
                    span { class: "{BADGE} min-w-[18px] px-1 font-semibold text-black/65", if fec_off { "Off" } else { "Auto" } }
                }
                span { class: "{NAME} pr-6", "FEC" }
                span { class: "{VALUE} tabular-nums", "{activity}" }
                span { class: "mt-[3px] flex items-center justify-center gap-[2px] leading-none", class: if loss.is_none() { "invisible" },
                    span { class: "text-[7px] font-semibold text-black/38", "Loss" }
                    span {
                        class: "text-[8px] font-semibold tabular-nums",
                        class: if loss.is_some_and(|loss| loss > HIGH_LOSS) { "text-warning" } else { "text-black/55" },
                        {loss.map_or_else(|| NOTHING.to_owned(), |loss| format!("{loss:.2}%"))}
                    }
                }
            }
        }
    }
}

#[component]
fn Controls(state: TunnelState, has_qkey: bool, parallel_circuits: Option<u8>) -> Element {
    let is_busy = BUSY_TUNNEL.read().is_some();
    let is_connected = state == TunnelState::Active;
    let text = match state {
        TunnelState::Inactive => "Connect",
        TunnelState::Activating => "Connecting",
        TunnelState::Active => "Disconnect",
        TunnelState::Deactivating => "Stopping",
    };
    let label = match (is_connected, has_qkey) {
        (true, _) => "Disconnect",
        (false, true) => "Connect",
        (false, false) => "Set QKey",
    };
    rsx! {
        div { class: "flex w-full gap-1.5",
            Button {
                kind: ButtonKind::Connect,
                class: "min-w-0 flex-1",
                label,
                disabled: state.is_changing() || !has_qkey || is_busy,
                onclick: |_| {
                    spawn_forever(engine::toggle_connection());
                },
                span { "{text}" }
            }
            if let Some(parallel_circuits) = parallel_circuits.filter(|_| is_connected) {
                Button {
                    kind: ButtonKind::Icon,
                    label: "Rotate circuit",
                    title: "Build a fresh circuit generation, verify readiness, then switch",
                    disabled: is_busy || parallel_circuits != 2,
                    onclick: |_| {
                        spawn_forever(engine::rotate_circuit());
                    },
                    Icon { shape: IconShape::RefreshCw, class: "h-3.5 w-3.5", stroke_width: 2.1 }
                }
            }
        }
    }
}

#[component]
fn Measurements(
    state: TunnelState,
    throughput: Option<Throughput>,
    uptime: Option<u64>,
    latency: Option<f64>,
    transferred: Option<(u64, u64)>,
) -> Element {
    let is_idle = state == TunnelState::Inactive;
    let light = match state {
        TunnelState::Active => "status-dot-active",
        TunnelState::Inactive => "status-dot-idle",
        TunnelState::Activating | TunnelState::Deactivating => "status-dot-changing",
    };
    let nothing = || NOTHING.to_owned();
    let rate = |rate: fn(Throughput) -> f64| {
        throughput.map_or_else(nothing, |throughput| format::bit_rate(rate(throughput)))
    };
    const CELL: &str = "flex items-center gap-1 justify-start overflow-hidden";
    const NUMBER: &str = "text-[9px] font-semibold tabular-nums truncate";
    rsx! {
        div { class: "w-full h-full flex flex-col rounded-[8px] border border-black/[0.06] bg-white/50 shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_1px_2px_rgba(18,26,44,0.05)] overflow-hidden",
            div { class: "shrink-0 h-[22px] flex items-center justify-between px-3 border-b border-black/[0.04]",
                span { class: "flex items-center gap-1.5",
                    Icon { shape: IconShape::Clock3, class: "w-[9px] h-[9px] text-black/55 shrink-0", stroke_width: 2.35 }
                    span { class: "text-[9px] font-semibold text-black/60 tabular-nums min-w-[38px]", {uptime.map_or_else(nothing, format::duration)} }
                }
                span { "aria-hidden": "true", class: "h-[8px] w-[8px] rounded-full shrink-0 transition-colors duration-300 {light}" }
            }
            div { class: "relative flex-1 min-h-0 overflow-hidden bg-[linear-gradient(180deg,rgba(255,255,255,0.95)_0%,rgba(250,249,255,0.85)_50%,rgba(248,246,254,0.8)_100%)]",
                ThroughputChart { throughput, is_active: !is_idle }
                div {
                    class: "absolute inset-0 flex items-center justify-center bg-[rgba(248,248,252,0.55)] transition-opacity duration-300 pointer-events-none",
                    class: if is_idle { "opacity-100" } else { "opacity-0" },
                    span { class: "text-[8px] font-semibold text-black/22 tracking-[0.08em] uppercase select-none", "No Signal" }
                }
            }
            div { class: "shrink-0 h-[22px] grid grid-cols-4 items-center px-2 border-t border-black/[0.04] bg-white/40",
                div { class: CELL,
                    span { class: "font-bold text-[10px] leading-none text-[rgba(99,102,241,0.82)] shrink-0", "↓" }
                    span { class: "{NUMBER} text-[rgba(99,102,241,0.9)]", {rate(|throughput| throughput.down)} }
                }
                div { class: CELL,
                    span { class: "font-bold text-[10px] leading-none text-[rgba(139,92,246,0.78)] shrink-0", "↑" }
                    span { class: "{NUMBER} text-[rgba(139,92,246,0.85)]", {rate(|throughput| throughput.up)} }
                }
                div { class: CELL,
                    Icon { shape: IconShape::Zap, class: "w-[9px] h-[9px] text-black fill-black shrink-0", stroke_width: 1.5 }
                    span { class: "{NUMBER} text-black/60", {latency.map_or_else(nothing, |latency| format!("{latency:.1} ms"))} }
                }
                div { class: CELL,
                    Icon { shape: IconShape::ArrowDownUp, class: "w-[9px] h-[9px] text-black shrink-0", stroke_width: 2.6 }
                    span { class: "{NUMBER} text-black/65", {transferred.map_or_else(nothing, |(down, _)| format::bytes(down))} }
                    span { class: "text-[8px] text-black/30 select-none shrink-0", "/" }
                    span { class: "{NUMBER} text-black/65", {transferred.map_or_else(nothing, |(_, up)| format::bytes(up))} }
                }
            }
        }
    }
}
