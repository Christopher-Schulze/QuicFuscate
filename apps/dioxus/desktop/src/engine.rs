//! The connection: what the engine reports, and everything a user can make it do.
use crate::host::{self, HostError};
use crate::policy::{deciding_qkey, entry_qkey, Policy};
use crate::state::{
    active_tunnel_id, change_tunnel, find_tunnel, selected_tunnel, set_tunnel_state, tunnel_state,
    update, Live, LogEntry, OpenDialog, Throughput, TunnelState, BUSY_TUNNEL, DIALOG, ERROR, LIVE,
    LOGS, MAX_LOG_ENTRIES, POLICIES, SELECTED, SETTINGS, TUNNELS, TUNNEL_STATES,
};
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use qf_ui_contracts::desktop::{
    BufferedLogLine, ConnectionStats, EngineConnectRequest, LogLevel, PersistedTunnel,
};
use qf_ui_shared::browser::{document, listen, monotonic_ms, page_is_visible, sleep, Interval};
use qf_ui_shared::{notify, Tone, ACTION_DELAY};
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

/// Longer gaps give no rate, for example after the computer slept.
const MAX_SAMPLE_GAP_MS: f64 = 5000.0;

/// The byte counters at one moment.
#[derive(Clone, Copy)]
struct Sample {
    at: f64,
    down: u64,
    up: u64,
}

#[derive(Default)]
struct Watch {
    /// Tunnel that the engine reported last.
    active: Option<String>,
    /// Changes with every new report, so a late answer to an older one can be told apart.
    revision: u64,
    report: String,
    sample: Option<Sample>,
    log_cursor: u64,
    /// Changes when the log is cleared.
    log_epoch: u64,
}

thread_local! {
    static WATCH: RefCell<Watch> = RefCell::default();
}

fn watch<T>(use_it: impl FnOnce(&mut Watch) -> T) -> T {
    WATCH.with_borrow_mut(use_it)
}

/// Ask the engine regularly for as long as the program runs. A hidden window asks nothing.
pub fn start() {
    if !host::is_available() {
        return;
    }
    repeat(Duration::from_millis(500), poll_status);
    repeat(Duration::from_millis(900), poll_stats);
    repeat(Duration::from_millis(350), poll_logs);
    if let Some(document) = document() {
        listen(&document, "visibilitychange", |_: web_sys::Event| {
            // A rate over the hidden time would be no present rate.
            forget_rate();
        });
    }
}

fn repeat<Poll: Future<Output = ()> + 'static>(
    period: Duration,
    poll: impl Fn() -> Poll + 'static,
) {
    spawn_forever(async move {
        let mut interval = Interval::new(period);
        loop {
            interval.tick().await;
            if page_is_visible() {
                poll().await;
            }
        }
    });
}

fn forget_rate() {
    watch(|watch| watch.sample = None);
    if LIVE.peek().as_ref().is_some_and(|live| live.throughput.is_some()) {
        if let Some(live) = LIVE.write().as_mut() {
            live.throughput = None;
        }
    }
}

async fn poll_status() {
    let status = match host::engine_status().await {
        Ok(status) => status,
        Err(HostError::Malformed(_)) => {
            *ERROR.write() = Some(
                "Engine status could not be read: the native response was malformed.".to_owned(),
            );
            return;
        }
        Err(HostError::Refused(_)) => return,
    };
    let report = format!("{}:{:?}:{:?}", status.state, status.active_tunnel_id, status.last_error);
    let connected =
        (status.state == "Connected").then(|| status.active_tunnel_id.clone()).flatten();
    watch(|watch| {
        if watch.report != report {
            watch.report = report;
            watch.revision += 1;
        }
        watch.active = status.active_tunnel_id;
    });
    let present = TUNNEL_STATES.peek().clone();
    let next: HashMap<String, TunnelState> = TUNNELS
        .peek()
        .iter()
        .map(|tunnel| {
            let state = match present.get(&tunnel.id) {
                // The action that changes it also reports its end.
                Some(state) if state.is_changing() => *state,
                _ if connected.as_deref() == Some(&*tunnel.id) => TunnelState::Active,
                _ => TunnelState::Inactive,
            };
            (tunnel.id.clone(), state)
        })
        .collect();
    update(&TUNNEL_STATES, next);
    if let Some(error) = status.last_error.filter(|error| !error.trim().is_empty()) {
        update(&ERROR, Some(error.trim().to_owned()));
    }
}

async fn poll_stats() {
    let asked = watch(|watch| (watch.active.clone(), watch.revision));
    let answer = host::engine_stats().await;
    if asked != watch(|watch| (watch.active.clone(), watch.revision)) {
        return;
    }
    if !page_is_visible() {
        return forget_rate();
    }
    match (asked.0, answer) {
        (Some(tunnel_id), Ok(Some(stats))) => {
            let throughput = rate(&stats);
            update(&LIVE, Some(Live { tunnel_id, stats, throughput }));
        }
        (_, Ok(_)) => {
            watch(|watch| watch.sample = None);
            update(&LIVE, None);
        }
        (_, Err(HostError::Malformed(_))) => {
            *ERROR.write() = Some(
                "Engine statistics were discarded: the native response was malformed.".to_owned(),
            );
            forget_rate();
        }
        (_, Err(HostError::Refused(_))) => {}
    }
}

/// Rate since the previous sample. Counters that went back belong to a new connection and give none.
fn rate(stats: &ConnectionStats) -> Option<Throughput> {
    let sample = Sample { at: monotonic_ms(), down: stats.bytes_in, up: stats.bytes_out };
    let before = watch(|watch| watch.sample.replace(sample))?;
    let elapsed = sample.at - before.at;
    if elapsed <= 0.0 || elapsed > MAX_SAMPLE_GAP_MS {
        return None;
    }
    let bits_per_second =
        |now: u64, before: u64| Some((now.checked_sub(before)? as f64 * 8000.0 / elapsed).round());
    Some(Throughput {
        down: bits_per_second(sample.down, before.down)?,
        up: bits_per_second(sample.up, before.up)?,
    })
}

async fn poll_logs() {
    let (cursor, epoch) = watch(|watch| (watch.log_cursor, watch.log_epoch));
    let Ok(answer) = host::engine_logs_since(cursor).await else { return };
    let is_current = watch(|watch| {
        let is_current = watch.log_epoch == epoch && answer.cursor >= watch.log_cursor;
        if is_current {
            watch.log_cursor = answer.cursor;
        }
        is_current
    });
    if !is_current || answer.lines.is_empty() {
        return;
    }
    let mut logs = LOGS.write();
    logs.extend(answer.lines.into_iter().filter_map(log_entry));
    let surplus = logs.len().saturating_sub(MAX_LOG_ENTRIES);
    logs.drain(..surplus);
}

fn log_entry(line: BufferedLogLine) -> Option<LogEntry> {
    let time = if line.timestamp_valid && line.ts_ms > 0 {
        local_time(line.ts_ms)
    } else {
        "Time unavailable".to_owned()
    };
    Some(LogEntry {
        id: line.seq,
        time,
        level: LogLevel::from_name(&line.level)?,
        message: line.message,
    })
}

fn local_time(unix_ms: u64) -> String {
    let date = js_sys::Date::new(&(unix_ms as f64).into());
    format!("{:02}:{:02}:{:02}", date.get_hours(), date.get_minutes(), date.get_seconds())
}

pub async fn clear_logs() {
    LOGS.write().clear();
    watch(|watch| {
        watch.log_cursor = 0;
        watch.log_epoch += 1;
    });
    drop(host::engine_logs_clear().await);
}

/// Read the policy of every tunnel again whenever a key changed. Belongs into the root component.
pub fn use_policies() {
    let keys = use_memo(|| {
        let key = |tunnel: &PersistedTunnel| (tunnel.id.clone(), deciding_qkey(tunnel).to_owned());
        TUNNELS.read().iter().map(key).filter(|(_, qkey)| !qkey.is_empty()).collect::<Vec<_>>()
    });
    use_resource(move || async move {
        let mut policies = HashMap::new();
        for (id, qkey) in keys() {
            let policy = host::parse_qkey(&qkey).await.map(Policy::from).unwrap_or_default();
            policies.insert(id, policy);
        }
        update(&POLICIES, policies);
    });
}

fn report(error: impl std::fmt::Display) {
    let message = format!("Error: {error}");
    *ERROR.write() = Some(message.clone());
    notify(Tone::Problem, message);
}

/// Without a host the action ends here with a message.
fn needs_host(action: &str) -> bool {
    if host::is_available() {
        return false;
    }
    let message = format!("{action} requires the desktop app runtime");
    *ERROR.write() = Some(message.clone());
    notify(Tone::Problem, message);
    true
}

async fn ask_for_qkey(tunnel_id: String, message: &str) {
    notify(Tone::Problem, message);
    sleep(ACTION_DELAY).await;
    *DIALOG.write() = Some(OpenDialog::EditQKey(tunnel_id));
}

fn sni_override(tunnel: &PersistedTunnel) -> Option<&str> {
    tunnel.debug_sni_override.as_deref().map(str::trim).filter(|name| !name.is_empty())
}

async fn open_connection(tunnel: &PersistedTunnel) -> Result<(), HostError> {
    let request = EngineConnectRequest {
        tunnel_id: tunnel.id.clone(),
        qkey_data: entry_qkey(tunnel).to_owned(),
        sni_override: sni_override(tunnel).map(str::to_owned),
        circuit: tunnel.circuit.clone(),
        alternate_circuit: tunnel.alternate_circuit.clone(),
        settings: Some(host::settings_value(&*SETTINGS.peek())),
    };
    host::engine_connect(&request).await?;
    let mut states = TUNNEL_STATES.write();
    states.values_mut().for_each(|state| *state = TunnelState::Inactive);
    states.insert(tunnel.id.clone(), TunnelState::Active);
    Ok(())
}

/// The big button: connect, ask before disconnecting, or ask before switching to this tunnel.
pub async fn toggle_connection() {
    let Some(tunnel) = selected_tunnel() else { return };
    match tunnel_state(&tunnel.id) {
        TunnelState::Activating | TunnelState::Deactivating => return,
        TunnelState::Active => {
            *DIALOG.write() = Some(OpenDialog::Disconnect(tunnel.id));
            return;
        }
        TunnelState::Inactive => {}
    }
    if entry_qkey(&tunnel).is_empty() {
        return ask_for_qkey(tunnel.id, "QKey missing. Set a QKey before connecting.").await;
    }
    if active_tunnel_id().is_some() {
        *DIALOG.write() = Some(OpenDialog::Switch(tunnel.id));
        return;
    }
    *ERROR.write() = None;
    if needs_host("Connect") {
        return;
    }
    set_tunnel_state(&tunnel.id, TunnelState::Activating);
    match open_connection(&tunnel).await {
        Ok(()) => {
            update(&SELECTED, Some(tunnel.id));
            notify(Tone::Success, "Connected to tunnel");
        }
        Err(error) => {
            set_tunnel_state(&tunnel.id, TunnelState::Inactive);
            report(error);
        }
    }
}

pub async fn disconnect(tunnel_id: String) {
    *ERROR.write() = None;
    set_tunnel_state(&tunnel_id, TunnelState::Deactivating);
    match host::engine_disconnect().await {
        Ok(()) => notify(Tone::Success, "Disconnected from tunnel"),
        Err(error) => {
            *ERROR.write() = Some(format!("Error: {error}"));
            notify(Tone::Problem, "Disconnect failed");
        }
    }
    set_tunnel_state(&tunnel_id, TunnelState::Inactive);
}

/// End the present connection and open the one of `target_id`.
pub async fn switch_to(target_id: String) {
    let Some(target) = find_tunnel(&target_id) else { return };
    update(&SELECTED, Some(target_id.clone()));
    let Some(source_id) = active_tunnel_id().filter(|id| *id != target_id) else { return };
    if entry_qkey(&target).is_empty() {
        return ask_for_qkey(
            target_id,
            "QKey missing on target tunnel. Set a QKey before switching.",
        )
        .await;
    }
    *ERROR.write() = None;
    if needs_host("Tunnel switch") {
        return;
    }
    *BUSY_TUNNEL.write() = Some(target_id.clone());
    set_tunnel_state(&source_id, TunnelState::Deactivating);
    set_tunnel_state(&target_id, TunnelState::Activating);
    let closed = host::engine_disconnect().await;
    let still_open = closed.is_err();
    let result = match closed {
        Ok(()) => open_connection(&target).await,
        Err(error) => Err(error),
    };
    match result {
        Ok(()) => notify(Tone::Success, format!("Switched connection to \"{}\"", target.name)),
        Err(error) => {
            set_tunnel_state(
                &source_id,
                if still_open { TunnelState::Active } else { TunnelState::Inactive },
            );
            set_tunnel_state(&target_id, TunnelState::Inactive);
            report(error);
        }
    }
    *BUSY_TUNNEL.write() = None;
}

/// Move the connection to the circuit that stands by. The present one stands by from then on.
pub async fn rotate_circuit() {
    let Some(tunnel) = selected_tunnel() else { return };
    let Some(circuit) = &tunnel.circuit else { return };
    if tunnel_state(&tunnel.id) != TunnelState::Active || BUSY_TUNNEL.peek().is_some() {
        return;
    }
    let Some(alternate) = &tunnel.alternate_circuit else {
        return notify(Tone::Problem, "No authenticated alternate circuit is configured.");
    };
    if circuit.max_parallel_circuits != 2 {
        return notify(Tone::Problem, "Circuit rotation requires a parallel-circuit limit of 2.");
    }
    let entry = alternate.hops.first().map_or("", |hop| hop.qkey.trim());
    if entry.is_empty() || alternate.hops.iter().any(|hop| hop.qkey.trim().is_empty()) {
        return notify(Tone::Problem, "Every circuit hop needs a QKey before rotation.");
    }
    if !host::is_available() {
        return notify(Tone::Problem, "Circuit rotation requires the desktop app runtime");
    }
    *BUSY_TUNNEL.write() = Some(tunnel.id.clone());
    *ERROR.write() = None;
    let rotation = host::Rotation {
        tunnel_id: &tunnel.id,
        qkey_data: entry,
        sni_override: sni_override(&tunnel),
        circuit: alternate,
        settings: host::settings_value(&*SETTINGS.peek()),
    };
    match host::engine_rotate(rotation).await {
        Ok(()) => {
            change_tunnel(&tunnel.id, |tunnel| {
                std::mem::swap(&mut tunnel.circuit, &mut tunnel.alternate_circuit)
            });
            notify(Tone::Success, "Circuit rotated after readiness verification");
        }
        Err(error) => report(error),
    }
    *BUSY_TUNNEL.write() = None;
}

/// Remove a tunnel. A connection through it ends first.
pub async fn delete_tunnel(tunnel_id: String) {
    let Some(tunnel) = find_tunnel(&tunnel_id) else { return };
    if matches!(tunnel_state(&tunnel_id), TunnelState::Active | TunnelState::Activating) {
        drop(host::engine_disconnect().await);
    }
    TUNNELS.write().retain(|tunnel| tunnel.id != tunnel_id);
    *SELECTED.write() = None;
    notify(Tone::Success, format!("Tunnel \"{}\" deleted", tunnel.name));
}
