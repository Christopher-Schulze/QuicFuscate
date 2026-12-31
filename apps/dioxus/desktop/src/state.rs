//! Everything the interface shows. Views read it, and only the functions in `engine` and `storage` talk to the host.
use dioxus::prelude::*;
use qf_ui_contracts::desktop::{AppSettings, ConnectionStats, PersistedTunnel};
use std::collections::{HashMap, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Tunnels,
    Configuration,
    Logs,
    About,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TunnelState {
    #[default]
    Inactive,
    Activating,
    Active,
    Deactivating,
}

impl TunnelState {
    pub const fn is_changing(self) -> bool {
        matches!(self, Self::Activating | Self::Deactivating)
    }
}

/// Rates in bits per second.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Throughput {
    pub down: f64,
    pub up: f64,
}

/// Measurements of the connected tunnel.
#[derive(Clone, Debug, PartialEq)]
pub struct Live {
    pub tunnel_id: String,
    pub stats: ConnectionStats,
    /// Missing until two samples exist.
    pub throughput: Option<Throughput>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub id: u64,
    /// `HH:MM:SS`, or the reason why there is no time.
    pub time: String,
    pub level: qf_ui_contracts::desktop::LogLevel,
    pub message: String,
}

/// Where the saved state stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Storage {
    Loading,
    /// There is no host that could save anything.
    Browser,
    Ready,
    LoadFailed(String),
    SaveFailed(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenDialog {
    Create,
    Import,
    EditQKey(String),
    Configure(String),
    Disconnect(String),
    Switch(String),
    ClearLogs,
}

pub const MAX_LOG_ENTRIES: usize = 2000;

pub static ACTIVE_TAB: GlobalSignal<Tab> = Signal::global(|| Tab::Tunnels);
pub static TUNNELS: GlobalSignal<Vec<PersistedTunnel>> = Signal::global(Vec::new);
pub static SELECTED: GlobalSignal<Option<String>> = Signal::global(|| None);
pub static TUNNEL_STATES: GlobalSignal<HashMap<String, TunnelState>> = Signal::global(HashMap::new);
pub static LIVE: GlobalSignal<Option<Live>> = Signal::global(|| None);
pub static POLICIES: GlobalSignal<HashMap<String, crate::policy::Policy>> =
    Signal::global(HashMap::new);
pub static SETTINGS: GlobalSignal<AppSettings> = Signal::global(AppSettings::default);
pub static LOGS: GlobalSignal<VecDeque<LogEntry>> = Signal::global(VecDeque::new);
pub static ERROR: GlobalSignal<Option<String>> = Signal::global(|| None);
pub static STORAGE: GlobalSignal<Storage> = Signal::global(|| Storage::Loading);
pub static DIALOG: GlobalSignal<Option<OpenDialog>> = Signal::global(|| None);
/// The tunnel a switch or a rotation is working on.
pub static BUSY_TUNNEL: GlobalSignal<Option<String>> = Signal::global(|| None);

/// Write only a different value, because every write redraws what shows it.
pub fn update<T: PartialEq + 'static>(signal: &'static GlobalSignal<T>, value: T) {
    if *signal.peek() != value {
        *signal.write() = value;
    }
}

pub fn tunnel_state(id: &str) -> TunnelState {
    TUNNEL_STATES.read().get(id).copied().unwrap_or_default()
}

pub fn set_tunnel_state(id: &str, state: TunnelState) {
    TUNNEL_STATES.write().insert(id.to_owned(), state);
}

pub fn active_tunnel_id() -> Option<String> {
    TUNNEL_STATES
        .read()
        .iter()
        .find(|(_, state)| **state == TunnelState::Active)
        .map(|(id, _)| id.clone())
}

pub fn find_tunnel(id: &str) -> Option<PersistedTunnel> {
    TUNNELS.read().iter().find(|tunnel| tunnel.id == id).cloned()
}

pub fn selected_tunnel() -> Option<PersistedTunnel> {
    find_tunnel(SELECTED.read().as_deref()?)
}

/// Change a saved tunnel in place.
pub fn change_tunnel(id: &str, change: impl FnOnce(&mut PersistedTunnel)) {
    if let Some(tunnel) = TUNNELS.write().iter_mut().find(|tunnel| tunnel.id == id) {
        change(tunnel);
    }
}
