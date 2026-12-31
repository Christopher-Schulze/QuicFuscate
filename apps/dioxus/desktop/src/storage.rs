//! Loads and saves the state of the application through the host.
use crate::host;
use crate::state::{update, Storage, ERROR, SELECTED, SETTINGS, STORAGE, TUNNELS};
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use futures_util::{
    future::{select, Either},
    lock::Mutex,
};
use qf_ui_contracts::desktop::{AppSettings, GeneralSettings, PersistedState};
use qf_ui_shared::browser::{document, listen, page_is_visible, sleep};
use serde_json::Value;
use std::{future::Future, pin::pin, time::Duration};

const LOAD_TIMEOUT: Duration = Duration::from_millis(5000);
const FLUSH_TIMEOUT: Duration = Duration::from_millis(5000);
/// Changes that follow each other quickly are saved together.
const SAVE_DELAY: Duration = Duration::from_millis(400);
const CLOSE_REQUESTED: &str = "qf://persistence-close-requested";
const SETTINGS_CHANGED: &str = "qf://settings-changed";

/// What the host has on disk, as far as this program knows.
static SAVED: GlobalSignal<Option<PersistedState>> = Signal::global(|| None);

fn current() -> PersistedState {
    PersistedState {
        schema_version: 1,
        tunnels: TUNNELS.read().clone(),
        selected_tunnel_id: SELECTED.read().clone(),
        settings: host::settings_value(&*SETTINGS.read()),
    }
}

fn can_save() -> bool {
    matches!(*STORAGE.peek(), Storage::Ready | Storage::SaveFailed(_))
}

/// Load the saved state now and keep it saved from then on.
pub fn start() {
    if !host::is_available() {
        *STORAGE.write() = Storage::Browser;
        return;
    }
    spawn_forever(load());
    spawn_forever(async {
        // Without this the settings of the tray menu only show after a restart.
        drop(host::listen(SETTINGS_CHANGED, |payload| apply_settings(&payload["settings"])).await);
    });
    spawn_forever(async {
        let closing = host::listen(CLOSE_REQUESTED, |_| {
            spawn_forever(close_window());
        });
        if let Err(error) = closing.await {
            *ERROR.write() = Some(format!("Desktop close protection could not start: {error}"));
        }
    });
    if let Some(document) = document() {
        listen(&document, "visibilitychange", |_: web_sys::Event| {
            if !page_is_visible() && can_save() {
                spawn_forever(async { drop(flush().await) });
            }
        });
    }
}

pub async fn load() {
    *STORAGE.write() = Storage::Loading;
    let loading = host::load_state();
    let result = match before(LOAD_TIMEOUT, loading).await {
        Some(result) => result.map_err(|error| error.to_string()),
        None => Err(format!(
            "Native desktop state loading did not complete within {} ms.",
            LOAD_TIMEOUT.as_millis()
        )),
    };
    match result {
        Ok(state) => {
            if let Some(state) = state {
                apply(state);
            }
            *SAVED.write() = Some(current());
            *STORAGE.write() = Storage::Ready;
        }
        Err(reason) => *STORAGE.write() = Storage::LoadFailed(reason),
    }
}

/// The answer, or nothing when it takes longer than `limit`.
async fn before<T>(limit: Duration, answer: impl Future<Output = T>) -> Option<T> {
    let answer = pin!(answer);
    let end = pin!(sleep(limit));
    match select(answer, end).await {
        Either::Left((answer, _)) => Some(answer),
        Either::Right(_) => None,
    }
}

fn apply(state: PersistedState) {
    let selected =
        state.selected_tunnel_id.filter(|id| state.tunnels.iter().any(|tunnel| tunnel.id == *id));
    update(&SELECTED, selected.or_else(|| state.tunnels.first().map(|tunnel| tunnel.id.clone())));
    update(&TUNNELS, state.tunnels);
    apply_settings(&state.settings);
}

/// Take over the settings that `changes` names and keep all others.
fn apply_settings(changes: &Value) {
    let Value::Object(changes) = changes else { return };
    let Value::Object(mut merged) = host::settings_value(&*SETTINGS.peek()) else { return };
    for (section, values) in changes {
        match (merged.get_mut(section), values) {
            (Some(Value::Object(present)), Value::Object(values)) => present.extend(values.clone()),
            _ => drop(merged.insert(section.clone(), values.clone())),
        }
    }
    if let Ok(settings) = serde_json::from_value::<AppSettings>(Value::Object(merged)) {
        update(&SETTINGS, settings);
    }
}

pub fn change_settings(change: impl FnOnce(&mut GeneralSettings)) {
    change(&mut SETTINGS.write().general);
}

/// Save every change a moment after it happened. Belongs into the root component.
pub fn use_autosave() {
    let mut waiting = use_signal(|| None::<dioxus::core::Task>);
    use_effect(move || {
        let is_saved = SAVED.read().as_ref() == Some(&current());
        if let Some(task) = waiting.write().take() {
            task.cancel();
        }
        if is_saved || !can_save() {
            return;
        }
        waiting.set(Some(spawn(async {
            sleep(SAVE_DELAY).await;
            // Detached, so that the next change does not interrupt a save.
            spawn_forever(async { drop(save().await) });
        })));
    });
}

static SAVING: Mutex<()> = Mutex::new(());

/// Save until the host has the present state. Only one save runs at a time.
async fn save() -> Result<(), String> {
    let _turn = SAVING.lock().await;
    loop {
        let state = current();
        if SAVED.peek().as_ref() == Some(&state) {
            update(&STORAGE, Storage::Ready);
            return Ok(());
        }
        if let Err(error) = host::save_state(&state).await {
            let reason = error.to_string();
            update(&STORAGE, Storage::SaveFailed(reason.clone()));
            return Err(reason);
        }
        *SAVED.write() = Some(state);
    }
}

/// Save now and wait for the result.
pub async fn flush() -> Result<(), String> {
    before(FLUSH_TIMEOUT, save()).await.unwrap_or_else(|| {
        let reason =
            format!("Native persistence did not complete within {} ms.", FLUSH_TIMEOUT.as_millis());
        update(&STORAGE, Storage::SaveFailed(reason.clone()));
        Err(reason)
    })
}

/// Give up on a state that cannot be loaded and save the present one in its place.
pub async fn replace_with_current() {
    *SAVED.write() = None;
    *STORAGE.write() = Storage::Ready;
    drop(flush().await);
}

/// The host asked to close. The window only goes away when nothing gets lost.
async fn close_window() {
    if !can_save() || flush().await.is_err() {
        return;
    }
    if let Err(error) = host::hide_window().await {
        *ERROR.write() =
            Some(format!("Desktop window could not hide after persistence succeeded: {error}"));
    }
}
