//! Calls into the Tauri host. In a plain browser there is no host: every call fails and nothing is polled.
use js_sys::{Array, Function, Promise, Reflect, JSON};
use qf_ui_contracts::desktop::{
    ConnectionStats, EngineConnectRequest, EngineStatus, LogsResponse, ParsedQKey,
    PersistedCircuit, PersistedState,
};
use qf_ui_shared::browser::read_clipboard;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt;
use wasm_bindgen::{closure::Closure, JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostError {
    /// There is no host, or it refused the command for this reason.
    Refused(String),
    /// The host answered something that does not have the agreed form.
    Malformed(String),
}

impl fmt::Display for HostError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::Refused(reason) | Self::Malformed(reason)) = self;
        formatter.write_str(reason)
    }
}

fn internals() -> Option<JsValue> {
    let host = Reflect::get(&js_sys::global(), &"__TAURI_INTERNALS__".into()).ok()?;
    (!host.is_undefined() && !host.is_null()).then_some(host)
}

pub fn is_available() -> bool {
    internals().is_some()
}

fn describe(value: &JsValue) -> String {
    value
        .as_string()
        .or_else(|| value.dyn_ref::<js_sys::Error>().map(|error| error.message().into()))
        .unwrap_or_else(|| "The desktop host gave no reason.".to_owned())
}

/// Run a host command. `arguments` becomes an object with the argument names of the command.
async fn invoke<Answer: DeserializeOwned>(
    command: &str,
    arguments: impl Serialize,
) -> Result<Answer, HostError> {
    let host = internals()
        .ok_or_else(|| HostError::Refused("The desktop host is not available.".to_owned()))?;
    let malformed = |error: serde_json::Error| HostError::Malformed(format!("{command}: {error}"));
    let arguments = serde_json::to_string(&arguments).map_err(malformed)?;
    let answer = async {
        let arguments = JSON::parse(&arguments)?;
        let invoke: Function = Reflect::get(&host, &"invoke".into())?.dyn_into()?;
        let promise: Promise = invoke.call2(&host, &command.into(), &arguments)?.dyn_into()?;
        JSON::stringify(&JsFuture::from(promise).await?)
    }
    .await
    .map_err(|error| HostError::Refused(describe(&error)))?;
    // `undefined` has no text form and means the same as `null` here.
    let text = answer.as_string().unwrap_or_else(|| "null".to_owned());
    serde_json::from_str(&text).map_err(malformed)
}

/// Give the host a function to call. Returns the number it knows the function by.
fn register(handler: impl FnMut(JsValue) + 'static) -> Result<JsValue, HostError> {
    let host = internals()
        .ok_or_else(|| HostError::Refused("The desktop host is not available.".to_owned()))?;
    let handler = Closure::<dyn FnMut(JsValue)>::new(handler).into_js_value();
    Reflect::get(&host, &"transformCallback".into())
        .and_then(JsCast::dyn_into::<Function>)
        .and_then(|transform| transform.call1(&host, &handler))
        .map_err(|error| HostError::Refused(describe(&error)))
}

/// Call `handler` for every event of this name, for as long as the program runs.
pub async fn listen(
    event: &str,
    mut handler: impl FnMut(Value) + 'static,
) -> Result<(), HostError> {
    let id = register(move |message| {
        let payload =
            Reflect::get(&message, &"payload".into()).and_then(|payload| JSON::stringify(&payload));
        let text = payload
            .ok()
            .and_then(|payload| payload.as_string())
            .unwrap_or_else(|| "null".to_owned());
        handler(serde_json::from_str(&text).unwrap_or_default());
    })?;
    let arguments = json!({ "event": event, "target": { "kind": "Any" }, "handler": id.as_f64() });
    invoke::<Value>("plugin:event|listen", arguments).await.map(drop)
}

pub async fn hide_window() -> Result<(), HostError> {
    invoke::<Value>("plugin:window|hide", json!({ "label": "main" })).await.map(drop)
}

pub async fn load_state() -> Result<Option<PersistedState>, HostError> {
    invoke("load_state", json!({})).await
}

pub async fn save_state(data: &PersistedState) -> Result<(), HostError> {
    invoke("save_state", json!({ "data": data })).await
}

pub async fn engine_status() -> Result<EngineStatus, HostError> {
    invoke("engine_status", json!({})).await
}

pub async fn engine_stats() -> Result<Option<ConnectionStats>, HostError> {
    invoke("engine_stats", json!({})).await
}

pub async fn engine_connect(request: &EngineConnectRequest) -> Result<(), HostError> {
    invoke("engine_connect", json!({ "request": request })).await
}

pub async fn engine_disconnect() -> Result<(), HostError> {
    invoke("engine_disconnect", json!({})).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rotation<'a> {
    pub tunnel_id: &'a str,
    pub qkey_data: &'a str,
    pub sni_override: Option<&'a str>,
    pub circuit: &'a PersistedCircuit,
    pub settings: Value,
}

pub async fn engine_rotate(rotation: Rotation<'_>) -> Result<(), HostError> {
    invoke("engine_rotate", rotation).await
}

pub async fn engine_logs_since(cursor: u64) -> Result<LogsResponse, HostError> {
    invoke("engine_logs_since", json!({ "cursor": cursor })).await
}

pub async fn engine_logs_clear() -> Result<(), HostError> {
    invoke("engine_logs_clear", json!({})).await
}

pub async fn parse_qkey(qkey: &str) -> Result<ParsedQKey, HostError> {
    invoke("qkey_parse", json!({ "qkeyData": qkey })).await
}

pub async fn cpu_features() -> Result<Vec<String>, HostError> {
    invoke("detect_cpu_features", json!({})).await
}

pub async fn updater_is_active() -> bool {
    invoke("updater_runtime_enabled", json!({})).await.unwrap_or(false)
}

/// Text of the clipboard. The host may read it without asking the user, a browser may not.
pub async fn clipboard_text() -> Option<String> {
    if is_available() {
        let text: Option<String> = invoke("clipboard_read_text", json!({})).await.ok();
        if let Some(text) = text.filter(|text| !text.is_empty()) {
            return Some(text);
        }
    }
    read_clipboard().await.filter(|text| !text.is_empty())
}

/// A newer release that can be installed.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Update {
    rid: u32,
    pub current_version: String,
    pub version: String,
}

#[derive(Deserialize)]
#[serde(tag = "event", content = "data")]
enum DownloadEvent {
    #[serde(rename_all = "camelCase")]
    Started {
        content_length: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    Progress {
        chunk_length: u64,
    },
    Finished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallStep {
    Downloading { received: u64, total: Option<u64> },
    Installing,
}

pub async fn check_for_update() -> Result<Option<Update>, HostError> {
    invoke("plugin:updater|check", json!({})).await
}

pub async fn install_update(
    update: &Update,
    mut on_step: impl FnMut(InstallStep) + 'static,
) -> Result<(), HostError> {
    let (mut received, mut total) = (0, None);
    let mut handle = move |event: DownloadEvent| match event {
        DownloadEvent::Started { content_length } => {
            total = content_length;
            on_step(InstallStep::Downloading { received, total });
        }
        DownloadEvent::Progress { chunk_length } => {
            received += chunk_length;
            on_step(InstallStep::Downloading { received, total });
        }
        DownloadEvent::Finished => on_step(InstallStep::Installing),
    };
    // The host numbers its messages, because they can overtake each other.
    let waiting = Array::new();
    let mut next = 0;
    let channel = register(move |message| {
        let index = Reflect::get(&message, &"index".into()).ok().and_then(|index| index.as_f64());
        let Some(index) = index else { return };
        waiting.set(index as u32, message);
        loop {
            let message = waiting.get(next);
            let Ok(content) = Reflect::get(&message, &"message".into()) else { return };
            if content.is_undefined() {
                return;
            }
            waiting.set(next, JsValue::UNDEFINED);
            next += 1;
            let text = JSON::stringify(&content)
                .ok()
                .and_then(|text| text.as_string())
                .unwrap_or_default();
            if let Ok(event) = serde_json::from_str(&text) {
                handle(event);
            }
        }
    })?;
    let channel = format!("__CHANNEL__:{}", channel.as_f64().unwrap_or_default());
    let arguments = json!({ "onEvent": channel, "rid": update.rid });
    invoke::<Value>("plugin:updater|download_and_install", arguments).await.map(drop)
}

/// The settings as the host reads them.
pub fn settings_value(settings: &impl Serialize) -> Value {
    serde_json::to_value(settings).unwrap_or_else(|_| json!({}))
}
