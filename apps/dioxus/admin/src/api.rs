//! Requests to the server that delivered this page.
use crate::state::{sign_in_again, PASSWORD_CHANGE_REQUIRED};
use dioxus::prelude::*;
use qf_ui_contracts::admin::{Answer, CSRF_NONCE_HEADER, CSRF_TOKEN_HEADER};
use qf_ui_shared::browser::window;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use std::fmt;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Request, RequestCredentials, RequestInit, Response};

/// The token survives a reload of the page, but not the end of the session.
const STORED_TOKEN: &str = "qf_admin_csrf_token";
const LONGEST_REASON: usize = 240;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiError {
    /// Missing when the server could not be reached at all.
    pub status: Option<u16>,
    pub reason: String,
}

impl ApiError {
    fn new(reason: impl Into<String>) -> Self {
        Self { status: None, reason: reason.into() }
    }

    pub fn is_sign_in(&self) -> bool {
        self.status == Some(401)
    }

    pub fn is_missing(&self) -> bool {
        self.status == Some(404)
    }

    /// Whether the same request may work a moment later.
    pub fn is_temporary(&self) -> bool {
        self.status.is_none_or(|status| status >= 500)
    }

    /// What the server says about the request itself. Problems of the server are no reason a user can act on.
    pub fn explanation(&self) -> Option<&str> {
        (self.status.is_some_and(|status| status < 500 && status != 404) && !self.reason.is_empty())
            .then_some(self.reason.as_str())
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.reason)
    }
}

impl From<JsValue> for ApiError {
    fn from(error: JsValue) -> Self {
        let message = error.dyn_ref::<js_sys::Error>().map(|error| String::from(error.message()));
        Self::new(message.unwrap_or_else(|| "The request failed.".to_owned()))
    }
}

fn storage() -> Option<web_sys::Storage> {
    window()?.session_storage().ok()?
}

fn token() -> Option<String> {
    storage()?.get_item(STORED_TOKEN).ok()?.filter(|token| !token.is_empty())
}

fn store_token(token: Option<&str>) {
    let Some(storage) = storage() else { return };
    let _ = match token {
        Some(token) => storage.set_item(STORED_TOKEN, token),
        None => storage.remove_item(STORED_TOKEN),
    };
}

async fn send(method: &str, path: &str, body: Option<&str>) -> Result<Response, ApiError> {
    let window = window().ok_or_else(|| ApiError::new("There is no window."))?;
    let options = RequestInit::new();
    options.set_method(method);
    options.set_credentials(RequestCredentials::SameOrigin);
    if let Some(body) = body {
        options.set_body(&body.into());
    }
    let request = Request::new_with_str_and_init(path, &options)?;
    let headers = request.headers();
    headers.set("Content-Type", "application/json")?;
    if let Some(token) = token() {
        headers.set(CSRF_TOKEN_HEADER, &token)?;
        if body.is_some() {
            // Without a secure random source no changing request is sent.
            let nonce = window.crypto()?.random_uuid();
            headers.set(CSRF_NONCE_HEADER, &format!("qf-csrf-{nonce}"))?;
        }
    }
    let response: Response =
        JsFuture::from(window.fetch_with_request(&request)).await?.dyn_into()?;
    if let Some(token) = response.headers().get(CSRF_TOKEN_HEADER)? {
        store_token(Some(&token));
    }
    Ok(response)
}

async fn text(response: &Response) -> String {
    let Ok(text) = response.text() else { return String::new() };
    JsFuture::from(text).await.ok().and_then(|text| text.as_string()).unwrap_or_default()
}

/// The reason in an answer that is no success, whatever form it has.
fn reason(body: &str) -> String {
    let body = body.trim();
    let named = serde_json::from_str::<Value>(body).ok().and_then(|value| {
        let names = [&value, &value["message"], &value["error"]];
        names
            .into_iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .find(|text| !text.is_empty())
            .map(str::to_owned)
    });
    named.unwrap_or_else(|| {
        let mut text: String = body.chars().take(LONGEST_REASON).collect();
        if text.len() < body.len() {
            text.push_str("...");
        }
        text
    })
}

async fn request<Data: DeserializeOwned>(
    method: &str,
    path: &str,
    body: Option<String>,
) -> Result<Option<Data>, ApiError> {
    let changes = body.is_some();
    if changes && token().is_none() {
        // The answer brings the token.
        drop(send("GET", "/api/csrf", None).await);
    }
    let mut response = send(method, path, body.as_deref()).await?;
    let mut content = text(&response).await;
    if changes && response.status() == 403 && reason(&content).to_lowercase().contains("csrf") {
        // The token was replaced meanwhile, for example by another tab.
        drop(send("GET", "/api/csrf", None).await);
        response = send(method, path, body.as_deref()).await?;
        content = text(&response).await;
    }
    if !response.ok() {
        let status = response.status();
        match status {
            401 => store_token(None),
            423 => *PASSWORD_CHANGE_REQUIRED.write() = true,
            _ => {}
        }
        return Err(ApiError { status: Some(status), reason: reason(&content) });
    }
    let answer: Answer<Data> = serde_json::from_str(&content)
        .map_err(|error| ApiError::new(format!("Invalid response from {path}: {error}")))?;
    if answer.success {
        Ok(answer.data)
    } else {
        // The server understood the request and refused it.
        Err(ApiError { status: Some(400), reason: answer.message.unwrap_or_default() })
    }
}

/// Read something. A missing login opens the login dialog.
pub async fn get<Data: DeserializeOwned>(path: &str) -> Result<Data, ApiError> {
    let answer = request(method::GET, path, None).await;
    sign_in_again(answer.as_ref().err());
    answer?.ok_or_else(|| ApiError::new(format!("{path} answered without data")))
}

/// Change something that has an answer.
pub async fn post<Data: DeserializeOwned>(
    path: &str,
    body: &impl Serialize,
) -> Result<Data, ApiError> {
    let body = serde_json::to_string(body).map_err(|error| ApiError::new(error.to_string()))?;
    request(method::POST, path, Some(body))
        .await?
        .ok_or_else(|| ApiError::new(format!("{path} answered without data")))
}

/// Change something. Only success or failure is of interest.
pub async fn act(path: &str, body: &impl Serialize) -> Result<(), ApiError> {
    let body = serde_json::to_string(body).map_err(|error| ApiError::new(error.to_string()))?;
    request::<Value>(method::POST, path, Some(body)).await.map(drop)
}

/// The body of a request that needs no further information.
pub fn nothing() -> Value {
    json!({})
}

mod method {
    pub const GET: &str = "GET";
    pub const POST: &str = "POST";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reason_is_found_in_every_form_of_answer() {
        assert_eq!(reason(r#"{"success":false,"message":" Read only "}"#), "Read only");
        assert_eq!(reason(r#"{"message":"","error":"No"}"#), "No");
        assert_eq!(reason(r#""plain""#), "plain");
        assert_eq!(reason("<html>"), "<html>");
        assert_eq!(reason(&"ä".repeat(300)).chars().count(), LONGEST_REASON + 3);
    }

    #[test]
    fn only_a_reason_a_user_can_act_on_is_shown() {
        let error = |status, reason: &str| ApiError { status, reason: reason.to_owned() };
        assert_eq!(error(Some(400), "Read only").explanation(), Some("Read only"));
        assert_eq!(
            [
                error(Some(500), "x").explanation(),
                error(Some(404), "x").explanation(),
                error(None, "x").explanation(),
                error(Some(400), "").explanation()
            ],
            [None; 4]
        );
        assert!(
            error(None, "").is_temporary()
                && error(Some(503), "").is_temporary()
                && !error(Some(400), "").is_temporary()
        );
    }
}
