//! What more than one view needs to know.
use crate::api::{self, ApiError};
use dioxus::prelude::*;
use qf_ui_contracts::admin::{Client, IssuedQKey, QKeyEntry, Status};
use qf_ui_shared::browser::{page_is_visible, Interval};
use qf_ui_shared::{notify, Tone};
use std::cell::RefCell;
use std::future::Future;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Dashboard,
    Configuration,
    Logs,
    About,
}

#[derive(Clone, PartialEq)]
pub enum OpenDialog {
    Bandwidth(Client),
    CreateQKey,
    /// The only chance to see and copy this key, and the name it got.
    IssuedQKey(IssuedQKey, String),
    Username,
    Password,
    /// Empties the log view with this function.
    ClearLogs(Callback),
}

/// A question that has to be answered before something happens.
#[derive(Clone, PartialEq)]
pub struct Question {
    pub title: &'static str,
    pub message: String,
    pub confirm: &'static str,
    pub onconfirm: Callback,
}

pub static ACTIVE_TAB: GlobalSignal<Tab> = Signal::global(|| Tab::Dashboard);
/// Shows the login dialog.
pub static LOGIN_REQUIRED: GlobalSignal<bool> = Signal::global(|| false);
pub static LOGIN_PROBLEM: GlobalSignal<Option<String>> = Signal::global(|| None);
/// Nothing but the configuration works until the first password was replaced.
pub static PASSWORD_CHANGE_REQUIRED: GlobalSignal<bool> = Signal::global(|| false);
/// The last answer of the server about itself. Missing while it is offline.
pub static STATUS: GlobalSignal<Option<Status>> = Signal::global(|| None);
/// What has been changed and not been saved, in the words of the interface.
pub static UNSAVED: GlobalSignal<Option<&'static str>> = Signal::global(|| None);
/// The open dialog of a view. Dialogs lie over the stage, so they are not drawn by the view itself.
pub static DIALOG: GlobalSignal<Option<OpenDialog>> = Signal::global(|| None);
/// Everything that is shown is read again when this number changes.
pub static REFRESH: GlobalSignal<usize> = Signal::global(|| 0);
/// The issued QKeys. Missing until they were read once.
pub static QKEYS: GlobalSignal<Option<Vec<QKeyEntry>>> = Signal::global(|| None);
pub static QUESTION: GlobalSignal<Option<Question>> = Signal::global(|| None);

/// Read something again and again while the view is open: at once, after every `period`, and whenever everything is
/// refreshed. A hidden page reads nothing.
pub fn use_polling<Read: Future<Output = ()> + 'static>(
    period: Duration,
    read: impl Fn() -> Read + Copy + 'static,
) {
    use_resource(move || async move {
        let _ = REFRESH();
        let mut interval = Interval::new(period);
        loop {
            if page_is_visible() {
                read().await;
            }
            interval.tick().await;
        }
    });
}

/// Ask the server about itself. The views show whether it answers.
pub async fn read_status() -> Result<Status, ApiError> {
    let answer = api::get::<Status>("/api/status").await;
    match &answer {
        Ok(status) => update(&STATUS, Some(status.clone())),
        // Old numbers of a server that no longer answers would look like a running one.
        Err(error) if error.is_temporary() => update(&STATUS, None),
        Err(_) => {}
    }
    answer
}

/// Write only a different value, because every write redraws what shows it.
pub fn update<T: PartialEq + 'static>(signal: &'static GlobalSignal<T>, value: T) {
    if *signal.peek() != value {
        *signal.write() = value;
    }
}

/// A newer question replaces an unanswered one.
pub fn ask(
    title: &'static str,
    message: impl Into<String>,
    confirm: &'static str,
    onconfirm: Callback,
) {
    *QUESTION.write() = Some(Question { title, message: message.into(), confirm, onconfirm });
}

/// Continue at once, or after the user agreed to lose unsaved changes.
pub fn leave_unsaved(action: &str, confirm: &'static str, onconfirm: Callback) {
    let Some(scope) = *UNSAVED.peek() else { return onconfirm.call(()) };
    let forget_and_go = Callback::new(move |()| {
        update(&UNSAVED, None);
        onconfirm.call(());
    });
    ask(
        "Unsaved Changes",
        format!("You have unsaved {scope} changes. {action}"),
        confirm,
        forget_and_go,
    );
}

/// Open the login dialog if that is what the request was missing.
pub fn sign_in_again(error: Option<&ApiError>) {
    if error.is_some_and(ApiError::is_sign_in) {
        update(&LOGIN_PROBLEM, None);
        update(&LOGIN_REQUIRED, true);
    }
}

/// A repeated problem is only reported again after this time in milliseconds.
const QUIET_TIME: f64 = 10_000.0;

/// Tell the user why something could not be read. Nothing is shown when there is no reason that helps.
pub fn report(error: &ApiError) {
    thread_local! {
        static LAST: RefCell<(String, f64)> = RefCell::default();
    }
    let Some(reason) = error.explanation().filter(|_| !error.is_sign_in()) else { return };
    let now = qf_ui_shared::browser::monotonic_ms();
    let is_new = LAST.with_borrow_mut(|(last, at)| {
        let is_new = last != reason || now - *at > QUIET_TIME;
        if is_new {
            (*last, *at) = (reason.to_owned(), now);
        }
        is_new
    });
    if is_new {
        notify(Tone::Problem, reason);
    }
}

/// The same for something the user asked for, which always gets an answer.
pub fn report_failed(error: &ApiError, otherwise: &str) {
    sign_in_again(Some(error));
    if !error.is_sign_in() {
        notify(Tone::Problem, error.explanation().unwrap_or(otherwise));
    }
}
