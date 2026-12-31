use super::ViewHeader;
use crate::api::{self, ApiError};
use crate::config_file;
use crate::panels::{
    AccountPanel, OperationsPanel, Presets, PresetsPanel, QKeyPanel, ReferenceGuide,
};
use crate::state::{
    leave_unsaved, read_status, report_failed, update, use_polling, REFRESH, STATUS, UNSAVED,
};
use dioxus::prelude::*;
use qf_ui_contracts::admin::ConfigFile;
use qf_ui_shared::{notify, Button, ButtonKind, Tone};
use std::time::Duration;

const PATH: &str = "/api/config";
const SCOPE: &str = "configuration";

async fn read() -> Result<String, ApiError> {
    api::get::<ConfigFile>(PATH).await.map(|file| config_file::with_line_breaks(&file.config))
}

/// Save the file and make sure that the server has it.
async fn save(file: &str) -> Result<String, ApiError> {
    let attempt = || async {
        api::act(PATH, &ConfigFile { config: file.to_owned() }).await?;
        let saved = read().await?;
        if config_file::is_same(&saved, file) {
            Ok(saved)
        } else {
            Err(ApiError {
                status: None,
                reason: "The server has another configuration.".to_owned(),
            })
        }
    };
    match attempt().await {
        Err(error) if error.is_temporary() => attempt().await,
        result => result,
    }
}

#[component]
pub fn ConfigurationView() -> Element {
    let mut presets = use_signal(Presets::default);
    // As the server has them. Only a difference counts as a change.
    let mut saved = use_signal(Presets::default);
    let is_changed = use_memo(move || *presets.read() != *saved.read());
    use_effect(move || update(&UNSAVED, is_changed().then_some(SCOPE)));
    let mut is_saving = use_signal(|| false);
    use_drop(|| update(&UNSAVED, None));
    use_resource(move || async move {
        let _ = REFRESH();
        if let Ok(file) = read().await {
            // An edit that was made meanwhile wins.
            let file = Presets::from_file(&file);
            if !*is_changed.peek() {
                presets.set(file.clone());
            }
            saved.set(file);
        }
    });
    use_polling(Duration::from_millis(5000), || async { drop(read_status().await) });
    let save = move |_| async move {
        is_saving.set(true);
        let file = presets.peek().file.clone();
        match save(&file).await {
            Ok(file) => {
                let file = Presets::from_file(&file);
                presets.set(file.clone());
                saved.set(file);
                notify(Tone::Success, "Changes saved");
            }
            Err(error) => {
                if error.is_sign_in() {
                    report_failed(&error, "")
                } else {
                    notify(Tone::Problem, "Failed to save configuration")
                }
            }
        }
        is_saving.set(false);
    };
    rsx! {
        div { class: "app-pane-scroll flex flex-1 min-h-0 overflow-y-auto",
            div { class: "w-full px-6 py-6 space-y-3 config-black-text",
                ViewHeader { title: "Configuration", is_online: STATUS.read().is_some(),
                    Button { kind: ButtonKind::Primary, busy: is_saving(), disabled: is_saving() || !is_changed() || !presets.read().is_valid(), onclick: save, "Save" }
                    Button {
                        onclick: move |_| {
                            leave_unsaved("Refresh and discard them?", "Discard", Callback::new(move |()| {
                                notify(Tone::Info, "Refreshed");
                                presets.set(saved());
                                *REFRESH.write() += 1;
                            }));
                        },
                        "Refresh"
                    }
                }
                AccountPanel {}
                OperationsPanel {}
                PresetsPanel { presets }
                QKeyPanel {}
                ReferenceGuide {}
            }
        }
    }
}
