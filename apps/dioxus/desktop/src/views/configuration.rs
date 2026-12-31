use crate::host::{self, InstallStep, Update};
use crate::state::SETTINGS;
use crate::storage::change_settings;
use dioxus::prelude::*;
use qf_ui_contracts::desktop::LogLevel;
use qf_ui_shared::{Button, ButtonKind, Select, Switch};

/// What the updater is doing.
#[derive(Clone, Debug, PartialEq)]
enum Updater {
    Idle,
    Checking,
    UpToDate,
    Available(Update),
    Working(InstallStep),
    Installed,
    Failed(String),
}

impl Updater {
    fn describe(&self) -> String {
        match self {
            Self::Idle => "Idle".to_owned(),
            Self::Checking => "Checking for updates".to_owned(),
            Self::UpToDate => "No update available".to_owned(),
            Self::Available(update) => {
                format!("Update {} available [current {}]", update.version, update.current_version)
            }
            Self::Working(InstallStep::Downloading { received, total }) => {
                let total = total.map(|total| format!(" / {total}")).unwrap_or_default();
                format!("Downloading {received}{total} bytes")
            }
            Self::Working(InstallStep::Installing) => "Installing update package".to_owned(),
            Self::Installed => "Update installed. Restart the app to apply it.".to_owned(),
            Self::Failed(reason) => {
                let lower = reason.to_lowercase();
                let is_signature =
                    ["signature", "pubkey", "public key"].iter().any(|word| lower.contains(word));
                format!(
                    "{}: {reason}",
                    if is_signature { "Signature failure" } else { "Update error" }
                )
            }
        }
    }
}

const SECTION: &str = "rounded-xl glass overflow-hidden shrink-0";

#[component]
fn SectionTitle(title: &'static str) -> Element {
    rsx! {
        div { class: "pane-header border-b border-edge",
            span { class: "text-[11px] font-semibold text-black dashboard-heading-sans", "{title}" }
        }
    }
}

#[component]
fn Row(title: &'static str, description: &'static str, children: Element) -> Element {
    rsx! {
        div { class: "flex items-center justify-between px-4 py-3 border-b border-edge/55 last:border-b-0",
            div {
                div { class: "text-[11px] font-semibold text-black dashboard-heading-sans", "{title}" }
                div { class: "text-[10px] text-black dashboard-heading-sans mt-0.5", "{description}" }
            }
            {children}
        }
    }
}

#[component]
pub fn ConfigurationView() -> Element {
    let settings = SETTINGS.read().general.clone();
    rsx! {
        div { class: "flex-1 h-full min-h-0 overflow-hidden",
            div { class: "h-[calc(100%-13px)] w-full px-6 pt-4 pb-0 flex flex-col self-start",
                div { class: "flex items-center justify-between",
                    div { class: "text-[14px] font-semibold text-text-primary dashboard-heading-sans", "Configuration" }
                }
                div { class: "mt-3 flex flex-1 min-h-0 flex-col gap-2.5",
                    section { class: SECTION,
                        SectionTitle { title: "Logging" }
                        Row { title: "Log Level", description: "Affects desktop engine logs",
                            Select {
                                label: "Log level",
                                options: LogLevel::ALL.map(|level| (level.name(), level.name())).to_vec(),
                                names_value: true,
                                value: settings.log_level.name(),
                                class: "w-[96px]",
                                onchange: |name| change_settings(|settings| settings.log_level = LogLevel::from_name(name).unwrap_or_default()),
                            }
                        }
                    }
                    section { class: SECTION,
                        SectionTitle { title: "Startup" }
                        Row { title: "Auto-connect on launch", description: "When enabled, the selected tunnel is connected when the app starts.",
                            Switch {
                                label: "Auto-connect on launch",
                                checked: settings.auto_connect_on_launch,
                                onchange: |checked| change_settings(|settings| settings.auto_connect_on_launch = checked),
                            }
                        }
                        Row { title: "Start at login", description: "Registers app autostart with the operating system.",
                            Switch {
                                label: "Start at login",
                                checked: settings.start_at_login,
                                onchange: |checked| change_settings(|settings| settings.start_at_login = checked),
                            }
                        }
                    }
                    Updates { is_enabled: settings.updater_enabled }
                }
            }
        }
    }
}

/// Only works in a build that can check the signature of a release.
#[component]
fn Updates(is_enabled: bool) -> Element {
    let is_active = use_resource(host::updater_is_active).read().unwrap_or(false);
    let mut updater = use_signal(|| Updater::Idle);
    let can_update = is_active && is_enabled;
    let status = if can_update {
        updater.read().describe()
    } else if host::is_available() {
        "Updater is disabled by policy until signed binaries are published.".to_owned()
    } else {
        "Updater is only available inside the desktop runtime.".to_owned()
    };
    let available = match &*updater.read() {
        Updater::Available(update) => Some(update.clone()),
        _ => None,
    };
    let is_busy = matches!(*updater.read(), Updater::Checking | Updater::Working(_));
    let check = move |_| async move {
        updater.set(Updater::Checking);
        updater.set(match host::check_for_update().await {
            Ok(Some(update)) => Updater::Available(update),
            Ok(None) => Updater::UpToDate,
            Err(error) => Updater::Failed(error.to_string()),
        });
    };
    let can_install = available.is_some();
    let install = move |_| {
        let available = available.clone();
        async move {
            let Some(update) = available else { return };
            updater.set(Updater::Working(InstallStep::Downloading { received: 0, total: None }));
            let result =
                host::install_update(&update, move |step| updater.set(Updater::Working(step)))
                    .await;
            updater.set(match result {
                Ok(()) => Updater::Installed,
                Err(error) => Updater::Failed(error.to_string()),
            });
        }
    };
    rsx! {
        section { class: "{SECTION} relative", class: if !is_active { "opacity-65" },
            SectionTitle { title: "Updates" }
            if !is_active {
                span { "aria-hidden": "true", class: "pointer-events-none absolute right-4 top-[11px] text-[11px] font-bold text-black",
                    "Disabled in current source-first release"
                }
            }
            Row { title: "Updater enabled", description: "Deferred until signed binaries and release signing are shipped.",
                Switch {
                    label: "Updater enabled",
                    checked: can_update,
                    disabled: !is_active,
                    onchange: |checked| change_settings(|settings| settings.updater_enabled = checked),
                }
            }
            Row { title: "Updater status", description: "No-update, available, download/install, and signature-failure states.",
                span { class: "w-[300px] max-w-[300px] text-right text-[11px] text-black whitespace-nowrap overflow-hidden text-ellipsis", "{status}" }
            }
            Row { title: "Actions", description: "Use check/install only when updater policy is enabled.",
                div { class: "flex items-center gap-2",
                    Button { kind: ButtonKind::Light, disabled: !can_update || is_busy, onclick: check, "Check now" }
                    Button { kind: ButtonKind::Light, disabled: !can_update || !can_install, onclick: install, "Install" }
                }
            }
        }
    }
}
