use crate::config_file::{self, Key};
use dioxus::prelude::*;
use qf_ui_shared::{Select, SelectOption, Switch};

const STEALTH: [SelectOption; 6] = [
    ("dynamic", "dynamic"),
    ("performance", "performance"),
    ("stealth", "stealth"),
    ("Stealth MAX", "Stealth MAX"),
    ("manual", "manual"),
    ("off", "off"),
];
const FEC: [SelectOption; 2] = [("auto", "Auto"), ("off", "Off")];
const CONGESTION_CONTROL: [SelectOption; 4] =
    [("reno", "Reno"), ("cubic", "CUBIC"), ("bbr2", "BBR2"), ("bbr3", "BBR3")];
/// Shown when the file names an algorithm that this list does not know.
const CUSTOM: SelectOption = ("__custom__", "Custom [from TOML]");

/// Key, name and default of the switches of the manual mode.
const FLAGS: [(&str, &str, bool); 7] = [
    ("enable_http3_masquerading", "HTTP3 Masquerading", true),
    ("use_tls_cover", "TLS Cover Extras", true),
    ("use_qpack_headers", "QPACK Headers", true),
    ("enable_traffic_padding", "Traffic Padding", false),
    ("enable_timing_obfuscation", "Timing Obfuscation", false),
    ("enable_protocol_mimicry", "Protocol Mimicry", true),
    ("enable_doh", "DoH", true),
];

const STEALTH_MODE: Key = ("stealth", "mode");
const FEC_MODE: Key = ("fec", "mode");
const CC_ALGORITHM: Key = ("transport", "cc_algorithm");
const MTU: Key = ("transport", "mtu");
const PACING: Key = ("transport", "enable_pacing");
const MTU_DIGITS: usize = 4;

/// The configuration file and the text fields that may contain something it does not accept yet.
#[derive(Clone, Default, PartialEq)]
pub struct Presets {
    pub file: String,
    mtu: String,
    cover_targets: String,
}

fn parse_mtu(text: &str) -> Option<u16> {
    let text = text.trim();
    let is_number = !text.is_empty() && text.bytes().all(|digit| digit.is_ascii_digit());
    text.parse().ok().filter(|mtu| is_number && (1200..=9000).contains(mtu))
}

fn known(options: &'static [SelectOption], value: &str) -> Option<&'static str> {
    options.iter().map(|(each, _)| *each).find(|each| *each == value)
}

impl Presets {
    pub fn from_file(file: &str) -> Self {
        let file = config_file::with_line_breaks(file);
        // The interface has no switch for pacing, because every algorithm it offers needs it.
        let file = config_file::write(&file, PACING, "true").unwrap_or(file);
        Self {
            mtu: config_file::read(&file, MTU).unwrap_or_default(),
            cover_targets: config_file::cover_targets(&file),
            file,
        }
    }

    pub fn is_valid(&self) -> bool {
        self.mtu.trim().is_empty() || parse_mtu(&self.mtu).is_some()
    }

    fn stealth(&self) -> &'static str {
        config_file::read(&self.file, STEALTH_MODE)
            .and_then(|mode| known(&STEALTH, &mode))
            .unwrap_or("dynamic")
    }

    fn fec(&self) -> &'static str {
        let mode = config_file::read(&self.file, FEC_MODE).unwrap_or_default().to_lowercase();
        if matches!(mode.as_str(), "off" | "zero") {
            "off"
        } else {
            "auto"
        }
    }

    fn congestion_control(&self) -> &'static str {
        match config_file::read(&self.file, CC_ALGORITHM) {
            Some(name) => {
                known(&CONGESTION_CONTROL, &name.trim().to_lowercase()).unwrap_or(CUSTOM.0)
            }
            None => "bbr3",
        }
    }

    fn flag(&self, key: &'static str, default: bool) -> bool {
        match config_file::read(&self.file, ("stealth", key))
            .map(|value| value.to_lowercase())
            .as_deref()
        {
            Some("true") => true,
            Some("false") => false,
            _ => default,
        }
    }

    /// A value that cannot be written leaves the file as it is.
    fn write(&mut self, key: Key, value: &str) {
        if let Some(file) = config_file::write(&self.file, key, value) {
            self.file = file;
        }
    }
}

const NAME: &str = "text-[11px] font-semibold text-black whitespace-nowrap dashboard-heading-sans";

#[component]
pub fn PresetsPanel(presets: Signal<Presets>) -> Element {
    let mut change = move |change: &dyn Fn(&mut Presets)| change(&mut presets.write());
    let shown = presets.read();
    let algorithm = shown.congestion_control();
    let mut algorithms = CONGESTION_CONTROL.to_vec();
    if algorithm == CUSTOM.0 {
        algorithms.push(CUSTOM);
    }
    let is_manual = shown.stealth() == "manual";
    rsx! {
        section { class: "rounded-xl glass px-5 pt-4 pb-5",
            div { class: "mb-3 text-[11px] font-semibold text-black dashboard-heading-sans", "Connection Presets" }
            div { class: "grid grid-cols-2 gap-x-8 pane-first-item-offset",
                div { class: "flex min-w-0 flex-col gap-3",
                    div { class: "grid grid-cols-[64px_156px] items-center gap-2",
                        div { class: NAME, "Stealth" }
                        Select {
                            label: "Stealth preset",
                            options: STEALTH.to_vec(),
                            value: shown.stealth(),
                            onchange: move |mode| change(&|presets| presets.write(STEALTH_MODE, &config_file::quoted(mode))),
                        }
                    }
                    div { class: "grid grid-cols-[64px_156px] items-center gap-2",
                        div { class: NAME, "FEC" }
                        Select {
                            label: "FEC preset",
                            options: FEC.to_vec(),
                            value: shown.fec(),
                            onchange: move |mode| change(&|presets| presets.write(FEC_MODE, &config_file::quoted(mode))),
                        }
                    }
                }
                div { class: "flex min-w-0 flex-col gap-3",
                    div { class: "flex w-full items-center justify-between gap-3",
                        div { class: NAME, "Congestion Control" }
                        div { class: "w-[156px] shrink-0",
                            Select {
                                label: "Congestion control",
                                options: algorithms,
                                value: algorithm,
                                class: "w-full",
                                onchange: move |name| {
                                    if name != CUSTOM.0 {
                                        change(&|presets| presets.write(CC_ALGORITHM, &config_file::quoted(name)));
                                    }
                                },
                            }
                        }
                    }
                    div { class: "flex w-full items-center justify-between gap-3",
                        div { class: NAME, "MTU" }
                        input {
                            r#type: "text",
                            inputmode: "numeric",
                            "aria-label": "MTU",
                            value: "{shown.mtu}",
                            maxlength: "{MTU_DIGITS}",
                            class: "w-[156px] shrink-0 h-8 min-h-8 px-2.5 rounded-md glass-nav-pill glass-select-edge text-[11px] text-black mono outline-none",
                            oninput: move |event| {
                                let text: String = event.value().chars().take(MTU_DIGITS).collect();
                                change(&|presets| {
                                    if parse_mtu(&text).is_some() {
                                        presets.write(MTU, text.trim());
                                    }
                                    presets.mtu.clone_from(&text);
                                });
                            },
                        }
                    }
                }
            }
            if is_manual {
                div { class: "unfold",
                    div { class: "border-t border-edge/60",
                        div { class: "mt-3 pt-3 pb-3",
                            div { class: "grid grid-cols-3 gap-2.5",
                                for (key, label, default) in FLAGS {
                                    div { key: "{key}", class: "flex w-full items-center justify-between rounded-lg glass-nav-pill px-2.5 py-1.5",
                                        div { class: "text-[11px] text-black", "{label}" }
                                        Switch {
                                            label,
                                            checked: shown.flag(key, default),
                                            onchange: move |checked: bool| change(&|presets| presets.write(("stealth", key), &checked.to_string())),
                                        }
                                    }
                                }
                            }
                            div { class: "mt-2.5 flex w-full items-center justify-between gap-3 rounded-lg glass-nav-pill px-2.5 py-1.5",
                                div { class: "text-[11px] text-black whitespace-nowrap", "Cover Targets" }
                                input {
                                    "aria-label": "Cover targets",
                                    placeholder: "host or host:port, comma separated",
                                    value: "{shown.cover_targets}",
                                    class: "w-[220px] shrink-0 h-7 px-2 rounded-md glass-nav-pill glass-select-edge text-[11px] text-black mono outline-none",
                                    oninput: move |event| {
                                        let text = event.value();
                                        change(&|presets| {
                                            if let Some(file) = config_file::write_cover_targets(&presets.file, &text) {
                                                presets.file = file;
                                            }
                                            presets.cover_targets.clone_from(&text);
                                        });
                                    },
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_show_the_file_and_fall_back_to_the_defaults() {
        let presets = Presets::from_file("[transport]\ncc_algorithm = \"BBR2\"\nmtu = 1400\n[stealth]\nmode = \"manual\"\nenable_doh = false\n[fec]\nmode = \"zero\"\n");
        assert_eq!(
            (presets.congestion_control(), presets.stealth(), presets.fec(), presets.mtu.as_str()),
            ("bbr2", "manual", "off", "1400")
        );
        assert_eq!(
            (presets.flag("enable_doh", true), presets.flag("enable_traffic_padding", false)),
            (false, false)
        );
        assert!(presets.file.contains("enable_pacing = true"));
        let empty = Presets::from_file("");
        assert_eq!(
            (empty.congestion_control(), empty.stealth(), empty.fec()),
            ("bbr3", "dynamic", "auto")
        );
        assert_eq!(
            Presets::from_file("[transport]\ncc_algorithm = \"vegas\"").congestion_control(),
            CUSTOM.0
        );
    }

    #[test]
    fn only_a_usable_mtu_can_be_saved() {
        let valid = |mtu: &str| Presets { mtu: mtu.to_owned(), ..Presets::default() }.is_valid();
        assert_eq!(["", "1200", "9000"].map(valid), [true; 3]);
        assert_eq!(["99", "1199", "9001", "+140", "x"].map(valid), [false; 5]);
    }
}
