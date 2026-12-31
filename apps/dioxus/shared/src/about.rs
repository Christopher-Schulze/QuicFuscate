use dioxus::prelude::*;

const SPECS: [(&str, &str); 6] = [
    ("Engine", "Rust + Tokio"),
    ("Protocol", "Custom QUIC v1 [RFC 9000]"),
    ("Cipher", "AES-128-GCM | AEGIS-128L"),
    ("FEC", "Reed-Solomon | Fountain"),
    ("Stealth", "Real TLS | Adaptive Stealth Stack"),
    ("UI", "Svelte 5 | Tauri [App]"),
];

/// The card with version, building blocks and processor features.
#[component]
pub fn AboutContent(
    version: String,
    #[props(default)] cpu_features: Vec<String>,
    logo: &'static str,
) -> Element {
    rsx! {
        div { class: "flex flex-col items-center justify-center flex-1 h-full px-6",
            div { class: "flex flex-col items-center gap-6 w-full max-w-[340px] qf-enter-rise",
                section { class: "w-full rounded-2xl glass border border-edge/70 px-5 py-5 dashboard-heading-sans",
                    div { class: "flex flex-col items-center gap-2",
                        div { class: "flex flex-col items-center gap-1",
                            img {
                                src: logo,
                                alt: "QuicFuscate logo",
                                class: "h-[82px] w-[82px] object-contain select-none",
                                draggable: "false",
                            }
                            h1 { class: "text-[18px] font-semibold text-text-primary tracking-tight", "QuicFuscate" }
                        }
                        p { class: "text-[11px] text-text-tertiary text-center leading-relaxed",
                            "Open-source obfuscated QUIC tunnel"
                        }
                    }
                    div { class: "flex items-center justify-center gap-2 mt-3",
                        span { class: "px-2 py-0.5 rounded glass-subtle text-[10px] text-text-secondary", "{version}" }
                        span { class: "px-2 py-0.5 rounded bg-accent-muted border border-edge-accent text-[10px] text-accent",
                            "OSS"
                        }
                    }
                    div { class: "w-full h-px bg-edge mt-4" }
                    div { class: "mt-3 space-y-0",
                        for (index, (key, value)) in SPECS.into_iter().enumerate() {
                            div {
                                key: "{key}",
                                class: "flex items-center justify-between py-1.5 gap-4 qf-enter-fade",
                                style: "animation-duration: 200ms; animation-delay: {150 + index * 40}ms",
                                span { class: "text-[11px] text-text-ghost", "{key}" }
                                span { class: "text-[11px] text-text-tertiary", "{value}" }
                            }
                        }
                    }
                    if !cpu_features.is_empty() {
                        div { class: "w-full h-px bg-edge mt-4" }
                        div { class: "w-full mt-3",
                            p { class: "text-[10px] font-medium tracking-widest text-text-ghost mb-2", "CPU Features" }
                            div { class: "flex flex-wrap gap-1",
                                for feature in cpu_features {
                                    span {
                                        key: "{feature}",
                                        class: "px-1.5 py-0.5 rounded glass-subtle text-[9px] text-text-tertiary",
                                        "{feature}"
                                    }
                                }
                            }
                        }
                    }
                    div { class: "w-full h-px bg-edge mt-4" }
                    p { class: "text-[10px] text-text-ghost/60 text-center leading-relaxed mt-3",
                        "Censorship-resistant VPN tunneling"
                        br {}
                        "over obfuscated QUIC transport"
                    }
                }
            }
        }
    }
}
