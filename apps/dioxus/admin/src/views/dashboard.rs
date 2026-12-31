use super::ViewHeader;
use crate::api;
use crate::panels::IpAccessPanel;
use crate::state::{read_status, report, use_polling, REFRESH, STATUS};
use dioxus::prelude::*;
use qf_ui_contracts::admin::{Metrics, Status};
use qf_ui_shared::browser::{monotonic_ms, next_frame, page_is_visible};
use qf_ui_shared::{format, notify, Button, ButtonKind, Tone};
use std::time::Duration;

const NOTHING: &str = "-";
/// Longer gaps give no rate, for example after the computer slept.
const MAX_SAMPLE_GAP_MS: f64 = 5000.0;
/// How long a number takes to reach its new value.
const COUNTING_MS: f64 = 560.0;

/// Rates in bits per second.
#[derive(Clone, Copy, Default, PartialEq)]
struct Traffic {
    inbound: f64,
    outbound: f64,
}

/// The byte counters at one moment.
#[derive(Clone, Copy)]
struct Sample {
    at: f64,
    inbound: u64,
    outbound: u64,
}

fn traffic(before: Option<Sample>, now: Sample) -> Traffic {
    let Some(before) = before else { return Traffic::default() };
    let elapsed = now.at - before.at;
    let counts_on = now.inbound >= before.inbound && now.outbound >= before.outbound;
    if elapsed <= 0.0 || elapsed > MAX_SAMPLE_GAP_MS || !counts_on {
        return Traffic::default();
    }
    let rate = |now: u64, before: u64| (now - before) as f64 * 8000.0 / elapsed;
    Traffic {
        inbound: rate(now.inbound, before.inbound),
        outbound: rate(now.outbound, before.outbound),
    }
}

#[component]
pub fn DashboardView() -> Element {
    // Missing until the first answer, even if that was an error.
    let mut has_status = use_signal(|| false);
    let mut metrics = use_signal(|| None::<Option<Metrics>>);
    let mut rates = use_signal(Traffic::default);
    let mut sample = use_signal(|| None::<Sample>);
    // Hides the numbers until the next refresh.
    let mut is_cleared = use_signal(|| false);
    use_polling(Duration::from_millis(1200), move || async move {
        match read_status().await {
            Ok(status) => {
                let now = Sample {
                    at: monotonic_ms(),
                    inbound: status.bytes_in,
                    outbound: status.bytes_out,
                };
                rates.set(traffic(*sample.peek(), now));
                sample.set(Some(now));
            }
            Err(error) => report(&error),
        }
        has_status.set(true);
    });
    use_polling(Duration::from_millis(15_000), move || async move {
        match api::get::<Metrics>("/api/metrics/json").await {
            Ok(answer) => metrics.set(Some(Some(answer))),
            Err(error) => {
                report(&error);
                if metrics.peek().is_none() {
                    metrics.set(Some(None));
                }
            }
        }
    });
    let status = STATUS.read();
    let shown: Option<&Status> = status.as_ref().filter(|_| !is_cleared());
    let from_status = |value: fn(&Status) -> String| {
        (is_cleared() || has_status()).then(|| shown.map_or_else(|| NOTHING.to_owned(), value))
    };
    let from_metrics = |name: &str, text: fn(u64) -> String| {
        if is_cleared() {
            return Some(NOTHING.to_owned());
        }
        metrics.read().as_ref().map(|metrics| {
            metrics
                .as_ref()
                .and_then(|metrics| metrics.count(name))
                .map_or_else(|| NOTHING.to_owned(), text)
        })
    };
    let amount =
        |bytes: u64| if bytes == 0 { NOTHING.to_owned() } else { format::short_bytes(bytes) };
    let rate = |bits: f64| if is_cleared() { Some(0.0) } else { has_status().then_some(bits) };
    rsx! {
        div { class: "app-pane-scroll flex flex-1 min-h-0 overflow-y-auto",
            div { class: "w-full px-6 py-6 space-y-5",
                ViewHeader { title: "Dashboard", is_online: status.is_some(),
                    Button {
                        onclick: move |_| {
                            notify(Tone::Info, "Refreshed");
                            is_cleared.set(false);
                            *REFRESH.write() += 1;
                        },
                        "Refresh"
                    }
                }
                section { class: "rounded-xl glass",
                    div { class: "pane-header flex items-start justify-between",
                        div { class: "text-[11px] text-black font-semibold dashboard-heading-sans", "Server" }
                        Button { kind: ButtonKind::Light, onclick: move |_| is_cleared.set(true), "Clear" }
                    }
                    div { class: "pane-body grid grid-cols-4 gap-y-5 gap-x-8",
                        Figure { label: "Listen", value: from_status(|status| status.listen.clone()) }
                        Figure { label: "Uptime", value: from_status(|status| format::short_duration(status.uptime_secs)) }
                        Rate { label: "Upstream", bits_per_second: rate(rates.read().inbound) }
                        Rate { label: "Downstream", bits_per_second: rate(rates.read().outbound) }
                        Figure { label: "Clients", value: from_status(|status| status.clients_active.to_string()) }
                        Figure { label: "Rejected", value: from_metrics(Metrics::REJECTED, format::count) }
                        Figure { label: "Inbound Total", value: from_metrics(Metrics::BYTES_IN, amount) }
                        Figure { label: "Outbound Total", value: from_metrics(Metrics::BYTES_OUT, amount) }
                    }
                }
                IpAccessPanel {}
            }
        }
    }
}

/// One number with its name. Without a value it is still loading.
#[component]
fn Figure(label: &'static str, value: Option<String>) -> Element {
    rsx! {
        div { class: "h-[68px] rounded-[10px] border border-[rgba(255,255,255,0.82)] bg-white/72 px-3 py-2.5 shadow-[inset_0_1px_0_rgba(255,255,255,0.88),0_1px_3px_rgba(18,26,44,0.08)]",
            div { class: "flex h-full flex-col min-w-0",
                div { class: "h-[12px] leading-[12px] text-[10px] font-semibold text-black/54 tracking-[0.03em] truncate dashboard-heading-sans", "{label}" }
                if let Some(value) = value {
                    div { class: "mt-[11px] h-[16px] leading-[16px]",
                        div { class: "text-[11px] font-semibold truncate text-center text-[#6366f1] dashboard-heading-sans", "{value}" }
                    }
                } else {
                    div { class: "mt-[12px] h-[15px] flex items-center justify-center",
                        div { role: "status", "aria-label": "Loading", class: "animate-pulse bg-surface-3 h-[10px] w-[64px] rounded" }
                    }
                }
                div { class: "mt-auto h-[11px] leading-[11px]", "aria-hidden": "true" }
            }
        }
    }
}

/// A rate that counts to its new value instead of jumping.
#[component]
fn Rate(label: &'static str, bits_per_second: ReadSignal<Option<f64>>) -> Element {
    let mut shown = use_signal(|| None::<f64>);
    use_resource(move || async move {
        let Some(target) = bits_per_second() else { return };
        let start = shown.peek().unwrap_or(target);
        if !page_is_visible() || (target - start).abs() < 0.5 {
            shown.set(Some(target));
            return;
        }
        let begin = monotonic_ms();
        loop {
            let part = ((next_frame().await - begin) / COUNTING_MS).min(1.0);
            shown.set(Some(start + (target - start) * (1.0 - (1.0 - part).powi(3))));
            if part >= 1.0 {
                return;
            }
        }
    });
    let value = bits_per_second().map(|target| {
        if target > 0.0 {
            format::short_bit_rate(shown().unwrap_or(target))
        } else {
            NOTHING.to_owned()
        }
    });
    rsx! { Figure { label, value } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rate_needs_two_samples_that_belong_together() {
        let sample = |at, inbound, outbound| Sample { at, inbound, outbound };
        let rates = |before, now| {
            let traffic = traffic(before, now);
            (traffic.inbound, traffic.outbound)
        };
        assert_eq!(
            rates(Some(sample(1000.0, 0, 100)), sample(2000.0, 125_000, 100)),
            (1_000_000.0, 0.0)
        );
        assert_eq!(rates(None, sample(2000.0, 5, 5)), (0.0, 0.0));
        for before in [sample(2000.0, 0, 0), sample(-4000.0, 0, 0), sample(1000.0, 6, 0)] {
            assert_eq!(rates(Some(before), sample(2000.0, 5, 5)), (0.0, 0.0));
        }
    }
}
