use super::close_dialog;
use crate::api;
use crate::state::sign_in_again;
use dioxus::prelude::*;
use qf_ui_contracts::admin::{Bandwidth, BandwidthPolicy, Client, ClientBandwidth};
use qf_ui_shared::{format, notify, Button, ButtonKind, Dialog, DialogTitle, Field, Tone};

const LONGEST_NUMBER: usize = 20;

/// Names and identifiers of the numbers that can be changed.
const FIELDS: [(&str, &str); 5] = [
    ("bandwidth-rate", "Rate (bytes/s)"),
    ("bandwidth-burst", "Burst (bytes)"),
    ("bandwidth-daily", "Daily quota (bytes)"),
    ("bandwidth-monthly", "Monthly quota (bytes)"),
    ("bandwidth-weight", "Weight (>=1)"),
];

/// The policy in the fields, or what is wrong with it in the words of the server.
fn parse(fields: &[Signal<String>; 5]) -> Result<BandwidthPolicy, String> {
    let policy =
        read_numbers(fields).ok_or("All fields must be non-negative integers (weight >= 1).")?;
    policy.validate()?;
    Ok(policy)
}

fn read_numbers(fields: &[Signal<String>; 5]) -> Option<BandwidthPolicy> {
    let [rate, burst, daily, monthly, weight] = fields.map(|field| field.peek().trim().to_owned());
    Some(BandwidthPolicy {
        rate_bytes_per_second: rate.parse().ok()?,
        burst_bytes: burst.parse().ok()?,
        daily_quota_bytes: daily.parse().ok()?,
        monthly_quota_bytes: monthly.parse().ok()?,
        weight: weight.parse().ok()?,
    })
}

/// Use and limits of one client.
#[component]
pub fn BandwidthDialog(client: Client) -> Element {
    let path = use_signal(|| format!("/api/clients/{}", client.id));
    let mut bandwidth = use_signal(|| None::<Bandwidth>);
    let mut problem = use_signal(|| None::<String>);
    let mut is_loading = use_signal(|| true);
    let mut is_saving = use_signal(|| false);
    let fields: [Signal<String>; 5] = std::array::from_fn(|_| use_signal(String::new));
    let read = move || async move {
        is_loading.set(true);
        problem.set(None);
        match api::get::<ClientBandwidth>(&format!("{}/bandwidth", path.peek())).await {
            Ok(answer) => {
                let policy = answer.bandwidth.policy;
                let numbers = [
                    policy.rate_bytes_per_second,
                    policy.burst_bytes,
                    policy.daily_quota_bytes,
                    policy.monthly_quota_bytes,
                    policy.weight.into(),
                ];
                for (mut field, number) in fields.into_iter().zip(numbers) {
                    field.set(number.to_string());
                }
                bandwidth.set(Some(answer.bandwidth));
            }
            Err(error) if error.is_missing() => {
                problem.set(Some("Bandwidth policy not configured for this client.".to_owned()))
            }
            Err(error) => problem.set(error.explanation().map(str::to_owned)),
        }
        is_loading.set(false);
    };
    use_future(read);
    // Both changes end by reading the numbers again.
    let finish = move |result: Result<(), api::ApiError>, done: &'static str| async move {
        is_saving.set(false);
        match result {
            Ok(()) => {
                notify(Tone::Success, done);
                read().await;
            }
            Err(error) => {
                sign_in_again(Some(&error));
                problem.set(error.explanation().map(str::to_owned));
            }
        }
    };
    let save = move |_| async move {
        let policy = match parse(&fields) {
            Ok(policy) => policy,
            Err(reason) => return problem.set(Some(reason)),
        };
        is_saving.set(true);
        problem.set(None);
        finish(api::act(&format!("{}/bandwidth", path.peek()), &policy).await, "Bandwidth updated")
            .await;
    };
    let reset = move |_| async move {
        is_saving.set(true);
        problem.set(None);
        finish(
            api::act(&format!("{}/quota/reset", path.peek()), &api::nothing()).await,
            "Quota reset",
        )
        .await;
    };
    let can_change = bandwidth.read().is_some() && problem.read().is_none();
    rsx! {
        Dialog { title: "Bandwidth & Quota", class: "w-[360px]", onclose: |()| close_dialog(),
            div { class: "dialog-header-pad", DialogTitle { "Bandwidth & Quota" } }
            div { class: "dialog-body-pad space-y-3",
                div { class: "text-[10px] font-semibold uppercase tracking-[0.12em] text-black/55", "{client.ip}" }
                if is_loading() {
                    div { class: "flex items-center justify-center py-6",
                        div { class: "h-4 w-4 border-2 border-accent border-t-transparent rounded-full animate-spin" }
                    }
                } else if let Some(problem) = problem() {
                    div { class: "text-[11px] text-red-500 leading-relaxed", "{problem}" }
                } else if let Some(bandwidth) = bandwidth() {
                    div { class: "rounded-lg border border-edge/70 bg-white/70 px-3 py-2.5 space-y-1.5 text-[10.5px]",
                        Use { label: "Daily used", used: bandwidth.daily_used_bytes, remaining: bandwidth.daily_remaining_bytes }
                        Use { label: "Monthly used", used: bandwidth.monthly_used_bytes, remaining: bandwidth.monthly_remaining_bytes }
                        Use { label: "Uplink avail.", used: bandwidth.uplink_available_bytes }
                        Use { label: "Downlink avail.", used: bandwidth.downlink_available_bytes }
                    }
                    div { class: "space-y-2.5",
                        for ((id, label), value) in FIELDS.into_iter().zip(fields) {
                            Field { key: "{id}", id, label, value, max: LONGEST_NUMBER }
                        }
                    }
                } else {
                    div { class: "text-[11px] text-black/50 text-center py-4", "No bandwidth data" }
                }
            }
            div { class: "dialog-footer-pad",
                Button { class: "flex-1", onclick: |_| close_dialog(), "Close" }
                if can_change {
                    Button { kind: ButtonKind::Light, class: "flex-1", disabled: is_saving(), onclick: reset, "Reset Quota" }
                    Button { kind: ButtonKind::Primary, class: "flex-1 min-w-[100px]", busy: is_saving(), onclick: save, "Save" }
                }
            }
        }
    }
}

/// An amount, or how much of a quota is used.
#[component]
fn Use(label: &'static str, used: u64, #[props(default)] remaining: Option<u64>) -> Element {
    let quota = remaining
        .map(|remaining| format!(" / {}", format::short_bytes(used.saturating_add(remaining))))
        .unwrap_or_default();
    rsx! {
        div { class: "flex justify-between",
            span { class: "text-black/60", "{label}" }
            span { class: "font-semibold text-black", "{format::short_bytes(used)}{quota}" }
        }
    }
}
