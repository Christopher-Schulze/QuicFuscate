use crate::{host, LOGO};
use dioxus::prelude::*;
use qf_ui_contracts::VERSION;
use qf_ui_shared::AboutContent;

#[component]
pub fn AboutView() -> Element {
    let features = use_resource(host::cpu_features);
    // Without an answer the card just has no processor section.
    let cpu_features = features
        .read()
        .as_ref()
        .and_then(|answer| answer.as_ref().ok())
        .cloned()
        .unwrap_or_default();
    rsx! {
        AboutContent { version: format!("v{VERSION}"), cpu_features, logo: LOGO }
    }
}
