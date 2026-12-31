//! Translation into the types of the engine. Every match is complete, so a value that only one side knows does not compile.
use super::{
    BrowserProfile, FecMode, HopPersonaConfig, HopRole, OsProfile, PersistedDiversityPolicy,
    PersistedHopPolicy,
};

impl From<HopRole> for qf_engine_types::HopRole {
    fn from(role: HopRole) -> Self {
        match role {
            HopRole::Relay => Self::Relay,
            HopRole::Exit => Self::Exit,
        }
    }
}

impl From<FecMode> for qf_engine_types::FecMode {
    fn from(mode: FecMode) -> Self {
        match mode {
            FecMode::Off => Self::Off,
            FecMode::Auto => Self::Auto,
        }
    }
}

impl From<BrowserProfile> for qf_stealth::BrowserProfile {
    fn from(browser: BrowserProfile) -> Self {
        match browser {
            BrowserProfile::Chrome => Self::Chrome,
            BrowserProfile::Firefox => Self::Firefox,
            BrowserProfile::Safari => Self::Safari,
            BrowserProfile::Edge => Self::Edge,
        }
    }
}

impl From<OsProfile> for qf_stealth::OsProfile {
    fn from(os: OsProfile) -> Self {
        match os {
            OsProfile::Windows => Self::Windows,
            OsProfile::MacOS => Self::MacOS,
            OsProfile::Linux => Self::Linux,
            OsProfile::IOS => Self::IOS,
            OsProfile::Android => Self::Android,
        }
    }
}

impl From<HopPersonaConfig> for qf_engine_types::HopPersonaConfig {
    fn from(persona: HopPersonaConfig) -> Self {
        Self { browser: persona.browser.into(), os: persona.os.into() }
    }
}

impl From<PersistedDiversityPolicy> for qf_engine_types::CircuitDiversityPolicy {
    fn from(policy: PersistedDiversityPolicy) -> Self {
        let PersistedDiversityPolicy { provider, region, jurisdiction, failure_domain } = policy;
        Self { provider, region, jurisdiction, failure_domain }
    }
}

impl From<PersistedHopPolicy> for qf_engine_types::HopPolicyOverrides {
    fn from(policy: PersistedHopPolicy) -> Self {
        let PersistedHopPolicy {
            persona,
            fec_mode,
            enable_traffic_padding,
            enable_timing_obfuscation,
            removed_cover_ping: _,
        } = policy;
        Self {
            persona: persona.map(Into::into),
            fec_mode: fec_mode.map(Into::into),
            enable_traffic_padding,
            enable_timing_obfuscation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::default_max_hops;

    #[test]
    fn the_default_length_of_a_circuit_is_that_of_the_engine() {
        assert_eq!(default_max_hops(), qf_engine_types::DEFAULT_PRODUCT_HOPS);
    }
}
