//! Root-independent fingerprint rotation configuration.

use crate::{parse_profile_slot, OsProfile, RotationMode};

/// Slots of `mode = "slots"` when the configuration names none.
pub const DEFAULT_PROFILE_SLOTS: [&str; 3] = ["chrome@windows", "firefox@windows", "safari@macos"];

/// Fingerprint rotation policy embedded in the engine configuration.
///
/// `None` means the key is not written, so the stealth mode preset decides.
#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct FingerprintRotationConfig {
    /// Enable rotation.
    pub enabled: Option<bool>,
    /// Rotation interval in seconds.
    pub interval_secs: Option<u64>,
    /// Rotation mode.
    pub mode: Option<RotationMode>,
    /// Browser/OS profile slots.
    pub profile_slots: Option<Vec<String>>,
}

impl FingerprintRotationConfig {
    /// Validate the serialized rotation policy without importing the engine runtime.
    pub fn validate(&self) -> Result<(), String> {
        let enabled = self.enabled == Some(true);
        let slots = self.profile_slots.as_deref();
        if enabled && self.interval_secs == Some(0) {
            return Err("fingerprint_rotation.interval_secs must be > 0 when rotation is enabled"
                .to_string());
        }
        if slots.is_some_and(|slots| slots.len() > 64) {
            return Err(
                "fingerprint_rotation.profile_slots must contain at most 64 entries".to_string()
            );
        }
        if enabled
            && self.mode == Some(RotationMode::Slots)
            && slots.is_some_and(|slots| slots.is_empty())
        {
            return Err(
                "fingerprint_rotation.profile_slots must not be empty in slots mode".to_string()
            );
        }
        for slot in slots.unwrap_or_default() {
            parse_profile_slot(slot, OsProfile::Windows).map_err(|error| {
                format!("fingerprint_rotation.profile_slots entry '{slot}': {error}")
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::FingerprintRotationConfig;
    use crate::RotationMode;

    #[test]
    fn defaults_leave_every_key_to_the_mode_preset() {
        let config = FingerprintRotationConfig::default();
        assert!(config.enabled.is_none());
        assert!(config.interval_secs.is_none());
        assert!(config.mode.is_none());
        assert!(config.profile_slots.is_none());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn validation_rejects_invalid_enabled_policy() {
        let mut config = FingerprintRotationConfig {
            enabled: Some(true),
            interval_secs: Some(0),
            ..Default::default()
        };
        assert_eq!(
            config.validate().expect_err("zero enabled interval must fail"),
            "fingerprint_rotation.interval_secs must be > 0 when rotation is enabled"
        );

        config.interval_secs = Some(1);
        config.mode = Some(RotationMode::Slots);
        config.profile_slots = Some(Vec::new());
        assert_eq!(
            config.validate().expect_err("enabled slots mode needs a slot"),
            "fingerprint_rotation.profile_slots must not be empty in slots mode"
        );
    }

    #[test]
    fn validation_rejects_bad_profile_slot() {
        let config = FingerprintRotationConfig {
            profile_slots: Some(vec!["chrome:windows".to_string()]),
            ..Default::default()
        };
        assert_eq!(
            config.validate().expect_err("legacy separator must fail"),
            "fingerprint_rotation.profile_slots entry 'chrome:windows': profile slot 'chrome:windows' uses ':', expected browser[@os]"
        );
    }
}
