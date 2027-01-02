//! Root-independent stealth configuration value contracts.

/// High-level stealth operating modes controlling which obfuscation features are active.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub enum StealthMode {
    /// No stealth features.
    #[serde(rename = "off")]
    Off,
    /// Cheap browser baseline. Costly stealth features stay off.
    #[serde(rename = "performance")]
    Performance,
    /// Balanced stealth.
    #[serde(rename = "stealth")]
    Stealth,
    /// Aggressive stealth.
    #[serde(rename = "Stealth MAX")]
    StealthMax,
    /// Operator-selected stealth flags and payload cipher.
    #[serde(rename = "manual")]
    Manual,
    /// Starts like performance and escalates.
    #[default]
    #[serde(rename = "dynamic")]
    Dynamic,
}

impl StealthMode {
    /// The one config name for this mode.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Performance => "performance",
            Self::Stealth => "stealth",
            Self::StealthMax => "Stealth MAX",
            Self::Manual => "manual",
            Self::Dynamic => "dynamic",
        }
    }

    /// The mode with this config name, or `None` for any other text.
    pub fn from_name(name: &str) -> Option<Self> {
        [Self::Off, Self::Performance, Self::Stealth, Self::StealthMax, Self::Manual, Self::Dynamic]
            .into_iter()
            .find(|mode| mode.as_str() == name)
    }

    /// The mode that a QKey names. Releases up to September 2026 issued `auto` and
    /// `max` for today's `dynamic` and `Stealth MAX`.
    pub fn from_qkey_name(name: &str) -> Result<Self, String> {
        let name = name.trim();
        Self::from_name(name)
            .or_else(|| match name.to_ascii_lowercase().as_str() {
                "auto" => Some(Self::Dynamic),
                "max" => Some(Self::StealthMax),
                _ => None,
            })
            .ok_or_else(|| {
                format!("the QKey names the unknown stealth mode '{name}'; update QuicFuscate or request a new QKey")
            })
    }

    /// Whether a configuration file can leave this mode out.
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Controls how fingerprint profiles are cycled during rotation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RotationMode {
    /// Single profile - no rotation.
    #[default]
    Fixed,
    /// Rotate through configured slots.
    Slots,
    /// Rotate through all available profiles.
    All,
}

#[cfg(test)]
mod tests {
    use super::{RotationMode, StealthMode};

    #[test]
    fn wire_shape_serialization_is_stable() {
        let encoded =
            serde_json::to_string(&crate::wire_budget::WireShape::FixedCell).expect("serialize");
        assert_eq!(encoded, "\"fixed-cell\"");
        let decoded: crate::wire_budget::WireShape =
            serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, crate::wire_budget::WireShape::FixedCell);
    }

    #[test]
    fn stealth_mode_has_one_name() {
        assert_eq!(
            serde_json::from_str::<StealthMode>("\"Stealth MAX\"").unwrap(),
            StealthMode::StealthMax
        );
        assert_eq!(
            serde_json::from_str::<StealthMode>("\"dynamic\"").unwrap(),
            StealthMode::Dynamic
        );
        assert_eq!(serde_json::to_string(&StealthMode::Performance).unwrap(), "\"performance\"");
        assert!(serde_json::from_str::<StealthMode>("\"anti-dpi\"").is_err());
        assert!(serde_json::from_str::<StealthMode>("\"auto\"").is_err());
        assert!(serde_json::from_str::<StealthMode>("\"base\"").is_err());
        assert!(serde_json::from_str::<StealthMode>("\"max\"").is_err());
    }

    #[test]
    fn rotation_modes_are_distinct() {
        assert_ne!(RotationMode::Fixed, RotationMode::Slots);
        assert_ne!(RotationMode::Slots, RotationMode::All);
    }
}
