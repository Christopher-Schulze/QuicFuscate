use super::{AntiReplaySection, ConfigError, EngineConfig, StealthFlags, StealthSettings};
use crate::optimize::OptimizeConfig;
use qf_fec::FecConfig;
use qf_stealth::StealthConfig;

/// Runtime projection for FEC, stealth, optimization, and anti-replay.
///
/// `EngineConfig::validate` must succeed before this reduced projection is
/// constructed. Transport policies and startup-owned engine sections remain
/// in the source `EngineConfig` and are consumed by their dedicated adapters.
#[derive(Clone)]
pub struct AppConfig {
    /// Forward error correction settings.
    pub fec: FecConfig,
    /// Stealth and obfuscation settings.
    pub stealth: StealthConfig,
    /// Written settings behind `stealth`, for projecting the mode of a QKey.
    pub stealth_settings: StealthSettings,
    /// Memory pool and optimization settings.
    pub optimize: OptimizeConfig,
    /// 0-RTT anti-replay protection settings.
    pub anti_replay: AntiReplaySection,
}

impl AppConfig {
    /// Project a validated engine configuration.
    pub fn from_engine_config(config: &EngineConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        let invalid = |error: &dyn std::fmt::Display| ConfigError::Validation(error.to_string());
        let stealth_settings = StealthSettings {
            stealth: config.stealth.clone(),
            fingerprint_rotation: config.fingerprint_rotation.clone(),
        };
        Ok(Self {
            fec: config.fec.to_runtime_config().map_err(|error| invalid(&error))?,
            stealth: stealth_settings.to_runtime_config()?,
            stealth_settings,
            optimize: config.optimization.to_runtime_config().map_err(|error| invalid(&error))?,
            anti_replay: config.anti_replay.clone(),
        })
    }

    /// Load configuration from a TOML string.
    pub fn from_toml(source: &str) -> Result<Self, ConfigError> {
        Self::from_toml_with_flags(source, &StealthFlags::default())
    }

    /// Load configuration from a TOML string and let explicit command-line
    /// flags override its keys.
    pub fn from_toml_with_flags(source: &str, flags: &StealthFlags) -> Result<Self, ConfigError> {
        let mut config = EngineConfig::from_toml(source)?;
        flags.apply(&mut config.stealth, &mut config.fingerprint_rotation)?;
        Self::from_engine_config(&config)
    }

    /// Validate all sub-configurations.
    pub fn validate(&self) -> Result<(), String> {
        self.fec.validate()?;
        self.stealth.validate()?;
        self.optimize.validate()?;
        self.anti_replay.validate().map_err(|error| error.to_string())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_config_rejects_unknown_engine_keys_before_projection() {
        let error = match AppConfig::from_toml(
            r#"
[connection]
remote = "127.0.0.1:4433"

[stealth]
unknown_setting = true
"#,
        ) {
            Ok(_) => panic!("unknown engine settings must not be silently dropped"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("unknown_setting"));
    }

    #[test]
    fn app_config_preserves_typed_engine_projection() {
        let config = AppConfig::from_toml(
            r#"
[connection]
remote = "127.0.0.1:4433"

[stealth]
initial_browser = "firefox"
initial_os = "linux"
padding_strategy = "browser-mimic"

[optimization]
memory_pool_size = 1048576
memory_pool_alignment = 4096
"#,
        )
        .expect("valid engine projection");
        assert_eq!(config.stealth.initial_browser, qf_stealth::BrowserProfile::Firefox);
        assert_eq!(config.stealth.initial_os, qf_stealth::OsProfile::Linux);
        assert_eq!(config.stealth.wire_shape, qf_stealth::WireShape::PersonaTrace);
        assert_eq!(config.optimize.block_size, 65_536);
        assert_eq!(config.optimize.pool_capacity, 16);
    }
}
