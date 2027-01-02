//! Subsystem initialization and management.

use std::sync::Arc;

use crate::optimize::OptimizationManager;
use crate::stealth::StealthRuntimeOwner;
use crate::time_source::ProtocolClock;
use qf_engine_types::{EngineConfig, EngineError};

use super::ClientSubsystems;

#[cfg(test)]
pub fn init_subsystems_with_runtime(
    config: &EngineConfig,
    runtime_owner: Option<Arc<StealthRuntimeOwner>>,
) -> Result<ClientSubsystems, EngineError> {
    let optimization_manager = Arc::new(OptimizationManager::from_cfg(
        config.optimization.to_runtime_config().expect("test optimization config"),
    ));
    init_subsystems_with_runtime_and_clock(
        config,
        runtime_owner,
        optimization_manager,
        &ProtocolClock::default(),
    )
}

pub fn init_subsystems_with_runtime_and_clock(
    config: &EngineConfig,
    runtime_owner: Option<Arc<StealthRuntimeOwner>>,
    optimization_manager: Arc<OptimizationManager>,
    clock: &ProtocolClock,
) -> Result<ClientSubsystems, EngineError> {
    config
        .validate()
        .map_err(|error| EngineError::Config(format!("Invalid engine configuration: {error}")))?;
    let stealth = init_stealth(config, runtime_owner, optimization_manager, clock)?;
    Ok(ClientSubsystems { stealth })
}

fn init_stealth(
    config: &EngineConfig,
    runtime_owner: Option<Arc<StealthRuntimeOwner>>,
    optimization_manager: Arc<OptimizationManager>,
    clock: &ProtocolClock,
) -> Result<Arc<crate::stealth::StealthManager>, EngineError> {
    use crate::crypto::CryptoManager;
    use crate::stealth::StealthManager;

    let stealth_config = config
        .stealth
        .to_runtime_config(&config.fingerprint_rotation)
        .map_err(|error| EngineError::Config(format!("Stealth config error: {error}")))?;
    let crypto_mgr = Arc::new(CryptoManager::new());
    Ok(Arc::new(StealthManager::new_with_runtime_owner_and_clock(
        stealth_config,
        optimization_manager,
        crypto_mgr,
        runtime_owner,
        clock.clone(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_engine_stealth_projection_is_canonical() {
        let config = EngineConfig::default();
        let runtime = config
            .stealth
            .to_runtime_config(&config.fingerprint_rotation)
            .expect("default stealth projection");
        assert_eq!(runtime.mode, crate::stealth::StealthMode::Dynamic);
        assert_eq!(runtime.initial_browser, crate::stealth::BrowserProfile::Chrome);
        assert_eq!(runtime.initial_os, crate::stealth::OsProfile::Windows);
    }

    #[test]
    fn test_init_subsystems_default_config() {
        let config = EngineConfig::default();
        let result = init_subsystems_with_runtime(&config, None);
        assert!(result.is_ok(), "init_subsystems with default config must succeed");
        let subs = result.unwrap();
        // Verify the active client subsystem is initialized.
        let _stealth_ref = &subs.stealth;
    }

    #[test]
    fn an_invalid_configuration_starts_nothing() {
        let mut config = EngineConfig::default();
        config.engine.shutdown_timeout_ms = 0;
        let error = init_subsystems_with_runtime(&config, None).err().expect("refused");
        assert!(
            matches!(error, EngineError::Config(message) if message.contains("shutdown_timeout_ms"))
        );
    }

    #[test]
    fn background_work_belongs_to_the_owner_of_the_client_until_the_client_ends() {
        let owner = Arc::new(StealthRuntimeOwner::new());
        let subsystems =
            init_subsystems_with_runtime(&EngineConfig::default(), Some(Arc::clone(&owner)))
                .expect("subsystems");
        assert_eq!(Arc::strong_count(&owner), 2);
        drop(subsystems);
        assert_eq!(Arc::strong_count(&owner), 1);
    }

    #[test]
    fn test_init_subsystems_manual_mode() {
        let mut config = EngineConfig::default();
        config.stealth.mode = qf_engine_types::StealthMode::Manual;
        config.stealth.reality_cover_targets = Some(vec!["cover.example".to_string()]);
        config.stealth.enable_traffic_padding = Some(true);
        let result = init_subsystems_with_runtime(&config, None);
        assert!(result.is_ok(), "init_subsystems with Manual mode must succeed");
    }
}
