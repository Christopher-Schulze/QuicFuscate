//! Cross-platform abstraction layer for VPN client.
//!
//! This module provides platform-agnostic interfaces for:
//! - DNS configuration
//! - Route management

mod traits;

#[cfg(any(test, target_os = "linux"))]
mod dns_restore;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(test, target_os = "linux", target_os = "macos"))]
mod route_commands;
pub(super) mod route_watch;
pub(super) mod state_file;
#[cfg(target_os = "windows")]
mod windows;

pub use traits::*;

#[cfg(target_os = "linux")]
pub use linux::{LinuxPlatform, LinuxPlatform as NativePlatform, LinuxResolverPaths};
#[cfg(target_os = "macos")]
pub use macos::MacOSPlatform as NativePlatform;
#[cfg(target_os = "windows")]
pub use windows::WindowsPlatform as NativePlatform;

/// Get the native platform backend.
pub fn native() -> NativePlatform {
    NativePlatform::new()
}

/// Supported platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Linux,
    MacOS,
    Windows,
    Unsupported,
}

impl std::fmt::Display for Platform {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Platform::Linux => write!(f, "Linux"),
            Platform::MacOS => write!(f, "macOS"),
            Platform::Windows => write!(f, "Windows"),
            Platform::Unsupported => write!(f, "Unsupported"),
        }
    }
}
