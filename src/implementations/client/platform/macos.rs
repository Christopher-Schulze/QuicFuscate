//! macOS platform implementation.

use super::route_commands::macos as commands;
use super::state_file::StateFile;
use super::traits::*;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;

/// Service DNS settings survive a reboot, so their crash record must too.
const DNS_STATE_PATH: &str = "/var/db/quicfuscate-client/dns.jsonl";

/// macOS platform backend.
pub struct MacOSPlatform {
    dns_state_path: PathBuf,
    /// Resolver state this session owns. `None` means the current DNS
    /// configuration is not ours and must not be modified.
    dns: Mutex<Option<OwnedDns>>,
}

/// Live ownership of the system resolver.
struct OwnedDns {
    /// Locked crash record with the same content as `services`.
    record: StateFile,
    services: Vec<ManagedService>,
}

/// One network service whose DNS servers this client replaced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ManagedService {
    name: String,
    /// Configuration to put back.
    original: CapturedDns,
    /// Configuration this client set. Recovery leaves any other value alone.
    managed: Vec<String>,
}

/// The DNS configuration a network service had before this connection touched it.
///
/// A capture failure is deliberately not representable here. It used to collapse into an empty
/// vector, indistinguishable from a genuine DHCP service, so a `networksetup` that failed to spawn
/// or exited non-zero would later cause restore to set `Empty` and erase the user's explicit DNS
/// servers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum CapturedDns {
    /// The service had these explicit servers configured, in this order.
    Servers(Vec<String>),
    /// The service had no DNS servers set, which is what DHCP looks like.
    Dhcp,
}

impl MacOSPlatform {
    pub fn new() -> Self {
        Self { dns_state_path: PathBuf::from(DNS_STATE_PATH), dns: Mutex::new(None) }
    }

    /// Run `route` and return its status and combined output.
    fn route(args: &[String]) -> Result<(bool, String), PlatformError> {
        let output = Command::new("/sbin/route")
            .args(args)
            .output()
            .map_err(|error| PlatformError::CommandFailed(format!("route spawn: {error}")))?;
        let text = [output.stdout, output.stderr].concat();
        Ok((output.status.success(), String::from_utf8_lossy(&text).trim().to_string()))
    }

    fn lookup(args: &[String]) -> Result<Option<commands::RouteEntry>, PlatformError> {
        let (_, output) = Self::route(args)?;
        match commands::parse_route_get(&output) {
            Some(entry) => Ok(Some(entry)),
            None if commands::classify(false, &output) == commands::RouteOutcome::Absent => {
                Ok(None)
            }
            None => Err(Self::route_failure(args, &output)),
        }
    }

    fn route_failure(args: &[String], output: &str) -> PlatformError {
        PlatformError::RoutingError(format!("route {} failed: {output}", args.join(" ")))
    }

    fn run_networksetup(&self, args: &[&str]) -> Result<(), PlatformError> {
        let output = Command::new("networksetup")
            .args(args)
            .output()
            .map_err(|e| PlatformError::DnsError(format!("networksetup spawn: {e}")))?;
        if !output.status.success() {
            return Err(PlatformError::DnsError(format!(
                "networksetup {} returned status {}: {}",
                args.join(" "),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }

    /// Names of all network services, including disabled ones: a service that
    /// comes up during the session must not bring the LAN resolver back.
    fn network_services(&self) -> Result<Vec<String>, PlatformError> {
        let output = Command::new("networksetup")
            .arg("-listallnetworkservices")
            .output()
            .map_err(|error| PlatformError::DnsError(format!("networksetup spawn: {error}")))?;
        let services = Self::parse_network_services(&String::from_utf8_lossy(&output.stdout));
        if !output.status.success() || services.is_empty() {
            return Err(PlatformError::DnsError(format!(
                "networksetup -listallnetworkservices listed no service: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(services)
    }

    /// The first line is a legend; an asterisk marks a disabled service.
    fn parse_network_services(stdout: &str) -> Vec<String> {
        stdout
            .lines()
            .skip(1)
            .map(|line| line.trim_start_matches('*').trim().to_string())
            .filter(|name| !name.is_empty())
            .collect()
    }

    fn apply_dns(&self, service: &str, dns: &CapturedDns) -> Result<(), PlatformError> {
        let mut args = vec!["-setdnsservers", service];
        match dns {
            CapturedDns::Servers(servers) => args.extend(servers.iter().map(String::as_str)),
            // The service genuinely had no servers set, so Empty is the original state.
            CapturedDns::Dhcp => args.push("Empty"),
        }
        self.run_networksetup(&args)
    }

    /// Whether a crash record's service still carries exactly what we set.
    fn still_managed(current: &CapturedDns, service: &ManagedService) -> bool {
        matches!(current, CapturedDns::Servers(servers) if *servers == service.managed)
    }

    /// Capture current DNS servers for a given network service.
    ///
    /// Spawn failure and a non-zero exit are errors, not an empty configuration. Conflating them
    /// with DHCP is what allowed a failed capture to erase explicit DNS servers on disconnect.
    fn capture_current_dns(&self, service: &str) -> Result<CapturedDns, PlatformError> {
        let output = Command::new("networksetup")
            .args(["-getdnsservers", service])
            .output()
            .map_err(|error| {
                PlatformError::CommandFailed(format!(
                    "networksetup -getdnsservers {service} could not run: {error}"
                ))
            })?;
        if !output.status.success() {
            return Err(PlatformError::CommandFailed(format!(
                "networksetup -getdnsservers {service} failed: {} {}",
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(Self::parse_captured_dns(&String::from_utf8_lossy(&output.stdout)))
    }

    /// Classify `networksetup -getdnsservers` output.
    ///
    /// Split out from the command so the classification is testable without a network service.
    fn parse_captured_dns(stdout: &str) -> CapturedDns {
        // "There aren't any DNS Servers set on ..." is how DHCP presents.
        if stdout.contains("There aren't any DNS Servers") {
            return CapturedDns::Dhcp;
        }
        let servers: Vec<String> = stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_string)
            .collect();
        if servers.is_empty() {
            CapturedDns::Dhcp
        } else {
            CapturedDns::Servers(servers)
        }
    }
}

impl Default for MacOSPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformBackend for MacOSPlatform {
    fn add_route(&self, route: &RouteConfig) -> Result<bool, PlatformError> {
        let args = commands::add_args(route);
        let (success, output) = Self::route(&args)?;
        match commands::classify(success, &output) {
            commands::RouteOutcome::Applied => Ok(true),
            commands::RouteOutcome::Exists => Ok(false),
            _ => Err(Self::route_failure(&args, &output)),
        }
    }

    fn remove_route(&self, route: &RouteConfig) -> Result<(), PlatformError> {
        // The kernel deletes by destination only, so prove ownership first.
        let installed = Self::lookup(&commands::get_args(commands::probe_address(route)))?;
        if !installed.is_some_and(|entry| entry.is(route)) {
            return Ok(());
        }
        let args = commands::delete_args(route);
        let (success, output) = Self::route(&args)?;
        match commands::classify(success, &output) {
            commands::RouteOutcome::Applied | commands::RouteOutcome::Absent => Ok(()),
            _ => Err(Self::route_failure(&args, &output)),
        }
    }

    fn route_to(&self, destination: IpAddr) -> Result<Option<RouteTarget>, PlatformError> {
        let args = commands::get_args(destination);
        Self::lookup(&args)?
            .map(|entry| entry.overridable_target())
            .ok_or_else(|| PlatformError::RoutingError(format!("no route to {destination}")))
    }

    fn default_route(
        &self,
        ipv6: bool,
        tunnel: &str,
    ) -> Result<Option<RouteTarget>, PlatformError> {
        Ok(Self::lookup(&commands::default_args(ipv6))?
            .map(|entry| entry.target())
            .filter(|target| target.interface() != Some(tunnel)))
    }

    fn set_dns(&self, config: &DnsConfig) -> Result<(), PlatformError> {
        if config.servers.is_empty() {
            return Err(PlatformError::DnsError("at least one DNS server is required".to_string()));
        }
        self.recover_dns()?;
        let mut guard = self.dns.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return Err(PlatformError::DnsError("system DNS is already managed".to_string()));
        }
        let managed: Vec<String> = config.servers.iter().map(|s| s.to_string()).collect();

        // Capture every service before changing any, and fail closed if one
        // capture does not succeed. Proceeding without a recorded original means
        // disconnect has nothing correct to restore.
        let services = self
            .network_services()?
            .into_iter()
            .map(|name| {
                let original = self.capture_current_dns(&name)?;
                Ok(ManagedService { name, original, managed: managed.clone() })
            })
            .collect::<Result<Vec<_>, PlatformError>>()?;
        let mut record = StateFile::open(&self.dns_state_path)?;
        record.append_line(&serde_json::to_string(&services).map_err(std::io::Error::from)?)?;
        let owned = guard.insert(OwnedDns { record, services });
        for service in &owned.services {
            self.apply_dns(&service.name, &CapturedDns::Servers(managed.clone()))?;
        }
        log::info!("DNS configured: {:?}", config.servers);
        Ok(())
    }

    fn restore_dns(&self) -> Result<(), PlatformError> {
        let mut guard = self.dns.lock().unwrap_or_else(|e| e.into_inner());
        let Some(owned) = guard.as_mut() else {
            log::debug!("no captured DNS state; leaving the current configuration untouched");
            return Ok(());
        };
        while let Some(service) = owned.services.last() {
            self.apply_dns(&service.name, &service.original)?;
            owned.services.pop();
        }
        owned.record.clear()?;
        *guard = None;
        log::info!("DNS restored to the captured original state");
        Ok(())
    }

    fn recover_dns(&self) -> Result<(), PlatformError> {
        if !self.dns_state_path.exists()
            || self.dns.lock().unwrap_or_else(|e| e.into_inner()).is_some()
        {
            return Ok(());
        }
        let mut record = StateFile::open(&self.dns_state_path)?;
        let contents = record.read()?;
        let Some(line) = contents.lines().last() else { return Ok(()) };
        // A torn line means the crash happened before the first change.
        let services: Vec<ManagedService> = serde_json::from_str(line).unwrap_or_else(|error| {
            log::warn!("discarding incomplete DNS crash record: {error}");
            Vec::new()
        });
        for service in services {
            let current = match self.capture_current_dns(&service.name) {
                Ok(current) => current,
                Err(error) if error.to_string().contains("not a recognized network service") => {
                    log::warn!("network service {} is gone: {error}", service.name);
                    continue;
                }
                Err(error) => return Err(error),
            };
            if Self::still_managed(&current, &service) {
                self.apply_dns(&service.name, &service.original)?;
                log::info!("restored DNS of {} after a crashed session", service.name);
            }
        }
        record.clear()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failed capture must never look like DHCP.
    ///
    /// `capture_current_dns` returned an empty vector for a spawn failure as well as for a genuine
    /// DHCP service, so a failed capture later caused restore to set `Empty` and erase the user's
    /// explicit DNS servers.
    #[test]
    fn captured_dns_distinguishes_explicit_servers_from_dhcp() {
        // Explicit servers, order preserved.
        assert_eq!(
            MacOSPlatform::parse_captured_dns("1.1.1.1\n9.9.9.9\n"),
            CapturedDns::Servers(vec!["1.1.1.1".to_string(), "9.9.9.9".to_string()])
        );

        // Surrounding whitespace and blank lines are not servers.
        assert_eq!(
            MacOSPlatform::parse_captured_dns("\n  8.8.8.8  \n\n"),
            CapturedDns::Servers(vec!["8.8.8.8".to_string()])
        );

        // The DHCP sentence macOS prints.
        assert_eq!(
            MacOSPlatform::parse_captured_dns("There aren't any DNS Servers set on Wi-Fi.\n"),
            CapturedDns::Dhcp
        );

        // Genuinely empty output is also DHCP, not an empty server list.
        assert_eq!(MacOSPlatform::parse_captured_dns(""), CapturedDns::Dhcp);
        assert_eq!(MacOSPlatform::parse_captured_dns("   \n\n"), CapturedDns::Dhcp);
    }

    /// A capture failure is an error the caller must see, not an empty configuration.
    #[test]
    fn capture_failure_is_an_error_rather_than_a_silent_dhcp_state() {
        let platform = MacOSPlatform::new();
        // No network service is named like this, so networksetup exits non-zero.
        let error = platform
            .capture_current_dns("quicfuscate-nonexistent-service")
            .expect_err("an unknown service must not be reported as DHCP");
        let text = error.to_string();
        assert!(
            text.contains("getdnsservers"),
            "the error must name the command that failed: {text}"
        );
    }

    /// Restore must not touch DNS it never captured.
    #[test]
    fn restore_without_a_captured_state_leaves_dns_untouched() {
        let platform = MacOSPlatform::new();
        platform.restore_dns().expect("restore without ownership must succeed as a no-op");
        assert!(platform.dns.lock().unwrap_or_else(|e| e.into_inner()).is_none());
    }

    #[test]
    fn network_service_listing_includes_disabled_services_without_the_legend() {
        let listing = "An asterisk (*) denotes that a network service is disabled.\n\
                       Wi-Fi\n*USB 10/100 LAN\nThunderbolt Bridge\n";
        assert_eq!(
            MacOSPlatform::parse_network_services(listing),
            ["Wi-Fi", "USB 10/100 LAN", "Thunderbolt Bridge"]
        );
    }

    #[test]
    fn crash_recovery_only_reverts_values_this_client_set() {
        let service = ManagedService {
            name: "Wi-Fi".to_string(),
            original: CapturedDns::Dhcp,
            managed: vec!["127.0.0.1".to_string()],
        };
        let servers = |list: &[&str]| {
            CapturedDns::Servers(list.iter().map(|server| server.to_string()).collect())
        };
        assert!(MacOSPlatform::still_managed(&servers(&["127.0.0.1"]), &service));
        assert!(!MacOSPlatform::still_managed(&servers(&["9.9.9.9"]), &service));
        assert!(!MacOSPlatform::still_managed(&CapturedDns::Dhcp, &service));
    }

    #[test]
    fn crash_record_is_consumed_once_and_a_torn_one_is_discarded() {
        let directory =
            std::env::temp_dir().join(format!("quicfuscate-dns-record-{}", std::process::id()));
        let platform =
            MacOSPlatform { dns_state_path: directory.join("dns.jsonl"), dns: Mutex::new(None) };
        platform.recover_dns().expect("no record means nothing to recover");
        assert!(!platform.dns_state_path.exists(), "recovery must not create a record");

        // The service does not exist, so recovery cannot change this host.
        let services = vec![ManagedService {
            name: "quicfuscate-nonexistent-service".to_string(),
            original: CapturedDns::Dhcp,
            managed: vec!["127.0.0.1".to_string()],
        }];
        for line in [serde_json::to_string(&services).expect("record"), "[{\"na".to_string()] {
            StateFile::open(&platform.dns_state_path)
                .and_then(|mut record| Ok(record.append_line(&line)?))
                .expect("write crash record");
            platform.recover_dns().expect("recover");
            let mut record = StateFile::open(&platform.dns_state_path).expect("record is unlocked");
            assert_eq!(record.read().expect("read"), "");
        }
        std::fs::remove_dir_all(&directory).expect("remove test directory");
    }
}
