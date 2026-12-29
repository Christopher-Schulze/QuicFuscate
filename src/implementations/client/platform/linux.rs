//! Linux platform implementation.

use super::dns_restore::{
    backup_resolv_conf_at, capture_resolver_path_identity, load_ownership_at,
    mark_ownership_written_at, mark_resolv_conf_written, owner_marker, ownership_path,
    path_entry_exists, persist_ownership_at, remove_ownership_at, restore_persisted_resolv_conf_at,
    restore_resolv_conf_at, source_has_owner_marker, verify_resolv_conf_write_target,
    write_resolver_file_at, ProcessIdentity, ResolvConfRestoreState, RESOLVER_PRIVATE_FILE_MODE,
};
use super::route_commands::linux as commands;
use super::traits::*;
use std::fs::File;
use std::net::IpAddr;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

/// Authoritative Linux resolver path contract.
///
/// The standard /etc/resolv.conf and its sibling backup remain the default.
/// State and lock paths are always derived from the selected backup path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinuxResolverPaths {
    source: PathBuf,
    backup: PathBuf,
    state: PathBuf,
    lock: PathBuf,
}

impl LinuxResolverPaths {
    /// Build a resolver path contract from an absolute source and backup path.
    pub fn new(source: PathBuf, backup: PathBuf) -> Result<Self, PlatformError> {
        if source.as_os_str().is_empty() || backup.as_os_str().is_empty() {
            return Err(PlatformError::DnsError(
                "resolver source and backup paths must not be empty".to_string(),
            ));
        }
        if !source.is_absolute() || !backup.is_absolute() {
            return Err(PlatformError::DnsError(
                "resolver source and backup paths must be absolute".to_string(),
            ));
        }
        if source == backup {
            return Err(PlatformError::DnsError(
                "resolver source and backup paths must differ".to_string(),
            ));
        }
        let state = ownership_path(&backup);
        let lock = backup.with_extension("lock");
        if source == state || source == lock || backup == state || backup == lock || state == lock {
            return Err(PlatformError::DnsError(
                "resolver source, backup, state, and lock paths must differ".to_string(),
            ));
        }
        Ok(Self { source, backup, state, lock })
    }

    /// Standard Linux resolver source and derived ownership paths.
    pub fn standard() -> Self {
        let backup = PathBuf::from("/etc/resolv.conf.quicfuscate.bak");
        Self {
            source: PathBuf::from("/etc/resolv.conf"),
            state: ownership_path(&backup),
            lock: backup.with_extension("lock"),
            backup,
        }
    }

    pub fn source(&self) -> &Path {
        &self.source
    }

    pub fn backup(&self) -> &Path {
        &self.backup
    }

    pub fn state(&self) -> &Path {
        &self.state
    }

    pub fn lock(&self) -> &Path {
        &self.lock
    }
}

/// Catch-all routing domain that makes a systemd-resolved link answer every
/// lookup, regardless of other links' search domains or default-route flags.
const SYSTEMD_DNS_CATCH_ALL: &str = "~.";

/// Build `resolvectl domain <tun> <search...> ~.` arguments.
///
/// The catch-all is unconditional: assigning DNS servers to the tunnel link
/// without it leaves the physical link's resolver eligible for unmatched
/// names, which is the classic systemd-resolved DNS leak under a VPN.
fn systemd_domain_args(tun_name: &str, search_domains: &[String]) -> Vec<String> {
    let mut args = Vec::with_capacity(3 + search_domains.len());
    args.push("domain".to_string());
    args.push(tun_name.to_string());
    args.extend(search_domains.iter().cloned());
    args.push(SYSTEMD_DNS_CATCH_ALL.to_string());
    args
}

/// Linux platform backend.
pub struct LinuxPlatform {
    tun_name: Mutex<Option<String>>,
    resolver_paths: LinuxResolverPaths,
    resolv_conf_backup: Mutex<Option<ResolvConfRestoreState>>,
    resolv_conf_lock: Mutex<Option<File>>,
}

impl LinuxPlatform {
    pub fn new() -> Self {
        Self::with_resolver_paths(LinuxResolverPaths::standard())
    }

    pub fn with_resolver_paths(resolver_paths: LinuxResolverPaths) -> Self {
        Self {
            tun_name: Mutex::new(None),
            resolver_paths,
            resolv_conf_backup: Mutex::new(None),
            resolv_conf_lock: Mutex::new(None),
        }
    }

    pub fn new_with_resolver_paths(
        source: PathBuf,
        backup: PathBuf,
    ) -> Result<Self, PlatformError> {
        Ok(Self::with_resolver_paths(LinuxResolverPaths::new(source, backup)?))
    }

    /// Check if systemd-resolved is available.
    fn has_systemd_resolved(&self) -> bool {
        std::path::Path::new("/run/systemd/resolve/stub-resolv.conf").exists()
    }

    fn active_tun_name(&self) -> Result<String, PlatformError> {
        self.tun_name.lock().unwrap_or_else(|e| e.into_inner()).clone().ok_or_else(|| {
            PlatformError::DnsError(
                "No active tunnel interface available for DNS setup".to_string(),
            )
        })
    }

    fn set_active_tun_name(&self, name: Option<String>) {
        *self.tun_name.lock().unwrap_or_else(|e| e.into_inner()) = name;
    }

    fn run_command(&self, cmd: &str, args: &[&str]) -> Result<(), PlatformError> {
        let output = Command::new(cmd)
            .args(args)
            .output()
            .map_err(|e| PlatformError::CommandFailed(format!("{cmd} spawn: {e}")))?;
        if output.status.success() {
            return Ok(());
        }
        Err(PlatformError::CommandFailed(format!(
            "{} {} returned status {}: {}",
            cmd,
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }

    /// Run `ip` and return its output.
    fn ip(&self, args: &[String]) -> Result<std::process::Output, PlatformError> {
        Command::new("ip")
            .args(args)
            .output()
            .map_err(|error| PlatformError::CommandFailed(format!("ip spawn: {error}")))
    }

    fn ip_failure(args: &[String], output: &std::process::Output) -> PlatformError {
        PlatformError::RoutingError(format!(
            "ip {} returned status {}: {}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }

    fn linux_boot_id() -> Result<String, PlatformError> {
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|error| PlatformError::DnsError(format!("read Linux boot ID: {error}")))?;
        let boot_id = boot_id.trim();
        if boot_id.is_empty() {
            return Err(PlatformError::DnsError("Linux boot ID is empty".to_string()));
        }
        Ok(boot_id.to_string())
    }

    fn linux_process_start_time(pid: u32) -> Result<Option<u64>, PlatformError> {
        let path = format!("/proc/{pid}/stat");
        let contents = match std::fs::read_to_string(&path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(PlatformError::DnsError(format!(
                    "read Linux process identity {path}: {error}"
                )))
            }
        };
        let fields = contents.rsplit_once(") ").map(|(_, fields)| fields).ok_or_else(|| {
            PlatformError::DnsError(format!("parse Linux process identity {path}"))
        })?;
        let start_time = fields
            .split_whitespace()
            .nth(19)
            .ok_or_else(|| {
                PlatformError::DnsError(format!(
                    "Linux process identity {path} omitted the start time"
                ))
            })?
            .parse::<u64>()
            .map_err(|error| {
                PlatformError::DnsError(format!(
                    "parse Linux process start time in {path}: {error}"
                ))
            })?;
        Ok(Some(start_time))
    }

    fn current_process_identity() -> Result<ProcessIdentity, PlatformError> {
        let pid = std::process::id();
        let start_time = Self::linux_process_start_time(pid)?.ok_or_else(|| {
            PlatformError::DnsError(format!("current Linux process {pid} disappeared"))
        })?;
        Ok(ProcessIdentity { boot_id: Self::linux_boot_id()?, pid, start_time })
    }

    fn acquire_resolver_lock(&self) -> Result<(), PlatformError> {
        let mut guard = self.resolv_conf_lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return Ok(());
        }
        let path = self.resolver_paths.lock();
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(RESOLVER_PRIVATE_FILE_MODE);
        }
        let file = options.open(path).map_err(|error| {
            PlatformError::DnsError(format!("open resolver lock {}: {error}", path.display()))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                |error| {
                    PlatformError::DnsError(format!(
                        "secure resolver lock {}: {error}",
                        path.display()
                    ))
                },
            )?;
        }
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result != 0 {
            return Err(PlatformError::DnsError(format!(
                "resolver lock {} is held by another process: {}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        *guard = Some(file);
        Ok(())
    }

    fn release_resolver_lock(&self) -> Result<(), PlatformError> {
        let mut guard = self.resolv_conf_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(file) = guard.take() else {
            return Ok(());
        };
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        drop(file);
        if result != 0 {
            return Err(PlatformError::DnsError(format!(
                "release resolver lock: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    fn recover_stale_resolver_state(&self, current: &ProcessIdentity) -> Result<(), PlatformError> {
        let source = self.resolver_paths.source();
        let backup = self.resolver_paths.backup();
        let state_path = self.resolver_paths.state();
        let Some(state) = load_ownership_at(state_path)? else {
            if path_entry_exists(backup)? {
                return Err(PlatformError::DnsError(format!(
                    "orphaned resolver backup {} has no ownership state; refusing to overwrite DNS state",
                    backup.display()
                )));
            }
            return Ok(());
        };
        if state.owner_boot_id != current.boot_id {
            return Err(PlatformError::DnsError(
                "resolver ownership state belongs to a different Linux boot; refusing guessed recovery"
                    .to_string(),
            ));
        }
        let owner_is_current =
            state.owner_pid == current.pid && state.owner_start_time == current.start_time;
        if owner_is_current && !path_entry_exists(backup)? {
            let source_identity = capture_resolver_path_identity(source)?;
            let source_is_still_managed = match state.managed.as_ref() {
                Some(managed) if managed.matches(&source_identity) => {
                    source_has_owner_marker(source, &state.owner_marker)?
                }
                _ => false,
            };
            if !source_is_still_managed {
                return remove_ownership_at(state_path);
            }
        }
        if Self::linux_process_start_time(state.owner_pid)? == Some(state.owner_start_time) {
            return Err(PlatformError::DnsError(format!(
                "resolver ownership state is still owned by active PID {}",
                state.owner_pid
            )));
        }

        restore_persisted_resolv_conf_at(source, backup, state_path, &state)
    }

    fn prepare_legacy_resolver_state(&self) -> Result<String, PlatformError> {
        self.acquire_resolver_lock()?;
        let mut guard = self.resolv_conf_backup.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = guard.as_ref() {
            if !path_entry_exists(self.resolver_paths.state())? {
                return Err(PlatformError::DnsError(
                    "resolver ownership state disappeared during the active session".to_string(),
                ));
            }
            return Ok(state.owner_marker().to_string());
        }
        let current = Self::current_process_identity()?;
        let marker = owner_marker(&current);
        self.recover_stale_resolver_state(&current)?;
        let source = self.resolver_paths.source();
        let backup = self.resolver_paths.backup();
        if path_entry_exists(backup)? {
            return Err(PlatformError::DnsError(format!(
                "orphaned resolver backup {} remains after stale recovery",
                backup.display()
            )));
        }
        backup_resolv_conf_at(source, backup, &marker, &mut guard)?;
        let (original, backup_identity, backup_digest) = match guard.as_ref() {
            Some(ResolvConfRestoreState::Present {
                original,
                backup_identity,
                backup_digest,
                ..
            }) => (original.clone(), Some(backup_identity.clone()), Some(*backup_digest)),
            Some(ResolvConfRestoreState::Absent { original, .. }) => (original.clone(), None, None),
            None => {
                return Err(PlatformError::DnsError(
                    "resolver backup completed without restore state".to_string(),
                ))
            }
        };
        if let Err(error) = persist_ownership_at(
            self.resolver_paths.state(),
            &current,
            original,
            backup_identity,
            backup_digest,
        ) {
            let cleanup = restore_resolv_conf_at(source, &mut guard);
            return Err(match cleanup {
                Ok(()) => error,
                Err(cleanup_error) => PlatformError::DnsError(format!(
                    "persist resolver ownership failed: {error}; cleanup failed: {cleanup_error}"
                )),
            });
        }
        Ok(marker)
    }

    /// Replace resolv.conf after its backup and ownership record are durable.
    fn write_legacy_resolver(&self, config: &DnsConfig) -> Result<(), PlatformError> {
        let owner_marker = self.prepare_legacy_resolver_state()?;
        let source = self.resolver_paths.source();
        let mut content = format!("{owner_marker}\n");
        for server in &config.servers {
            content.push_str(&format!("nameserver {server}\n"));
        }
        for domain in &config.search_domains {
            content.push_str(&format!("search {domain}\n"));
        }
        // One guard for the whole update: the mutex is not reentrant, and nobody
        // may see the file written but not yet recorded as ours.
        let mut state = self.resolv_conf_backup.lock().unwrap_or_else(|e| e.into_inner());
        verify_resolv_conf_write_target(source, &state)?;
        write_resolver_file_at(source, content.as_bytes(), &state)?;
        let managed = mark_resolv_conf_written(source, &mut state)?;
        mark_ownership_written_at(self.resolver_paths.state(), managed)
    }

    fn restore_resolv_conf_from_backup(&self) -> Result<(), PlatformError> {
        let has_in_memory_state =
            self.resolv_conf_backup.lock().unwrap_or_else(|e| e.into_inner()).is_some();
        let state_path = self.resolver_paths.state();
        if !has_in_memory_state
            && !path_entry_exists(state_path)?
            && !path_entry_exists(self.resolver_paths.backup())?
        {
            return Ok(());
        }
        self.acquire_resolver_lock()?;
        let mut guard = self.resolv_conf_backup.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            restore_resolv_conf_at(self.resolver_paths.source(), &mut guard)?;
            return remove_ownership_at(state_path);
        }
        drop(guard);

        let current = Self::current_process_identity()?;
        self.recover_stale_resolver_state(&current)
    }
}

impl Default for LinuxPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformBackend for LinuxPlatform {
    fn has_ipv6(&self) -> bool {
        Path::new("/proc/net/if_inet6").exists()
    }

    fn add_route(&self, route: &RouteConfig) -> Result<bool, PlatformError> {
        let args = commands::route_args("add", route);
        let output = self.ip(&args)?;
        if output.status.success() {
            Ok(true)
        } else if commands::already_exists(&String::from_utf8_lossy(&output.stderr)) {
            Ok(false)
        } else {
            Err(Self::ip_failure(&args, &output))
        }
    }

    fn remove_route(&self, route: &RouteConfig) -> Result<(), PlatformError> {
        let args = commands::route_args("del", route);
        let output = self.ip(&args)?;
        if output.status.success() || commands::is_absent(&String::from_utf8_lossy(&output.stderr))
        {
            Ok(())
        } else {
            Err(Self::ip_failure(&args, &output))
        }
    }

    fn replace_route(&self, _old: &RouteConfig, new: &RouteConfig) -> Result<bool, PlatformError> {
        let args = commands::route_args("replace", new);
        let output = self.ip(&args)?;
        if output.status.success() {
            Ok(true)
        } else {
            Err(Self::ip_failure(&args, &output))
        }
    }

    fn route_to(&self, destination: IpAddr) -> Result<Option<RouteTarget>, PlatformError> {
        let args = ["route", "get", &destination.to_string()].map(str::to_string);
        let output = self.ip(&args)?;
        if !output.status.success() {
            return Err(Self::ip_failure(&args, &output));
        }
        Ok(commands::parse_route_get(&String::from_utf8_lossy(&output.stdout)))
    }

    fn default_route(
        &self,
        ipv6: bool,
        tunnel: &str,
    ) -> Result<Option<RouteTarget>, PlatformError> {
        let args = [if ipv6 { "-6" } else { "-4" }, "route", "show", "default"].map(str::to_string);
        let output = self.ip(&args)?;
        if !output.status.success() {
            return Err(Self::ip_failure(&args, &output));
        }
        Ok(commands::parse_default_route(&String::from_utf8_lossy(&output.stdout), tunnel))
    }

    fn set_dns(&self, config: &DnsConfig) -> Result<(), PlatformError> {
        if config.servers.is_empty() {
            return Err(PlatformError::DnsError("At least one DNS server is required".to_string()));
        }
        let tun_name = self.active_tun_name()?;
        if self.has_systemd_resolved() {
            let server_args: Vec<String> = config.servers.iter().map(|s| s.to_string()).collect();
            let mut args = Vec::with_capacity(2 + server_args.len());
            args.push("dns".to_string());
            args.push(tun_name.clone());
            args.extend(server_args);
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            self.run_command("resolvectl", &arg_refs)?;

            // Route every lookup through the tunnel link's DNS. Without the
            // "~." catch-all routing domain, systemd-resolved keeps the
            // physical link's DHCP-provided DNS as a candidate for names that
            // match no routing domain, leaking queries to the LAN/ISP resolver
            // while the tunnel is up. `resolvectl revert` on restore removes
            // the domain together with the link's DNS servers.
            let dargs = systemd_domain_args(&tun_name, &config.search_domains);
            let darg_refs: Vec<&str> = dargs.iter().map(String::as_str).collect();
            self.run_command("resolvectl", &darg_refs)?;
        } else {
            self.write_legacy_resolver(config)?;
        }

        log::info!("DNS configured: {:?}", config.servers);
        Ok(())
    }

    fn restore_dns(&self) -> Result<(), PlatformError> {
        if self.has_systemd_resolved() {
            if let Ok(name) = self.active_tun_name() {
                self.run_command("resolvectl", &["revert", &name])?;
            }
        }
        let restore_result = self.restore_resolv_conf_from_backup();
        let release_result = self.release_resolver_lock();
        match (restore_result, release_result) {
            (Err(error), Err(release_error)) => Err(PlatformError::DnsError(format!(
                "restore DNS failed: {error}; release resolver lock failed: {release_error}"
            ))),
            (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
            (Ok(()), Ok(())) => {
                log::info!("DNS restored");
                Ok(())
            }
        }
    }

    fn recover_dns(&self) -> Result<(), PlatformError> {
        let restored = self.restore_resolv_conf_from_backup();
        self.release_resolver_lock()?;
        restored
    }

    fn set_dns_interface_name(&self, name: &str) {
        self.set_active_tun_name(Some(name.to_string()));
    }

    fn clear_dns_interface_name(&self) {
        self.set_active_tun_name(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_domain_args_always_route_all_lookups_through_the_tunnel() {
        // Without "~." systemd-resolved keeps the physical link's DNS eligible
        // for unmatched names: a DNS leak while the tunnel is connected.
        let args = systemd_domain_args("qtun0", &[]);
        assert_eq!(args, vec!["domain", "qtun0", "~."]);

        let args =
            systemd_domain_args("qtun0", &["corp.example".to_string(), "internal".to_string()]);
        assert_eq!(args, vec!["domain", "qtun0", "corp.example", "internal", "~."]);
    }

    #[test]
    fn resolver_paths_derive_state_and_lock_from_backup() {
        let paths = LinuxResolverPaths::new(
            PathBuf::from("/var/lib/quicfuscate/resolv.conf"),
            PathBuf::from("/var/lib/quicfuscate/resolv.conf.quicfuscate.bak"),
        )
        .expect("construct resolver path contract");

        assert_eq!(paths.source(), Path::new("/var/lib/quicfuscate/resolv.conf"));
        assert_eq!(paths.backup(), Path::new("/var/lib/quicfuscate/resolv.conf.quicfuscate.bak"));
        assert_eq!(paths.state(), Path::new("/var/lib/quicfuscate/resolv.conf.quicfuscate.state"));
        assert_eq!(paths.lock(), Path::new("/var/lib/quicfuscate/resolv.conf.quicfuscate.lock"));
    }

    #[test]
    fn resolver_paths_reject_invalid_contracts() {
        let relative = LinuxResolverPaths::new(
            PathBuf::from("etc/resolv.conf"),
            PathBuf::from("/etc/resolv.conf.quicfuscate.bak"),
        )
        .expect_err("relative resolver source must be rejected");
        assert!(relative.to_string().contains("absolute"));

        let collision = LinuxResolverPaths::new(
            PathBuf::from("/etc/resolv.conf.quicfuscate.state"),
            PathBuf::from("/etc/resolv.conf.quicfuscate.bak"),
        )
        .expect_err("derived resolver state collision must be rejected");
        assert!(collision.to_string().contains("must differ"));
    }

    #[test]
    fn legacy_resolver_is_replaced_and_restored_without_blocking_itself() {
        let directory = std::env::temp_dir()
            .join(format!("quicfuscate-linux-resolver-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("create resolver test directory");
        let source = directory.join("resolv.conf");
        std::fs::write(&source, "nameserver 192.0.2.53\n").expect("write original resolver");
        let platform = LinuxPlatform::new_with_resolver_paths(
            source.clone(),
            directory.join("resolv.conf.quicfuscate.bak"),
        )
        .expect("construct resolver test platform");

        // A second lock on one thread blocks forever, so only a timeout can tell.
        let (done, finished) = std::sync::mpsc::channel();
        let written = source.clone();
        std::thread::spawn(move || {
            let config = DnsConfig {
                servers: vec!["10.8.0.1".parse().expect("DNS address")],
                search_domains: vec!["corp.example".to_string()],
            };
            let set = platform.write_legacy_resolver(&config).map_err(|error| error.to_string());
            let contents = std::fs::read_to_string(&written).expect("read managed resolver");
            let restored =
                platform.restore_resolv_conf_from_backup().map_err(|error| error.to_string());
            let _ = done.send((set, contents, restored));
        });
        let (set, contents, restored) = finished
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("replacing the resolver must not deadlock");
        set.expect("replace resolver");
        assert!(contents.ends_with("nameserver 10.8.0.1\nsearch corp.example\n"), "{contents}");
        restored.expect("restore resolver");
        assert_eq!(
            std::fs::read_to_string(&source).expect("read restored resolver"),
            "nameserver 192.0.2.53\n"
        );
        std::fs::remove_dir_all(&directory).expect("remove resolver test directory");
    }

    #[cfg(unix)]
    #[test]
    fn resolver_lock_is_private_under_permissive_umask() {
        use std::os::unix::fs::PermissionsExt;

        let _umask = crate::test_support::permissive_umask();
        let directory = std::env::temp_dir()
            .join(format!("quicfuscate-linux-resolver-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("create resolver lock test directory");
        let source = directory.join("resolv.conf");
        let backup = directory.join("resolv.conf.quicfuscate.bak");
        let platform = LinuxPlatform::new_with_resolver_paths(source, backup)
            .expect("construct resolver lock test platform");

        platform.acquire_resolver_lock().expect("acquire resolver lock");
        let mode = std::fs::metadata(platform.resolver_paths.lock())
            .expect("read resolver lock metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, RESOLVER_PRIVATE_FILE_MODE);
        platform.release_resolver_lock().expect("release resolver lock");
        std::fs::remove_file(platform.resolver_paths.lock()).expect("remove resolver lock file");
        std::fs::remove_dir(&directory).expect("remove resolver lock test directory");
    }
}
