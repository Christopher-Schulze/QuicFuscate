//! Client-owned host routes of the full tunnel.
//!
//! The original default route stays untouched. Two half-internet routes per
//! family are more specific and win, so removing them restores the host. A
//! family the server did not assign is rejected locally instead of leaving
//! through the physical link. Every dialed server address keeps a host route
//! over the physical gateway, or the outer flow would loop into the tunnel.
//!
//! Routes through the tunnel device vanish with it. All others are recorded
//! before they are installed, so the next start can undo a crashed session.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::platform::route_watch::RouteWatch;
use super::platform::state_file::StateFile;
use super::platform::{self, PlatformBackend, PlatformError, RouteConfig, RouteTarget};
use crate::control_plane::ClientAssignment;
use qf_engine_types::EngineError;

const ATTEMPTS: u32 = 3;
const RETRY_DELAY: Duration = Duration::from_millis(100);

/// Installed full-tunnel routes. Dropping the owner removes them.
pub struct ClientRoutes {
    state: Arc<Mutex<RouteState>>,
    watch: Option<RouteWatch>,
}

impl ClientRoutes {
    /// Send all user traffic of both families into `tunnel`.
    ///
    /// `servers` are the physically dialed addresses. `on_lost` runs if a later
    /// network change removes a tunnel route that cannot be put back.
    pub fn install(
        assignment: &ClientAssignment,
        tunnel: &str,
        servers: &[IpAddr],
        on_lost: impl Fn(String) + Send + 'static,
    ) -> Result<Self, EngineError> {
        let state = journal_path()
            .and_then(|path| {
                RouteState::activate(
                    Box::new(platform::native()),
                    &path,
                    tunnel,
                    (assignment.ipv4.is_some(), assignment.ipv6.is_some()),
                    servers,
                )
            })
            .map_err(|error| EngineError::Tun(format!("tunnel route setup failed: {error}")))?;
        // From here on, dropping `routes` on an error removes everything again.
        let mut routes = Self { state: Arc::new(Mutex::new(state)), watch: None };
        let watched = Arc::clone(&routes.state);
        let watch = RouteWatch::start(move || {
            let refreshed = watched.lock().refresh();
            if let Err(error) = refreshed {
                on_lost(error.to_string());
            }
        })
        .map_err(|error| {
            EngineError::Tun(format!("tunnel route monitoring could not start: {error}"))
        })?;
        routes.watch = Some(watch);
        log::info!("Full tunnel active: all traffic is routed through {tunnel}");
        Ok(routes)
    }

    /// Make exactly these addresses bypass the tunnel. New addresses are
    /// reachable before old ones are given up.
    pub fn set_servers(&self, servers: &[IpAddr]) -> Result<(), EngineError> {
        self.state
            .lock()
            .set_servers(servers)
            .map_err(|error| EngineError::Tun(format!("server route update failed: {error}")))
    }

    /// Remove every route this session installed. A failure keeps ownership,
    /// so the call can be repeated.
    pub fn remove(&mut self) -> Result<(), EngineError> {
        // Its callback locks the state, so it must end first.
        self.watch = None;
        self.state
            .lock()
            .remove_all()
            .map_err(|error| EngineError::Tun(format!("tunnel route removal failed: {error}")))
    }
}

impl Drop for ClientRoutes {
    fn drop(&mut self) {
        if let Err(error) = self.remove() {
            log::error!("{error}; the next start repeats the cleanup");
        }
    }
}

/// Undo routes and DNS settings that a crashed session left on this host.
pub fn recover_stale_host_state() -> Result<(), EngineError> {
    let describe =
        |error: PlatformError| EngineError::Tun(format!("stale network state recovery: {error}"));
    let platform = platform::native();
    let path = journal_path().map_err(describe)?;
    if path.exists() {
        RouteJournal::open(&path)
            .and_then(|mut journal| journal.recover(&platform))
            .map_err(describe)?;
    }
    platform.recover_dns().map_err(describe)
}

/// Resolver servers for a full tunnel: those the server assigned, else the
/// locally configured ones.
pub fn tunnel_dns_servers(assigned: &[IpAddr], configured: &[IpAddr]) -> Vec<IpAddr> {
    if assigned.is_empty() { configured } else { assigned }.to_vec()
}

fn journal_path() -> Result<PathBuf, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        // Each network namespace has its own routing table and thus its own owner.
        use std::os::unix::fs::MetadataExt;
        let namespace = std::fs::metadata("/proc/self/ns/net")?.ino();
        Ok(PathBuf::from(format!("/run/quicfuscate-client/routes-{namespace}.jsonl")))
    }
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("ProgramData")
            .ok_or_else(|| PlatformError::RoutingError("ProgramData is not set".to_string()))?;
        Ok(PathBuf::from(base).join("QuicFuscate").join("client").join("routes.jsonl"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    Ok(PathBuf::from("/var/run/quicfuscate-client/routes.jsonl"))
}

/// The routes that carry a full tunnel, for assigned and missing families.
fn tunnel_routes(tunnel: &str, (ipv4, ipv6): (bool, bool)) -> [RouteConfig; 4] {
    let target = |assigned: bool| {
        if assigned {
            RouteTarget::Interface(tunnel.to_string())
        } else {
            RouteTarget::Reject
        }
    };
    let half = |destination: IpAddr, assigned: bool| RouteConfig {
        destination,
        prefix_len: 1,
        target: target(assigned),
    };
    [
        half(Ipv4Addr::UNSPECIFIED.into(), ipv4),
        half(Ipv4Addr::new(128, 0, 0, 0).into(), ipv4),
        half(Ipv6Addr::UNSPECIFIED.into(), ipv6),
        half(Ipv6Addr::from(1u128 << 127).into(), ipv6),
    ]
}

#[derive(Serialize, Deserialize)]
enum JournalEntry {
    /// Written before the installation.
    Add(RouteConfig),
    /// Written after the removal.
    Drop(RouteConfig),
}

/// Crash record of the routes that outlive the tunnel device.
struct RouteJournal {
    file: StateFile,
}

impl RouteJournal {
    fn open(path: &Path) -> Result<Self, PlatformError> {
        Ok(Self { file: StateFile::open(path)? })
    }

    fn write(&mut self, entry: &JournalEntry) -> Result<(), PlatformError> {
        let line = serde_json::to_string(entry).map_err(std::io::Error::from)?;
        Ok(self.file.append_line(&line)?)
    }

    fn recorded(&mut self) -> Result<Vec<RouteConfig>, PlatformError> {
        let mut routes = Vec::new();
        for line in self.file.read()?.lines() {
            match serde_json::from_str(line) {
                Ok(JournalEntry::Add(route)) => routes.push(route),
                Ok(JournalEntry::Drop(route)) => routes.retain(|recorded| *recorded != route),
                // Every line is synced before its route is installed, so a torn
                // one never took effect.
                Err(error) => log::warn!("ignoring incomplete route record: {error}"),
            }
        }
        Ok(routes)
    }

    /// Remove what a crashed session recorded.
    fn recover(&mut self, platform: &dyn PlatformBackend) -> Result<(), PlatformError> {
        for route in self.recorded()?.iter().rev() {
            remove_with_retry(platform, route)?;
            log::info!("removed route {route} of a crashed session");
        }
        Ok(self.file.clear()?)
    }
}

fn retry<T>(mut action: impl FnMut() -> Result<T, PlatformError>) -> Result<T, PlatformError> {
    for _ in 1..ATTEMPTS {
        match action() {
            Ok(value) => return Ok(value),
            Err(error) => log::debug!("route operation failed, retrying: {error}"),
        }
        std::thread::sleep(RETRY_DELAY);
    }
    action()
}

fn remove_with_retry(
    platform: &dyn PlatformBackend,
    route: &RouteConfig,
) -> Result<(), PlatformError> {
    retry(|| platform.remove_route(route))
}

/// Host route that keeps one server reachable outside the tunnel.
struct ServerRoute {
    address: IpAddr,
    /// `None` if the address is reachable without a route of ours.
    route: Option<RouteConfig>,
    /// Whether the route copies the physical default route and has to follow it
    /// to another network.
    follows_default: bool,
}

struct RouteState {
    platform: Box<dyn PlatformBackend>,
    journal: RouteJournal,
    tunnel: String,
    servers: Vec<ServerRoute>,
    /// Installed half-internet routes.
    halves: Vec<RouteConfig>,
}

impl RouteState {
    fn activate(
        platform: Box<dyn PlatformBackend>,
        journal_path: &Path,
        tunnel: &str,
        families: (bool, bool),
        servers: &[IpAddr],
    ) -> Result<Self, PlatformError> {
        let mut journal = RouteJournal::open(journal_path)?;
        journal.recover(platform.as_ref())?;
        let mut state = Self {
            platform,
            journal,
            tunnel: tunnel.to_string(),
            servers: Vec::new(),
            halves: Vec::new(),
        };
        if let Err(error) = state.install_all(families, servers) {
            return Err(match state.remove_all() {
                Ok(()) => error,
                Err(rollback) => {
                    PlatformError::RoutingError(format!("{error}; rollback failed: {rollback}"))
                }
            });
        }
        Ok(state)
    }

    fn install_all(
        &mut self,
        families: (bool, bool),
        servers: &[IpAddr],
    ) -> Result<(), PlatformError> {
        for server in servers {
            self.add_server(*server)?;
        }
        let has_ipv6 = self.platform.has_ipv6();
        for route in tunnel_routes(&self.tunnel, families) {
            if route.target == RouteTarget::Reject && route.destination.is_ipv6() && !has_ipv6 {
                // Without an IPv6 stack there is nothing to reject.
                continue;
            }
            if !self.install_route(&route)? {
                return Err(PlatformError::RoutingError(format!(
                    "route {route} already exists; another VPN or a static route owns it"
                )));
            }
            self.halves.push(route);
        }
        Ok(())
    }

    fn outlives_tunnel(&self, route: &RouteConfig) -> bool {
        route.target.interface() != Some(&self.tunnel)
    }

    /// Install one route; `false` if a foreign one already serves its
    /// destination.
    fn install_route(&mut self, route: &RouteConfig) -> Result<bool, PlatformError> {
        let recorded = self.outlives_tunnel(route);
        if recorded {
            self.journal.write(&JournalEntry::Add(route.clone()))?;
        }
        let created = self.platform.add_route(route);
        if recorded && !matches!(created, Ok(true)) {
            self.journal.write(&JournalEntry::Drop(route.clone()))?;
        }
        created
    }

    fn uninstall_route(&mut self, route: &RouteConfig) -> Result<(), PlatformError> {
        remove_with_retry(self.platform.as_ref(), route)?;
        if self.outlives_tunnel(route) {
            self.journal.write(&JournalEntry::Drop(route.clone()))?;
        }
        Ok(())
    }

    fn add_server(&mut self, address: IpAddr) -> Result<(), PlatformError> {
        if self.servers.iter().any(|server| server.address == address) {
            return Ok(());
        }
        let default = self.platform.default_route(address.is_ipv6(), &self.tunnel)?;
        let target = match self.platform.route_to(address)? {
            // With the tunnel already up, the lookup answers with the tunnel.
            Some(target) if target.interface() == Some(&self.tunnel) => {
                Some(default.clone().ok_or_else(|| {
                    PlatformError::RoutingError(format!(
                        "no physical default route to reach server {address}"
                    ))
                })?)
            }
            target => target,
        };
        let follows_default = target.is_some() && target == default;
        let mut route = None;
        if let Some(target) = target {
            let candidate = RouteConfig::host(address, target);
            // A foreign host route already does the job and stays foreign.
            if self.install_route(&candidate)? {
                route = Some(candidate);
            }
        }
        self.servers.push(ServerRoute { address, route, follows_default });
        Ok(())
    }

    fn remove_server(&mut self, index: usize) -> Result<(), PlatformError> {
        if let Some(route) = self.servers[index].route.clone() {
            self.uninstall_route(&route)?;
        }
        self.servers.remove(index);
        Ok(())
    }

    fn set_servers(&mut self, addresses: &[IpAddr]) -> Result<(), PlatformError> {
        let known = self.servers.len();
        for address in addresses {
            if let Err(error) = self.add_server(*address) {
                while self.servers.len() > known {
                    self.remove_server(self.servers.len() - 1)?;
                }
                return Err(error);
            }
        }
        for index in (0..self.servers.len()).rev() {
            if !addresses.contains(&self.servers[index].address) {
                self.remove_server(index)?;
            }
        }
        Ok(())
    }

    /// Follow a changed physical network and put back routes that something
    /// else removed. Only a lost half-internet route is an error, because user
    /// traffic would then leave outside the tunnel.
    fn refresh(&mut self) -> Result<(), PlatformError> {
        for index in 0..self.servers.len() {
            if let Err(error) = self.refresh_server(index) {
                // Typical while an interface comes up. Its next event retries.
                log::warn!(
                    "route to server {} not updated yet: {error}",
                    self.servers[index].address
                );
            }
        }
        for route in &self.halves {
            if retry(|| self.platform.add_route(route))? {
                log::warn!("tunnel route {route} had been removed and was restored");
            }
        }
        Ok(())
    }

    fn refresh_server(&mut self, index: usize) -> Result<(), PlatformError> {
        let ServerRoute { address, route, follows_default } = &self.servers[index];
        let Some(current) = route.clone() else { return Ok(()) };
        let mut wanted = current.clone();
        if *follows_default {
            // Between two networks there is no default route. Keep the old one:
            // user traffic stays in the tunnel either way.
            let default = self.platform.default_route(address.is_ipv6(), &self.tunnel)?;
            let Some(default) = default else { return Ok(()) };
            wanted.target = default;
        }
        if wanted != current {
            log::info!("physical network changed; moving the route to server {wanted}");
            // Both routes stay recorded until the outcome is certain. A failure
            // keeps the old goal, and the next network event tries again.
            self.journal.write(&JournalEntry::Add(wanted.clone()))?;
            let created = retry(|| self.platform.replace_route(&current, &wanted))?;
            self.journal.write(&JournalEntry::Drop(current))?;
            if !created {
                self.journal.write(&JournalEntry::Drop(wanted.clone()))?;
            }
            self.servers[index].route = Some(wanted);
            return Ok(());
        }
        self.platform.add_route(&current).map(|_| ())
    }

    fn remove_all(&mut self) -> Result<(), PlatformError> {
        while let Some(route) = self.halves.last().cloned() {
            self.uninstall_route(&route)?;
            self.halves.pop();
        }
        while !self.servers.is_empty() {
            self.remove_server(self.servers.len() - 1)?;
        }
        Ok(self.journal.file.clear()?)
    }
}

#[cfg(test)]
mod tests {
    use super::super::platform::DnsConfig;
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, Ordering};

    const TUNNEL: &str = "utun7";
    const DUAL_STACK: (bool, bool) = (true, true);

    /// Kernel routing table: one route per destination, like the real ones.
    #[derive(Default)]
    struct Table {
        routes: Vec<RouteConfig>,
        default: Vec<(bool, RouteTarget)>,
        /// Destinations whose next additions or removals fail.
        failures: VecDeque<String>,
        log: Vec<String>,
    }

    #[derive(Clone, Default)]
    struct FakePlatform(Arc<Mutex<Table>>);

    impl FakePlatform {
        fn new() -> Self {
            let platform = Self::default();
            platform.set_default(Some(gateway("192.0.2.1", "en0")));
            platform.0.lock().default.push((true, gateway("fe80::1", "en0")));
            platform
        }

        fn set_default(&self, target: Option<RouteTarget>) {
            let mut table = self.0.lock();
            table.default.retain(|(ipv6, _)| *ipv6);
            table.default.extend(target.map(|target| (false, target)));
        }

        fn fail(&self, times: usize, destination: &str) {
            self.0.lock().failures.extend(vec![destination.to_string(); times]);
        }

        fn installed(&self) -> Vec<String> {
            self.0.lock().routes.iter().map(describe).collect()
        }

        fn take_log(&self) -> Vec<String> {
            std::mem::take(&mut self.0.lock().log)
        }
    }

    fn describe(route: &RouteConfig) -> String {
        match &route.target {
            RouteTarget::Interface(interface) => format!("{route} dev {interface}"),
            RouteTarget::Gateway { address, interface } => {
                format!("{route} via {address} dev {interface}")
            }
            RouteTarget::Reject => format!("{route} reject"),
        }
    }

    impl Table {
        fn check(&mut self, route: &RouteConfig) -> Result<(), PlatformError> {
            if self.failures.front() == Some(&route.to_string()) {
                self.failures.pop_front();
                return Err(PlatformError::RoutingError(format!("injected for {route}")));
            }
            Ok(())
        }
    }

    impl PlatformBackend for FakePlatform {
        fn add_route(&self, route: &RouteConfig) -> Result<bool, PlatformError> {
            let mut table = self.0.lock();
            table.check(route)?;
            if table.routes.iter().any(|installed| {
                (installed.destination, installed.prefix_len)
                    == (route.destination, route.prefix_len)
            }) {
                return Ok(false);
            }
            table.log.push(format!("+{}", describe(route)));
            table.routes.push(route.clone());
            Ok(true)
        }

        fn remove_route(&self, route: &RouteConfig) -> Result<(), PlatformError> {
            let mut table = self.0.lock();
            table.check(route)?;
            if table.routes.contains(route) {
                table.log.push(format!("-{}", describe(route)));
                table.routes.retain(|installed| installed != route);
            }
            Ok(())
        }

        fn route_to(&self, destination: IpAddr) -> Result<Option<RouteTarget>, PlatformError> {
            if destination.is_loopback() {
                return Ok(None);
            }
            let table = self.0.lock();
            if let Some(host) = table.routes.iter().find(|route| route.destination == destination) {
                return Ok(Some(host.target.clone()));
            }
            let half = table.routes.iter().find(|route| {
                route.prefix_len == 1
                    && match (route.destination, destination) {
                        (IpAddr::V4(net), IpAddr::V4(ip)) => {
                            u32::from(net) >> 31 == u32::from(ip) >> 31
                        }
                        (IpAddr::V6(net), IpAddr::V6(ip)) => {
                            u128::from(net) >> 127 == u128::from(ip) >> 127
                        }
                        _ => false,
                    }
            });
            if let Some(half) = half {
                return Ok(Some(half.target.clone()));
            }
            drop(table);
            self.default_route(destination.is_ipv6(), "")?
                .map(Some)
                .ok_or_else(|| PlatformError::RoutingError("network unreachable".to_string()))
        }

        fn default_route(
            &self,
            ipv6: bool,
            _tunnel: &str,
        ) -> Result<Option<RouteTarget>, PlatformError> {
            let table = self.0.lock();
            Ok(table
                .default
                .iter()
                .find(|(family, _)| *family == ipv6)
                .map(|(_, target)| target.clone()))
        }

        fn set_dns(&self, _config: &DnsConfig) -> Result<(), PlatformError> {
            unreachable!("routes never change DNS")
        }

        fn restore_dns(&self) -> Result<(), PlatformError> {
            unreachable!("routes never change DNS")
        }

        fn recover_dns(&self) -> Result<(), PlatformError> {
            unreachable!("routes never change DNS")
        }
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            Self(std::env::temp_dir().join(format!(
                "quicfuscate-routes-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )))
        }

        fn journal(&self) -> PathBuf {
            self.0.join("routes.jsonl")
        }

        fn recorded(&self) -> Vec<String> {
            let mut journal = RouteJournal::open(&self.journal()).expect("open journal");
            journal.recorded().expect("read journal").iter().map(describe).collect()
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("IP address")
    }

    fn gateway(address: &str, interface: &str) -> RouteTarget {
        RouteTarget::Gateway { address: ip(address), interface: interface.to_string() }
    }

    fn activate(
        platform: &FakePlatform,
        directory: &TestDirectory,
        families: (bool, bool),
        servers: &[&str],
    ) -> Result<RouteState, PlatformError> {
        let servers: Vec<IpAddr> = servers.iter().map(|server| ip(server)).collect();
        RouteState::activate(
            Box::new(platform.clone()),
            &directory.journal(),
            TUNNEL,
            families,
            &servers,
        )
    }

    const FULL_TUNNEL: [&str; 5] = [
        "203.0.113.7/32 via 192.0.2.1 dev en0",
        "0.0.0.0/1 dev utun7",
        "128.0.0.0/1 dev utun7",
        "::/1 dev utun7",
        "8000::/1 dev utun7",
    ];

    #[test]
    fn full_tunnel_pins_the_server_first_and_removes_it_last() {
        let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
        let mut state = activate(&platform, &directory, DUAL_STACK, &["203.0.113.7"]).unwrap();
        assert_eq!(platform.installed(), FULL_TUNNEL);
        assert_eq!(platform.take_log(), FULL_TUNNEL.map(|route| format!("+{route}")));

        state.remove_all().expect("remove routes");
        let mut reversed = FULL_TUNNEL.map(|route| format!("-{route}"));
        reversed.reverse();
        assert_eq!(platform.take_log(), reversed);
        drop(state);
        assert!(directory.recorded().is_empty());
    }

    #[test]
    fn a_family_without_an_assignment_is_rejected_instead_of_leaking() {
        for (families, expected) in [
            (
                (true, false),
                ["0.0.0.0/1 dev utun7", "128.0.0.0/1 dev utun7", "::/1 reject", "8000::/1 reject"],
            ),
            (
                (false, true),
                ["0.0.0.0/1 reject", "128.0.0.0/1 reject", "::/1 dev utun7", "8000::/1 dev utun7"],
            ),
        ] {
            let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
            // An IPv6 server stays reachable even though IPv6 traffic is rejected.
            let state = activate(&platform, &directory, families, &["2001:db8::7"]).unwrap();
            assert_eq!(platform.installed()[0], "2001:db8::7/128 via fe80::1 dev en0");
            assert_eq!(platform.installed()[1..], expected);
            drop(state);
            // Reject routes do not vanish with the tunnel, so they are recorded.
            assert_eq!(directory.recorded().len(), 3);
        }
    }

    #[test]
    fn every_failed_step_rolls_back_completely() {
        for route in ["203.0.113.7/32", "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"] {
            let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
            platform.fail(1, route);
            let error = activate(&platform, &directory, (true, false), &["203.0.113.7"])
                .err()
                .expect("a failed route must fail the activation");
            assert!(error.to_string().contains(route), "{error}");
            assert!(platform.installed().is_empty(), "{route}: {:?}", platform.installed());
            assert!(directory.recorded().is_empty());
        }
    }

    #[test]
    fn a_foreign_tunnel_route_fails_the_activation_and_survives_it() {
        let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
        let foreign = RouteConfig {
            destination: ip("128.0.0.0"),
            prefix_len: 1,
            target: RouteTarget::Interface("wg0".to_string()),
        };
        platform.add_route(&foreign).expect("foreign route");
        let error = activate(&platform, &directory, DUAL_STACK, &["203.0.113.7"])
            .err()
            .expect("a second full tunnel must be refused");
        assert!(error.to_string().contains("another VPN"), "{error}");
        assert_eq!(platform.installed(), ["128.0.0.0/1 dev wg0"]);
    }

    #[test]
    fn a_foreign_host_route_to_the_server_is_used_but_never_owned() {
        let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
        let foreign = RouteConfig::host(ip("203.0.113.7"), gateway("192.0.2.254", "en1"));
        platform.add_route(&foreign).expect("foreign route");
        let mut state = activate(&platform, &directory, DUAL_STACK, &["203.0.113.7"]).unwrap();
        platform.set_default(Some(gateway("198.51.100.1", "en5")));
        state.refresh().expect("refresh");
        state.remove_all().expect("remove routes");
        assert_eq!(platform.installed(), ["203.0.113.7/32 via 192.0.2.254 dev en1"]);
    }

    #[test]
    fn a_local_server_needs_no_host_route() {
        let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
        let _state = activate(&platform, &directory, DUAL_STACK, &["127.0.0.1"]).unwrap();
        assert_eq!(platform.installed(), FULL_TUNNEL[1..]);
    }

    #[test]
    fn the_next_start_removes_exactly_what_a_crash_left_behind() {
        let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
        let state = activate(&platform, &directory, (true, false), &["203.0.113.7"]).unwrap();
        // A killed process neither removes routes nor clears its record, and
        // the kernel drops the routes of its tunnel device.
        drop(state);
        platform.0.lock().routes.retain(|route| route.target.interface() != Some(TUNNEL));
        assert_eq!(
            platform.installed(),
            ["203.0.113.7/32 via 192.0.2.1 dev en0", "::/1 reject", "8000::/1 reject"]
        );
        let foreign = RouteConfig::host(ip("198.51.100.9"), gateway("192.0.2.1", "en0"));
        platform.add_route(&foreign).expect("foreign route");
        // A crash while writing leaves a torn line that must not block recovery.
        StateFile::open(&directory.journal())
            .and_then(|mut file| Ok(file.append_line("{\"Add\":{\"dest")?))
            .expect("append torn line");

        let mut journal = RouteJournal::open(&directory.journal()).expect("open journal");
        journal.recover(&platform).expect("recover");
        assert_eq!(platform.installed(), ["198.51.100.9/32 via 192.0.2.1 dev en0"]);
        drop(journal);
        assert!(directory.recorded().is_empty());
    }

    #[test]
    fn a_second_session_cannot_take_over_live_routes() {
        let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
        let _state = activate(&platform, &directory, DUAL_STACK, &["203.0.113.7"]).unwrap();
        let error = activate(&platform, &directory, DUAL_STACK, &["203.0.113.7"])
            .err()
            .expect("the routes have a live owner");
        assert!(error.to_string().contains("another running QuicFuscate client"), "{error}");
        assert_eq!(platform.installed(), FULL_TUNNEL);
    }

    #[test]
    fn a_failed_removal_keeps_ownership_for_a_retry() {
        let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
        let mut state = activate(&platform, &directory, DUAL_STACK, &["203.0.113.7"]).unwrap();
        platform.fail(ATTEMPTS as usize, "128.0.0.0/1");
        state.remove_all().expect_err("persistent failure must be reported");
        assert!(platform.installed().contains(&"128.0.0.0/1 dev utun7".to_string()));

        platform.fail(ATTEMPTS as usize - 1, "128.0.0.0/1");
        state.remove_all().expect("a transient failure is retried");
        assert!(platform.installed().is_empty());
    }

    #[test]
    fn a_standby_server_is_routed_over_the_physical_gateway_while_the_tunnel_is_up() {
        let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
        let mut state = activate(&platform, &directory, DUAL_STACK, &["203.0.113.7"]).unwrap();
        platform.take_log();
        state.set_servers(&[ip("203.0.113.7"), ip("198.51.100.7")]).expect("add standby");
        state.set_servers(&[ip("198.51.100.7")]).expect("promote standby");
        assert_eq!(
            platform.take_log(),
            ["+198.51.100.7/32 via 192.0.2.1 dev en0", "-203.0.113.7/32 via 192.0.2.1 dev en0"]
        );

        // Without a physical route the standby must not be dialed into the tunnel.
        platform.set_default(None);
        state
            .set_servers(&[ip("198.51.100.7"), ip("203.0.113.9")])
            .expect_err("unreachable standby");
        assert!(platform.take_log().is_empty());
        state.remove_all().expect("remove routes");
        assert!(platform.installed().is_empty());
    }

    #[test]
    fn a_changed_gateway_moves_the_server_route_and_nothing_else() {
        let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
        let mut state = activate(&platform, &directory, DUAL_STACK, &["203.0.113.7"]).unwrap();
        platform.take_log();
        state.refresh().expect("unchanged network");
        assert!(platform.take_log().is_empty(), "an unchanged table must stay untouched");

        // Between two networks: keep everything.
        platform.set_default(None);
        state.refresh().expect("no network");
        assert!(platform.take_log().is_empty());

        platform.set_default(Some(gateway("198.51.100.1", "en5")));
        platform.fail(1, "203.0.113.7/32");
        state.refresh().expect("a transient removal failure is retried");
        assert_eq!(
            platform.take_log(),
            ["-203.0.113.7/32 via 192.0.2.1 dev en0", "+203.0.113.7/32 via 198.51.100.1 dev en5"]
        );
        state.remove_all().expect("remove routes");
        assert!(platform.installed().is_empty());
        drop(state);
        assert!(directory.recorded().is_empty());
    }

    #[test]
    fn removed_routes_come_back_and_a_lost_tunnel_route_is_an_error() {
        let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
        let mut state = activate(&platform, &directory, DUAL_STACK, &["203.0.113.7"]).unwrap();
        platform.0.lock().routes.clear();
        state.refresh().expect("restore routes");
        assert_eq!(platform.installed(), FULL_TUNNEL);

        platform.0.lock().routes.clear();
        platform.fail(ATTEMPTS as usize, "0.0.0.0/1");
        let error = state.refresh().expect_err("user traffic would leave outside the tunnel");
        assert!(error.to_string().contains("0.0.0.0/1"), "{error}");
    }

    #[test]
    fn assigned_resolvers_win_over_configured_ones() {
        let (assigned, configured) = ([ip("10.8.0.1")], [ip("1.1.1.1")]);
        assert_eq!(tunnel_dns_servers(&assigned, &configured), assigned);
        assert_eq!(tunnel_dns_servers(&[], &configured), configured);
    }

    #[test]
    fn the_record_follows_every_change_of_the_servers() {
        let (platform, directory) = (FakePlatform::new(), TestDirectory::new());
        let mut state =
            activate(&platform, &directory, DUAL_STACK, &["198.51.100.7"]).expect("routes");
        // The session owns the record, so nobody else can open it meanwhile.
        let recorded = |state: &mut RouteState| -> Vec<_> {
            state.journal.recorded().expect("read journal").iter().map(describe).collect()
        };
        state.set_servers(&[ip("198.51.100.8")]).expect("another server");
        assert_eq!(recorded(&mut state), ["198.51.100.8/32 via 192.0.2.1 dev en0"]);

        // The second new server fails, so the first new one goes again and the old one stays.
        let before = platform.installed();
        platform.fail(1, "198.51.100.10/32");
        state.set_servers(&[ip("198.51.100.9"), ip("198.51.100.10")]).expect_err("injected");
        assert_eq!(platform.installed(), before);
        assert_eq!(recorded(&mut state), ["198.51.100.8/32 via 192.0.2.1 dev en0"]);
    }
}
