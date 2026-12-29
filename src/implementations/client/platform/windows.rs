//! Windows platform implementation.
//!
//! Routes go through the IP Helper API: the text of `route print` and `netsh`
//! is localized, and `route` cannot name an interface by its alias.

use super::traits::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::Mutex;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias,
    CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetBestRoute2, GetIpForwardTable2,
    GetIpInterfaceEntry, InitializeIpForwardEntry, InitializeIpInterfaceEntry, MIB_IPFORWARD_ROW2,
    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
};

/// Windows always gives the software loopback interface this index.
const LOOPBACK_INTERFACE_INDEX: u32 = 1;
const MAX_INTERFACE_ALIAS: usize = 257;

/// Comment on the name-resolution policy rule this client owns.
const DNS_RULE_COMMENT: &str = "QuicFuscate tunnel DNS";
const DNS_RULE_STORE: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

fn check(action: &str, status: u32) -> Result<(), PlatformError> {
    if status == ERROR_SUCCESS {
        return Ok(());
    }
    Err(PlatformError::RoutingError(format!(
        "{action} failed: {}",
        std::io::Error::from_raw_os_error(status as i32)
    )))
}

fn to_sockaddr(address: IpAddr) -> SOCKADDR_INET {
    // SAFETY: all-zero is a valid `SOCKADDR_INET`.
    let mut value: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match address {
        IpAddr::V4(address) => {
            value.Ipv4.sin_family = AF_INET;
            value.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(address.octets());
        }
        IpAddr::V6(address) => {
            value.Ipv6.sin6_family = AF_INET6;
            value.Ipv6.sin6_addr.u.Byte = address.octets();
        }
    }
    value
}

fn from_sockaddr(value: &SOCKADDR_INET) -> IpAddr {
    // SAFETY: the family field is common to all variants and selects the active
    // one; every bit pattern is a valid address.
    unsafe {
        if value.si_family == AF_INET6 {
            Ipv6Addr::from(value.Ipv6.sin6_addr.u.Byte).into()
        } else {
            Ipv4Addr::from(value.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()
        }
    }
}

fn luid_from_alias(alias: &str) -> Result<NET_LUID_LH, PlatformError> {
    let wide: Vec<u16> = alias.encode_utf16().chain(std::iter::once(0)).collect();
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: `wide` is NUL-terminated and both pointers outlive the call.
    let status = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
    check(&format!("resolve interface {alias}"), status)?;
    Ok(luid)
}

fn alias_from_luid(luid: &NET_LUID_LH) -> Result<String, PlatformError> {
    let mut alias = [0u16; MAX_INTERFACE_ALIAS];
    // SAFETY: the buffer length is passed with the buffer.
    let status = unsafe { ConvertInterfaceLuidToAlias(luid, alias.as_mut_ptr(), alias.len()) };
    check("resolve interface alias", status)?;
    let length = alias.iter().position(|unit| *unit == 0).unwrap_or(alias.len());
    Ok(String::from_utf16_lossy(&alias[..length]))
}

/// Translate one route. The interface, destination and next hop are the exact
/// key by which Windows also deletes it.
fn forward_row(route: &RouteConfig) -> Result<MIB_IPFORWARD_ROW2, PlatformError> {
    let on_link: IpAddr = if route.destination.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let (luid, next_hop) = match &route.target {
        RouteTarget::Interface(alias) => (luid_from_alias(alias)?, on_link),
        RouteTarget::Gateway { address, interface } => (luid_from_alias(interface)?, *address),
        // Windows has no reject route. Loopback discards foreign destinations.
        RouteTarget::Reject => {
            let mut luid = NET_LUID_LH { Value: 0 };
            // SAFETY: the output pointer outlives the call.
            let status =
                unsafe { ConvertInterfaceIndexToLuid(LOOPBACK_INTERFACE_INDEX, &mut luid) };
            check("resolve loopback interface", status)?;
            (luid, on_link)
        }
    };
    // SAFETY: all-zero is a valid row, and the call initializes it further.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpForwardEntry(&mut row) };
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix = to_sockaddr(route.destination);
    row.DestinationPrefix.PrefixLength = route.prefix_len;
    row.NextHop = to_sockaddr(next_hop);
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    Ok(row)
}

fn row_target(row: &MIB_IPFORWARD_ROW2) -> Result<RouteTarget, PlatformError> {
    let interface = alias_from_luid(&row.InterfaceLuid)?;
    let address = from_sockaddr(&row.NextHop);
    Ok(if address.is_unspecified() {
        RouteTarget::Interface(interface)
    } else {
        RouteTarget::Gateway { address, interface }
    })
}

/// Metric Windows adds to every route of a connected interface; `None` if the
/// interface is down.
fn interface_metric(row: &MIB_IPFORWARD_ROW2, ipv6: bool) -> Option<u32> {
    // SAFETY: all-zero is a valid row, and the calls only write into it.
    let mut interface: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    unsafe { InitializeIpInterfaceEntry(&mut interface) };
    interface.Family = if ipv6 { AF_INET6 } else { AF_INET };
    interface.InterfaceLuid = row.InterfaceLuid;
    // SAFETY: see above.
    let status = unsafe { GetIpInterfaceEntry(&mut interface) };
    (status == ERROR_SUCCESS && interface.Connected != 0).then_some(interface.Metric)
}

/// Windows platform backend.
pub struct WindowsPlatform {
    tun_interface: Mutex<Option<String>>,
}

impl WindowsPlatform {
    pub fn new() -> Self {
        Self { tun_interface: Mutex::new(None) }
    }

    /// Run netsh command.
    fn run_netsh(&self, args: &[&str]) -> Result<(), PlatformError> {
        let status = Command::new("netsh")
            .args(args)
            .status()
            .map_err(|e| PlatformError::CommandFailed(e.to_string()))?;

        if !status.success() {
            return Err(PlatformError::CommandFailed(format!("netsh {} failed", args.join(" "))));
        }
        Ok(())
    }

    fn run_powershell(&self, script: &str) -> Result<(), PlatformError> {
        let output = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .map_err(|error| PlatformError::CommandFailed(format!("powershell spawn: {error}")))?;
        if output.status.success() {
            return Ok(());
        }
        Err(PlatformError::DnsError(format!(
            "{script} returned status {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }

    /// Windows asks the resolvers of all interfaces in parallel, so tunnel
    /// servers on the adapter alone would still leak every name to the LAN. A
    /// policy rule for the root namespace makes them the only resolvers.
    fn add_dns_rule_script(servers: &[IpAddr]) -> String {
        let servers: Vec<String> = servers.iter().map(|server| format!("'{server}'")).collect();
        format!(
            "$ErrorActionPreference = 'Stop'; Add-DnsClientNrptRule -Namespace '.' \
             -NameServers {} -Comment '{DNS_RULE_COMMENT}'; Clear-DnsClientCache",
            servers.join(",")
        )
    }

    fn remove_dns_rule_script() -> String {
        format!(
            "$ErrorActionPreference = 'Stop'; Get-DnsClientNrptRule | \
             Where-Object {{ $_.Comment -eq '{DNS_RULE_COMMENT}' }} | \
             Remove-DnsClientNrptRule -Force; Clear-DnsClientCache"
        )
    }

    fn set_active_interface(&self, name: Option<String>) {
        *self.tun_interface.lock().unwrap_or_else(|e| e.into_inner()) = name;
    }

    fn active_interface(&self) -> Result<String, PlatformError> {
        self.tun_interface.lock().unwrap_or_else(|e| e.into_inner()).clone().ok_or_else(|| {
            PlatformError::DnsError(
                "No active tunnel interface available for DNS setup".to_string(),
            )
        })
    }
}

impl Default for WindowsPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformBackend for WindowsPlatform {
    fn add_route(&self, route: &RouteConfig) -> Result<bool, PlatformError> {
        let row = forward_row(route)?;
        // SAFETY: `row` is fully initialized and outlives the call.
        match unsafe { CreateIpForwardEntry2(&row) } {
            ERROR_OBJECT_ALREADY_EXISTS => Ok(false),
            status => check(&format!("add route {route}"), status).map(|()| true),
        }
    }

    fn remove_route(&self, route: &RouteConfig) -> Result<(), PlatformError> {
        // A vanished interface took its routes with it.
        let Ok(row) = forward_row(route) else { return Ok(()) };
        // SAFETY: `row` is fully initialized and outlives the call.
        match unsafe { DeleteIpForwardEntry2(&row) } {
            ERROR_NOT_FOUND => Ok(()),
            status => check(&format!("remove route {route}"), status),
        }
    }

    fn route_to(&self, destination: IpAddr) -> Result<Option<RouteTarget>, PlatformError> {
        let address = to_sockaddr(destination);
        // SAFETY: all-zero is valid for both output structures.
        let (mut row, mut source): (MIB_IPFORWARD_ROW2, SOCKADDR_INET) =
            unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
        // SAFETY: optional inputs are null; every other pointer outlives the call.
        let status = unsafe {
            GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &address, 0, &mut row, &mut source)
        };
        check(&format!("look up route to {destination}"), status)?;
        let overridable = row.DestinationPrefix.PrefixLength <= 1
            && row.InterfaceIndex != LOOPBACK_INTERFACE_INDEX;
        overridable.then(|| row_target(&row)).transpose()
    }

    fn default_route(
        &self,
        ipv6: bool,
        tunnel: &str,
    ) -> Result<Option<RouteTarget>, PlatformError> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: the output pointer outlives the call.
        let status =
            unsafe { GetIpForwardTable2(if ipv6 { AF_INET6 } else { AF_INET }, &mut table) };
        check("read route table", status)?;
        // SAFETY: on success the table holds `NumEntries` initialized rows. They
        // are copied out before the table is freed exactly once.
        let rows = unsafe {
            let rows = std::slice::from_raw_parts(
                (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
                (*table).NumEntries as usize,
            )
            .to_vec();
            FreeMibTable(table.cast_const().cast());
            rows
        };
        let mut candidates: Vec<(u32, RouteTarget)> = rows
            .iter()
            .filter(|row| row.DestinationPrefix.PrefixLength == 0)
            .filter_map(|row| {
                let metric = row.Metric.saturating_add(interface_metric(row, ipv6)?);
                Some((metric, row_target(row).ok()?))
            })
            .filter(|(_, target)| target.interface() != Some(tunnel))
            .collect();
        candidates.sort_by_key(|(metric, _)| *metric);
        Ok(candidates.into_iter().next().map(|(_, target)| target))
    }

    fn set_dns(&self, config: &DnsConfig) -> Result<(), PlatformError> {
        let interface = self.active_interface()?;
        for (family, ipv6) in [("ipv4", false), ("ipv6", true)] {
            let servers = config.servers.iter().filter(|server| server.is_ipv6() == ipv6);
            for (index, server) in servers.enumerate() {
                let name = format!("name={interface}");
                let server = server.to_string();
                let position = format!("index={}", index + 1);
                if index == 0 {
                    self.run_netsh(&[
                        "interface",
                        family,
                        "set",
                        "dnsservers",
                        &name,
                        "static",
                        &server,
                    ])?;
                } else {
                    self.run_netsh(&[
                        "interface",
                        family,
                        "add",
                        "dnsservers",
                        &name,
                        &server,
                        &position,
                    ])?;
                }
            }
        }
        self.run_powershell(&Self::remove_dns_rule_script())?;
        self.run_powershell(&Self::add_dns_rule_script(&config.servers))?;
        log::info!("DNS configured: {:?}", config.servers);
        Ok(())
    }

    fn restore_dns(&self) -> Result<(), PlatformError> {
        self.run_powershell(&Self::remove_dns_rule_script())?;
        // The servers on the tunnel adapter disappear together with the adapter.
        log::info!("DNS restored");
        Ok(())
    }

    fn recover_dns(&self) -> Result<(), PlatformError> {
        // Starting PowerShell takes up to a second, so look into its registry
        // store first. `reg query` exits with 1 if no rule carries the comment.
        let found = Command::new("reg")
            .args(["query", DNS_RULE_STORE, "/s", "/d", "/f", DNS_RULE_COMMENT])
            .output()
            .map_err(|error| PlatformError::CommandFailed(format!("reg spawn: {error}")))?;
        if found.status.success() {
            self.run_powershell(&Self::remove_dns_rule_script())?;
        }
        Ok(())
    }

    fn set_dns_interface_name(&self, name: &str) {
        self.set_active_interface(Some(name.to_string()));
    }

    fn clear_dns_interface_name(&self) {
        self.set_active_interface(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_addresses_round_trip_and_select_the_family() {
        for text in ["203.0.113.7", "0.0.0.0", "128.0.0.0", "2001:db8::7", "8000::"] {
            let address: IpAddr = text.parse().expect("IP address");
            assert_eq!(from_sockaddr(&to_sockaddr(address)), address);
        }
    }

    #[test]
    fn reject_routes_use_the_loopback_interface() {
        let route = RouteConfig {
            destination: "8000::".parse().expect("IPv6 network"),
            prefix_len: 1,
            target: RouteTarget::Reject,
        };
        let row = forward_row(&route).expect("reject row");
        let mut loopback = NET_LUID_LH { Value: 0 };
        let status =
            unsafe { ConvertInterfaceIndexToLuid(LOOPBACK_INTERFACE_INDEX, &mut loopback) };
        assert_eq!(status, ERROR_SUCCESS);
        assert_eq!(unsafe { row.InterfaceLuid.Value }, unsafe { loopback.Value });
        assert_eq!(row.DestinationPrefix.PrefixLength, 1);
        assert_eq!(from_sockaddr(&row.DestinationPrefix.Prefix), route.destination);
        assert!(from_sockaddr(&row.NextHop).is_unspecified());
    }

    #[test]
    fn dns_policy_rule_covers_all_names_and_is_removed_by_its_own_comment() {
        let servers = ["1.1.1.1", "2606:4700:4700::1111"].map(|text| text.parse().expect("IP"));
        let add = WindowsPlatform::add_dns_rule_script(&servers);
        assert!(add.contains("-Namespace '.' -NameServers '1.1.1.1','2606:4700:4700::1111'"));
        assert!(add.contains("-Comment 'QuicFuscate tunnel DNS'"));
        let remove = WindowsPlatform::remove_dns_rule_script();
        assert!(remove.contains("$_.Comment -eq 'QuicFuscate tunnel DNS'"));
    }
}
