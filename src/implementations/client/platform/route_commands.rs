//! Exact `ip` and `route` invocations and their output contracts.
//!
//! Everything here is pure, so both command sets are tested on every
//! development host without touching its routes.

#[cfg(any(test, target_os = "linux"))]
pub(super) mod linux {
    use crate::implementations::client::platform::{RouteConfig, RouteTarget};

    /// Routing-protocol tag of every route this client installs. Deletions name
    /// it, so a foreign route with the same destination is never removed.
    pub const ROUTE_PROTOCOL: &str = "81";

    /// Arguments for `ip` that add or delete one route.
    pub fn route_args(verb: &str, route: &RouteConfig) -> Vec<String> {
        let ipv6 = route.destination.is_ipv6();
        let mut args = vec![if ipv6 { "-6" } else { "-4" }.to_string()];
        args.extend(["route".to_string(), verb.to_string()]);
        if route.target == RouteTarget::Reject {
            args.push("unreachable".to_string());
        }
        args.push(route.to_string());
        match &route.target {
            RouteTarget::Interface(interface) => {
                args.extend(["dev".to_string(), interface.clone()])
            }
            RouteTarget::Gateway { address, interface } => {
                args.push("via".to_string());
                if address.is_ipv6() && !ipv6 {
                    args.push("inet6".to_string());
                }
                args.extend([address.to_string(), "dev".to_string(), interface.clone()]);
                // The gateway comes from a route that already uses this link.
                // Cloud hosts often reach it only through that link, not
                // through a connected prefix.
                if verb != "del" && !super::is_link_local(address) {
                    args.push("onlink".to_string());
                }
            }
            RouteTarget::Reject => {}
        }
        args.extend(["proto".to_string(), ROUTE_PROTOCOL.to_string()]);
        if ipv6 {
            // IPv6 treats a missing metric as 1024; IPv4 as 0, the strongest.
            args.extend(["metric".to_string(), "1".to_string()]);
        }
        args
    }

    /// `ip route add` found an identical destination and metric.
    pub fn already_exists(stderr: &str) -> bool {
        stderr.contains("File exists")
    }

    /// `ip route del` found nothing to delete.
    pub fn is_absent(stderr: &str) -> bool {
        stderr.contains("No such process") || stderr.contains("Cannot find device")
    }

    fn next_hop(line: &str) -> Option<RouteTarget> {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let value_after = |key: &str| {
            tokens.iter().position(|token| *token == key).and_then(|index| {
                let rest = &tokens[index + 1..];
                rest.iter().find(|token| **token != "inet6").copied()
            })
        };
        let interface = value_after("dev")?.to_string();
        Some(match value_after("via").and_then(|gateway| gateway.parse().ok()) {
            Some(address) => RouteTarget::Gateway { address, interface },
            None => RouteTarget::Interface(interface),
        })
    }

    /// Parse `ip route get <address>`. Local delivery needs no route.
    pub fn parse_route_get(stdout: &str) -> Option<RouteTarget> {
        let line = stdout.lines().next()?;
        if line.starts_with("local ") {
            return None;
        }
        next_hop(line)
    }

    /// Preferred entry of `ip route show default` that is usable and does not
    /// leave through the tunnel.
    pub fn parse_default_route(stdout: &str, tunnel: &str) -> Option<RouteTarget> {
        let mut metric = 0u32;
        let mut best: Option<(u32, RouteTarget)> = None;
        for line in stdout.lines() {
            let mut tokens = line.split_whitespace();
            // Multipath next hops follow on their own lines and share the metric.
            if tokens.next() == Some("default") {
                metric = tokens
                    .skip_while(|token| *token != "metric")
                    .nth(1)
                    .and_then(|value| value.parse().ok())
                    .unwrap_or(0);
            }
            if line.split_whitespace().any(|token| token == "linkdown" || token == "dead") {
                continue;
            }
            let Some(target) = next_hop(line) else { continue };
            if target.interface() != Some(tunnel)
                && best.as_ref().is_none_or(|(preferred, _)| metric < *preferred)
            {
                best = Some((metric, target));
            }
        }
        best.map(|(_, target)| target)
    }
}

#[cfg(any(test, target_os = "macos"))]
pub(super) mod macos {
    use crate::implementations::client::platform::{RouteConfig, RouteTarget};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// One `route -n get` answer.
    #[derive(Debug, Default, PartialEq, Eq)]
    pub struct RouteEntry {
        destination: String,
        mask: String,
        gateway: Option<IpAddr>,
        interface: String,
        reject: bool,
    }

    /// What a mutating `route` call did. The command exits with status 0 even
    /// when the kernel refuses the change, so only its text is conclusive.
    #[derive(Debug, PartialEq, Eq)]
    pub enum RouteOutcome {
        Applied,
        Exists,
        Absent,
        Failed,
    }

    fn family(address: IpAddr) -> String {
        if address.is_ipv4() { "-inet" } else { "-inet6" }.to_string()
    }

    fn scoped(address: IpAddr, interface: &str) -> String {
        if super::is_link_local(&address) && address.is_ipv6() {
            format!("{address}%{interface}")
        } else {
            address.to_string()
        }
    }

    fn destination(route: &RouteConfig) -> String {
        let host_prefix = if route.destination.is_ipv4() { 32 } else { 128 };
        if route.prefix_len == host_prefix {
            route.destination.to_string()
        } else {
            route.to_string()
        }
    }

    /// Arguments for `route` that add one route.
    pub fn add_args(route: &RouteConfig) -> Vec<String> {
        let mut args = vec!["-n".to_string(), "add".to_string()];
        args.extend([family(route.destination), destination(route)]);
        match &route.target {
            RouteTarget::Interface(interface) => {
                args.extend(["-interface".to_string(), interface.clone()]);
            }
            RouteTarget::Gateway { address, interface } => {
                args.extend(["-gateway".to_string(), scoped(*address, interface)]);
            }
            RouteTarget::Reject => {
                let loopback: IpAddr = if route.destination.is_ipv4() {
                    Ipv4Addr::LOCALHOST.into()
                } else {
                    Ipv6Addr::LOCALHOST.into()
                };
                args.extend([loopback.to_string(), "-reject".to_string()]);
            }
        }
        args
    }

    /// Arguments for `route` that delete one route.
    pub fn delete_args(route: &RouteConfig) -> Vec<String> {
        vec!["-n".to_string(), "delete".to_string(), family(route.destination), destination(route)]
    }

    /// Arguments for `route` that look one address up.
    pub fn get_args(address: IpAddr) -> Vec<String> {
        vec!["-n".to_string(), "get".to_string(), family(address), address.to_string()]
    }

    /// Arguments for `route` that look up the default route of one family.
    pub fn default_args(ipv6: bool) -> Vec<String> {
        ["-n", "get", if ipv6 { "-inet6" } else { "-inet" }, "default"].map(str::to_string).to_vec()
    }

    /// An address whose lookup answers with `route` while it is installed.
    ///
    /// `route get` cannot name a half-internet network: it reads `0.0.0.0/1` as
    /// `default`. The second address of the network avoids that and loopback.
    pub fn probe_address(route: &RouteConfig) -> IpAddr {
        match (route.destination, route.prefix_len) {
            (IpAddr::V4(network), 0..32) => Ipv4Addr::from(u32::from(network) + 2).into(),
            (IpAddr::V6(network), 0..128) => Ipv6Addr::from(u128::from(network) + 2).into(),
            (address, _) => address,
        }
    }

    /// Classify the combined output of a mutating `route` call.
    pub fn classify(success: bool, output: &str) -> RouteOutcome {
        if output.contains("File exists") {
            RouteOutcome::Exists
        } else if output.contains("not in table") {
            RouteOutcome::Absent
        } else if success && !output.contains("writing to routing socket") {
            RouteOutcome::Applied
        } else {
            RouteOutcome::Failed
        }
    }

    /// Parse a `route -n get` answer; `None` if the table has no match.
    pub fn parse_route_get(stdout: &str) -> Option<RouteEntry> {
        let mut entry = RouteEntry::default();
        for line in stdout.lines() {
            let Some((key, value)) = line.trim().split_once(": ") else { continue };
            let value = value.trim();
            match key {
                "destination" => entry.destination = value.to_string(),
                "mask" => entry.mask = value.to_string(),
                "gateway" => {
                    entry.gateway = value.split('%').next().and_then(|text| text.parse().ok());
                }
                "interface" => entry.interface = value.to_string(),
                "flags" => entry.reject = value.contains("REJECT"),
                _ => {}
            }
        }
        (!entry.interface.is_empty()).then_some(entry)
    }

    impl RouteEntry {
        /// Next hop of the matched route.
        pub fn target(&self) -> RouteTarget {
            if self.reject {
                return RouteTarget::Reject;
            }
            match self.gateway {
                Some(address) => {
                    RouteTarget::Gateway { address, interface: self.interface.clone() }
                }
                None => RouteTarget::Interface(self.interface.clone()),
            }
        }

        /// Next hop, if a tunnel's half-internet route would take the address
        /// away from this route.
        pub fn overridable_target(&self) -> Option<RouteTarget> {
            let broad = self.destination == "default"
                || matches!(self.mask.as_str(), "default" | "128.0.0.0" | "8000::");
            (broad && !self.interface.starts_with("lo")).then(|| self.target())
        }

        /// Whether this answer proves that `route` itself is installed.
        pub fn is(&self, route: &RouteConfig) -> bool {
            match &route.target {
                RouteTarget::Interface(interface) => self.interface == *interface,
                RouteTarget::Gateway { .. } => {
                    self.destination.parse() == Ok(route.destination)
                        && self.target() == route.target
                }
                RouteTarget::Reject => self.reject,
            }
        }
    }
}

fn is_link_local(address: &std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(address) => address.is_link_local(),
        std::net::IpAddr::V6(address) => address.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::implementations::client::platform::{RouteConfig, RouteTarget};
    use std::net::IpAddr;

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("IP address")
    }

    fn gateway(address: &str, interface: &str) -> RouteTarget {
        RouteTarget::Gateway { address: ip(address), interface: interface.to_string() }
    }

    fn half(destination: &str, target: RouteTarget) -> RouteConfig {
        RouteConfig { destination: ip(destination), prefix_len: 1, target }
    }

    #[test]
    fn linux_commands_are_exact_and_deletions_name_the_ownership_tag() {
        let cases = [
            (
                RouteConfig::host(ip("203.0.113.7"), gateway("192.0.2.1", "eth0")),
                "-4 route add 203.0.113.7/32 via 192.0.2.1 dev eth0 onlink proto 81",
                "-4 route del 203.0.113.7/32 via 192.0.2.1 dev eth0 proto 81",
            ),
            (
                RouteConfig::host(ip("203.0.113.7"), RouteTarget::Interface("ppp0".into())),
                "-4 route add 203.0.113.7/32 dev ppp0 proto 81",
                "-4 route del 203.0.113.7/32 dev ppp0 proto 81",
            ),
            (
                RouteConfig::host(ip("2001:db8::7"), gateway("fe80::1", "eth0")),
                "-6 route add 2001:db8::7/128 via fe80::1 dev eth0 proto 81 metric 1",
                "-6 route del 2001:db8::7/128 via fe80::1 dev eth0 proto 81 metric 1",
            ),
            (
                RouteConfig::host(ip("203.0.113.7"), gateway("fe80::1", "eth0")),
                "-4 route add 203.0.113.7/32 via inet6 fe80::1 dev eth0 proto 81",
                "-4 route del 203.0.113.7/32 via inet6 fe80::1 dev eth0 proto 81",
            ),
            (
                half("128.0.0.0", RouteTarget::Interface("quicfuse0".into())),
                "-4 route add 128.0.0.0/1 dev quicfuse0 proto 81",
                "-4 route del 128.0.0.0/1 dev quicfuse0 proto 81",
            ),
            (
                half("8000::", RouteTarget::Reject),
                "-6 route add unreachable 8000::/1 proto 81 metric 1",
                "-6 route del unreachable 8000::/1 proto 81 metric 1",
            ),
        ];
        for (route, add, delete) in cases {
            assert_eq!(linux::route_args("add", &route).join(" "), add);
            assert_eq!(linux::route_args("del", &route).join(" "), delete);
            let replace = add.replacen("route add", "route replace", 1);
            assert_eq!(linux::route_args("replace", &route).join(" "), replace);
        }
    }

    #[test]
    fn linux_lookup_reads_gateway_on_link_and_local_answers() {
        let parse = linux::parse_route_get;
        assert_eq!(
            parse("203.0.113.7 via 192.0.2.1 dev eth0 src 192.0.2.10 uid 0 \n    cache \n"),
            Some(gateway("192.0.2.1", "eth0"))
        );
        assert_eq!(
            parse("192.0.2.9 dev eth0 src 192.0.2.10 uid 0\n    cache\n"),
            Some(RouteTarget::Interface("eth0".into()))
        );
        assert_eq!(
            parse(
                "2001:db8::7 from :: via fe80::1 dev eth0 proto ra src 2001:db8:1::2 metric 100\n"
            ),
            Some(gateway("fe80::1", "eth0"))
        );
        assert_eq!(
            parse("203.0.113.7 via inet6 fe80::1 dev eth0 src 192.0.2.10\n"),
            Some(gateway("fe80::1", "eth0"))
        );
        assert_eq!(parse("local 127.0.0.1 dev lo src 127.0.0.1 uid 0\n    cache <local>\n"), None);
        assert_eq!(parse(""), None);
    }

    #[test]
    fn linux_default_route_prefers_the_lowest_usable_metric_outside_the_tunnel() {
        let table = "default dev quicfuse0 scope link\n\
                     default via 192.0.2.1 dev wlan0 proto dhcp metric 600\n\
                     default via 198.51.100.1 dev eth0 proto dhcp metric 100\n\
                     default via 198.51.100.2 dev eth1 proto dhcp metric 50 linkdown\n";
        assert_eq!(
            linux::parse_default_route(table, "quicfuse0"),
            Some(gateway("198.51.100.1", "eth0"))
        );
        let multipath = "default proto static metric 10 \n\
                         \tnexthop via 192.0.2.1 dev eth0 weight 1 \n\
                         \tnexthop via 192.0.2.2 dev eth1 weight 1 \n";
        assert_eq!(
            linux::parse_default_route(multipath, "quicfuse0"),
            Some(gateway("192.0.2.1", "eth0"))
        );
        assert_eq!(linux::parse_default_route("", "quicfuse0"), None);
    }

    #[test]
    fn linux_outcomes_separate_foreign_and_absent_routes_from_failures() {
        assert!(linux::already_exists("RTNETLINK answers: File exists\n"));
        assert!(!linux::already_exists("RTNETLINK answers: Operation not permitted\n"));
        assert!(linux::is_absent("RTNETLINK answers: No such process\n"));
        assert!(linux::is_absent("Cannot find device \"quicfuse0\"\n"));
        assert!(!linux::is_absent("RTNETLINK answers: Operation not permitted\n"));
    }

    #[test]
    fn macos_commands_are_exact() {
        let cases = [
            (
                RouteConfig::host(ip("203.0.113.7"), gateway("192.0.2.1", "en0")),
                "-n add -inet 203.0.113.7 -gateway 192.0.2.1",
                "-n delete -inet 203.0.113.7",
            ),
            (
                RouteConfig::host(ip("2001:db8::7"), gateway("fe80::1", "en0")),
                "-n add -inet6 2001:db8::7 -gateway fe80::1%en0",
                "-n delete -inet6 2001:db8::7",
            ),
            (
                half("0.0.0.0", RouteTarget::Interface("utun5".into())),
                "-n add -inet 0.0.0.0/1 -interface utun5",
                "-n delete -inet 0.0.0.0/1",
            ),
            (
                half("8000::", RouteTarget::Reject),
                "-n add -inet6 8000::/1 ::1 -reject",
                "-n delete -inet6 8000::/1",
            ),
        ];
        for (route, add, delete) in cases {
            assert_eq!(macos::add_args(&route).join(" "), add);
            assert_eq!(macos::delete_args(&route).join(" "), delete);
        }
        assert_eq!(macos::default_args(true).join(" "), "-n get -inet6 default");
        assert_eq!(macos::get_args(ip("203.0.113.7")).join(" "), "-n get -inet 203.0.113.7");
    }

    #[test]
    fn macos_lookup_tells_overridable_routes_from_more_specific_ones() {
        let entry = |text: &str| macos::parse_route_get(text).expect("route entry");
        let default = entry(
            "   route to: 203.0.113.7\ndestination: default\n       mask: default\n    \
             gateway: 192.0.2.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC>\n",
        );
        assert_eq!(default.overridable_target(), Some(gateway("192.0.2.1", "en0")));

        let connected = entry(
            "   route to: 192.0.2.9\ndestination: 192.0.2.0\n       mask: 255.255.255.0\n  \
             interface: en0\n      flags: <UP,DONE,CLONING>\n",
        );
        assert_eq!(connected.overridable_target(), None);

        let loopback = entry(
            "   route to: 127.0.0.1\ndestination: 127.0.0.1\n  interface: lo0\n      \
             flags: <UP,HOST,DONE,LOCAL>\n",
        );
        assert_eq!(loopback.overridable_target(), None);

        let tunnel = entry(
            "   route to: 203.0.113.7\ndestination: 128.0.0.0\n       mask: 128.0.0.0\n  \
             interface: utun5\n      flags: <UP,DONE,CLONING,STATIC>\n",
        );
        assert_eq!(tunnel.overridable_target(), Some(RouteTarget::Interface("utun5".into())));
        assert_eq!(macos::parse_route_get("route: writing to routing socket: not in table"), None);
    }

    #[test]
    fn macos_deletion_requires_proof_that_the_route_is_ours() {
        let host = RouteConfig::host(ip("203.0.113.7"), gateway("192.0.2.1", "en0"));
        let answer = |destination: &str, gateway: &str, flags: &str| {
            macos::parse_route_get(&format!(
                "destination: {destination}\n    gateway: {gateway}\n  interface: en0\n      \
                 flags: <{flags}>\n"
            ))
            .expect("route entry")
        };
        assert!(answer("203.0.113.7", "192.0.2.1", "UP,GATEWAY,HOST").is(&host));
        assert!(!answer("203.0.113.7", "192.0.2.254", "UP,GATEWAY,HOST").is(&host));
        assert!(!answer("default", "192.0.2.1", "UP,GATEWAY").is(&host));

        let reject = half("::", RouteTarget::Reject);
        assert!(answer("::", "::1", "UP,GATEWAY,REJECT").is(&reject));
        assert!(!answer("::", "fe80::1%en0", "UP,GATEWAY").is(&reject));
        // Neither `default` nor loopback may answer the ownership probe.
        assert_eq!(macos::probe_address(&reject), ip("::2"));
        assert_eq!(
            macos::probe_address(&half("0.0.0.0", RouteTarget::Interface("utun5".into()))),
            ip("0.0.0.2")
        );
        assert_eq!(macos::probe_address(&host), ip("203.0.113.7"));
    }

    #[test]
    fn macos_outcome_never_trusts_the_exit_status_alone() {
        use macos::RouteOutcome;
        let refused =
            "route: writing to routing socket: File exists\nadd net 0.0.0.0/1: File exists";
        assert_eq!(macos::classify(true, refused), RouteOutcome::Exists);
        let absent = "route: writing to routing socket: not in table";
        assert_eq!(macos::classify(true, absent), RouteOutcome::Absent);
        let down = "route: writing to routing socket: Network is unreachable";
        assert_eq!(macos::classify(true, down), RouteOutcome::Failed);
        assert_eq!(
            macos::classify(true, "add net 0.0.0.0/1: gateway utun5"),
            RouteOutcome::Applied
        );
        assert_eq!(macos::classify(false, "route: must be as root"), RouteOutcome::Failed);
    }
}
