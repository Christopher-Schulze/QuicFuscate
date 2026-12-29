//! Platform backend traits.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Where packets for a route's destination go.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteTarget {
    /// On-link or point-to-point delivery through one interface.
    Interface(String),
    /// Forwarding through a gateway reachable on one interface.
    Gateway { address: IpAddr, interface: String },
    /// Local rejection: the packet never reaches any interface.
    Reject,
}

impl RouteTarget {
    /// Interface that carries the packets, if any.
    pub fn interface(&self) -> Option<&str> {
        match self {
            Self::Interface(interface) | Self::Gateway { interface, .. } => Some(interface),
            Self::Reject => None,
        }
    }
}

/// Route configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteConfig {
    /// Destination network
    pub destination: IpAddr,
    /// Prefix length (CIDR)
    pub prefix_len: u8,
    /// Where matching packets go
    pub target: RouteTarget,
}

impl RouteConfig {
    /// Route for exactly one address.
    pub fn host(address: IpAddr, target: RouteTarget) -> Self {
        Self { destination: address, prefix_len: if address.is_ipv4() { 32 } else { 128 }, target }
    }
}

impl std::fmt::Display for RouteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.destination, self.prefix_len)
    }
}

/// DNS configuration.
#[derive(Clone, Debug)]
pub struct DnsConfig {
    /// DNS servers
    pub servers: Vec<IpAddr>,
    /// Search domains
    pub search_domains: Vec<String>,
}

/// Platform-specific error.
#[derive(Debug)]
pub enum PlatformError {
    /// Routing error
    RoutingError(String),
    /// DNS configuration error
    DnsError(String),
    /// Command execution failed
    CommandFailed(String),
    /// General I/O error
    Io(std::io::Error),
}

impl std::fmt::Display for PlatformError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RoutingError(s) => write!(f, "Routing error: {}", s),
            Self::DnsError(s) => write!(f, "DNS error: {}", s),
            Self::CommandFailed(s) => write!(f, "Command failed: {}", s),
            Self::Io(e) => write!(f, "I/O error: {}", e),
        }
    }
}

impl std::error::Error for PlatformError {}

impl From<std::io::Error> for PlatformError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Platform backend trait.
///
/// Implementors own the host routes and the system resolver of one client
/// session. The TUN device itself belongs to [`crate::interface`].
pub trait PlatformBackend: Send + Sync {
    /// Whether the host has an IPv6 stack at all.
    fn has_ipv6(&self) -> bool {
        true
    }

    /// Install a route. Returns `false` if the destination already has a route
    /// this call did not create; that route stays untouched.
    fn add_route(&self, route: &RouteConfig) -> Result<bool, PlatformError>;

    /// Remove exactly this route. An absent route, or one with another target,
    /// is not an error and is left alone.
    fn remove_route(&self, route: &RouteConfig) -> Result<(), PlatformError>;

    /// Give the destination of `old` the target of `new`. Platforms that can do it
    /// in one step override this: in a gap, packets to the server would follow the
    /// tunnel routes into the tunnel itself. Returns `false` like
    /// [`Self::add_route`].
    fn replace_route(&self, old: &RouteConfig, new: &RouteConfig) -> Result<bool, PlatformError> {
        self.remove_route(old)?;
        self.add_route(new)
    }

    /// Current next hop for one address.
    ///
    /// `None` means the address needs no host route: it is delivered locally,
    /// or its route is already more specific than the tunnel's half-internet
    /// routes.
    fn route_to(&self, destination: IpAddr) -> Result<Option<RouteTarget>, PlatformError>;

    /// Preferred default route of one family that does not use `tunnel`.
    fn default_route(&self, ipv6: bool, tunnel: &str)
        -> Result<Option<RouteTarget>, PlatformError>;

    /// Configure DNS servers.
    fn set_dns(&self, config: &DnsConfig) -> Result<(), PlatformError>;

    /// Restore original DNS configuration.
    fn restore_dns(&self) -> Result<(), PlatformError>;

    /// Restore resolver state that a crashed session left behind.
    fn recover_dns(&self) -> Result<(), PlatformError>;

    /// Provide the active TUN name to DNS ownership code.
    fn set_dns_interface_name(&self, _name: &str) {}

    /// Clear the interface name supplied to DNS ownership code.
    fn clear_dns_interface_name(&self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_platform_error_display() {
        let err = PlatformError::RoutingError("test".to_string());
        assert_eq!(err.to_string(), "Routing error: test");
    }
}
