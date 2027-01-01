//! Outer IP/UDP header shaping for the claimed-OS persona (TODO-1057).
//!
//! The censor reads the *outer* IP header of the client link — TTL, the DF
//! flag, and the IPv4 ID field are cheaper tells than the ClientHello. This
//! module maps the frozen persona OS to socket options applied on the client
//! UDP socket at connect time.
//!
//! Inner-packet normalization (TCP window/flags, ICMP suppression on the
//! server exit path) is unaffected — that is `fingerprint::PacketNormalizer`'s
//! job, so the destination does not see "Linux VPN" under an "iPhone" persona.
//!
//! ## Table provenance
//!
//! - TTL values follow the long-standing p0f/OS defaults (Windows 128,
//!   macOS/iOS/Linux/Android 64). These are stable, well-documented values.
//! - DF follows QUIC client reality, not the generic OS default: Chromium-
//!   family QUIC stacks enable PMTUD and emit DF=1 on IPv4. The iOS persona
//!   keeps DF=0, the default of Apple for UDP. No capture of Safari shows yet
//!   whether its library sets the flag.
//! - IPv4 ID is not socket-controllable. Linux counts it up by one per packet
//!   of a connected socket, also with DF (`outer-header.test.js`). That is what
//!   a browser on Linux or Android shows too; other personas may differ there,
//!   and only raw sockets could change it - a documented non-goal.
//! - IPv6 carries no DF flag and no ID; only the hop limit is shaped.

use super::{OsFingerprintProfile, OsProfile};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;
/// Windows sockets expose `AsRawSocket`; the alias keeps the generic bound
/// identical on every platform.
#[cfg(windows)]
use std::os::windows::io::AsRawSocket as AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};

/// Raw socket handle type handed to the platform sockopt helpers.
#[cfg(unix)]
type SocketFd = std::os::unix::io::RawFd;
#[cfg(windows)]
type SocketFd = std::os::windows::io::RawSocket;

/// Whether the "unsupported sockopt" warning already fired. The spec asks for
/// a single log line per process.
static OUTER_HEADER_WARNED: AtomicBool = AtomicBool::new(false);

/// Socket-level outer header policy for one persona OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OsOuterHeader {
    /// IPv4 TTL / IPv6 hop limit to request. `None` leaves the OS default.
    pub ttl: Option<u8>,
    /// IPv4 Don't-Fragment policy. `Some(true)` requests DF on emitted
    /// datagrams (Linux: `IP_MTU_DISCOVER=IP_PMTUDISC_DO`, macOS:
    /// `IP_DONTFRAG`), `Some(false)` leaves DF cleared explicitly. `None`
    /// leaves the OS default untouched.
    pub df: Option<bool>,
}

/// Per-OS outer header table (TODO-1057).
pub fn outer_header_for(os: OsProfile) -> OsOuterHeader {
    match os {
        OsProfile::Windows => OsOuterHeader { ttl: Some(128), df: Some(true) },
        OsProfile::MacOS => OsOuterHeader { ttl: Some(64), df: Some(true) },
        OsProfile::Linux => OsOuterHeader { ttl: Some(64), df: Some(true) },
        OsProfile::Android => OsOuterHeader { ttl: Some(64), df: Some(true) },
        OsProfile::IOS => OsOuterHeader { ttl: Some(64), df: Some(false) },
    }
}

/// `OsFingerprintProfile`-flavoured lookup for callers that hold the
/// normalizer profile instead of the persona OS. `Disabled` yields an
/// all-`None` policy: an operator passthrough must not leak a synthetic
/// header shape either.
pub fn outer_header_for_fingerprint(profile: OsFingerprintProfile) -> OsOuterHeader {
    match profile {
        OsFingerprintProfile::Disabled => OsOuterHeader { ttl: None, df: None },
        OsFingerprintProfile::Windows => outer_header_for(OsProfile::Windows),
        OsFingerprintProfile::MacOS => outer_header_for(OsProfile::MacOS),
        OsFingerprintProfile::Linux => outer_header_for(OsProfile::Linux),
        OsFingerprintProfile::Android => outer_header_for(OsProfile::Android),
    }
}

/// What became of one header field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldOutcome {
    /// The socket took the value.
    Applied,
    /// The persona asks for nothing, or the IP version has no such field.
    NotRequested,
    /// The system refused the value and keeps its own.
    Refused,
}

impl FieldOutcome {
    fn of(accepted: bool) -> Self {
        if accepted {
            Self::Applied
        } else {
            Self::Refused
        }
    }
}

/// Result of applying the outer header policy to one socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OuterHeaderOutcome {
    /// IPv4 TTL or IPv6 hop limit.
    pub ttl: FieldOutcome,
    /// IPv4 Don't-Fragment flag.
    pub df: FieldOutcome,
}

impl OuterHeaderOutcome {
    /// The system refused nothing that the persona asked for.
    pub fn is_complete(self) -> bool {
        self.ttl != FieldOutcome::Refused && self.df != FieldOutcome::Refused
    }
}

/// Applies the persona outer-header policy to `socket` (TODO-1057).
///
/// Works on both `std::net::UdpSocket` and `tokio::net::UdpSocket` (both
/// expose `AsRawFd`). `ipv6` selects hop-limit-only shaping — IPv6 has no DF
/// flag and no ID field, per spec. Platforms that reject a sockopt leave the
/// OS default and report it as refused; callers log once and keep the connection.
pub fn apply_outer_header<S: AsRawFd>(socket: &S, os: OsProfile, ipv6: bool) -> OuterHeaderOutcome {
    let policy = outer_header_for(os);
    #[cfg(unix)]
    let fd = socket.as_raw_fd();
    #[cfg(windows)]
    let fd = socket.as_raw_socket();
    let ttl = policy.ttl.map(|ttl| FieldOutcome::of(set_hop_limit(fd, ttl, ipv6)));
    // IPv6 has no such flag.
    let df = policy.df.filter(|_| !ipv6).map(|df| FieldOutcome::of(set_ipv4_df(fd, df)));
    OuterHeaderOutcome {
        ttl: ttl.unwrap_or(FieldOutcome::NotRequested),
        df: df.unwrap_or(FieldOutcome::NotRequested),
    }
}

/// Applies the policy and emits one process-wide `warn!` when a sockopt is
/// unsupported (TODO-1057 non-goal: never fail the connection over header
/// shaping — the OS default is the safe fallback).
pub fn apply_outer_header_logged<S: AsRawFd>(socket: &S, os: OsProfile, ipv6: bool) {
    let outcome = apply_outer_header(socket, os, ipv6);
    if outcome.is_complete() {
        return;
    }
    let detail = format!(
        "outer IP/UDP header shaping unsupported by this platform (os={:?} ipv6={} ttl={:?} df={:?}); keeping OS defaults",
        os, ipv6, outcome.ttl, outcome.df
    );
    if !OUTER_HEADER_WARNED.swap(true, Ordering::Relaxed) {
        log::warn!("{}", detail);
    } else {
        log::debug!("{}", detail);
    }
}

/// Sets the IPv4 TTL or the IPv6 hop limit.
#[cfg(unix)]
fn set_hop_limit(fd: SocketFd, ttl: u8, ipv6: bool) -> bool {
    let (level, name) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    };
    set_int_option(fd, level, name, i32::from(ttl))
}

/// Sets the IPv4 TTL or the IPv6 hop limit.
#[cfg(windows)]
fn set_hop_limit(fd: SocketFd, ttl: u8, ipv6: bool) -> bool {
    use windows_sys::Win32::Networking::WinSock::{
        IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_HOPS, IP_TTL,
    };
    let (level, name) = if ipv6 { (IPPROTO_IPV6, IPV6_UNICAST_HOPS) } else { (IPPROTO_IP, IP_TTL) };
    set_int_option(fd, level, name, i32::from(ttl))
}

/// Sets or clears the IPv4 Don't-Fragment flag on emitted datagrams.
fn set_ipv4_df(fd: SocketFd, df: bool) -> bool {
    #[cfg(target_os = "linux")]
    return set_int_option(
        fd,
        libc::IPPROTO_IP,
        libc::IP_MTU_DISCOVER,
        if df { libc::IP_PMTUDISC_DO } else { libc::IP_PMTUDISC_DONT },
    );
    #[cfg(target_os = "macos")]
    return set_int_option(fd, libc::IPPROTO_IP, libc::IP_DONTFRAG, i32::from(df));
    #[cfg(windows)]
    return set_int_option(
        fd,
        windows_sys::Win32::Networking::WinSock::IPPROTO_IP,
        windows_sys::Win32::Networking::WinSock::IP_DONTFRAGMENT,
        i32::from(df),
    );
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (fd, df);
        false
    }
}

#[cfg(unix)]
fn set_int_option(fd: SocketFd, level: i32, name: i32, value: i32) -> bool {
    // SAFETY: `value` outlives the call and the size names exactly its bytes. The caller
    // owns the socket behind `fd` for the duration of the call.
    unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            std::mem::size_of::<i32>() as libc::socklen_t,
        ) == 0
    }
}

#[cfg(windows)]
fn set_int_option(fd: SocketFd, level: i32, name: i32, value: i32) -> bool {
    use windows_sys::Win32::Networking::WinSock::{setsockopt, SOCKET};
    // SAFETY: `value` outlives the call and the size names exactly its bytes. The caller
    // owns the socket behind `fd` for the duration of the call.
    unsafe {
        setsockopt(
            fd as SOCKET,
            level,
            name,
            (&raw const value).cast(),
            std::mem::size_of::<i32>() as i32,
        ) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact value that the kernel must report for DF. Linux names its modes DO (2) and DONT (0).
    fn expected_df(df: bool) -> i32 {
        match (df, cfg!(target_os = "linux")) {
            (true, true) => 2,
            (true, false) => 1,
            (false, _) => 0,
        }
    }

    /// Values that the kernel reports for the TTL or hop limit and, on IPv4, for DF.
    fn kernel_values(socket: &std::net::UdpSocket) -> (u32, Option<i32>) {
        let options = socket2::SockRef::from(socket);
        if socket.local_addr().unwrap().is_ipv6() {
            return (options.unicast_hops_v6().unwrap(), None);
        }
        (options.ttl().unwrap(), Some(kernel_df(socket)))
    }

    #[cfg(unix)]
    fn kernel_df(socket: &std::net::UdpSocket) -> i32 {
        use std::os::unix::io::AsRawFd;
        #[cfg(target_os = "linux")]
        let name = libc::IP_MTU_DISCOVER;
        #[cfg(target_os = "macos")]
        let name = libc::IP_DONTFRAG;
        let mut value = -1i32;
        let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY: both pointers are valid for the duration of the call.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                name,
                (&raw mut value).cast(),
                &raw mut length,
            )
        };
        assert_eq!(result, 0);
        value
    }

    /// Windows reports a BOOL, where every value but zero means true.
    #[cfg(windows)]
    fn kernel_df(socket: &std::net::UdpSocket) -> i32 {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            getsockopt, IPPROTO_IP, IP_DONTFRAGMENT, SOCKET,
        };
        let mut value = -1i32;
        let mut length = std::mem::size_of::<i32>() as i32;
        // SAFETY: both pointers are valid for the duration of the call.
        let result = unsafe {
            getsockopt(
                socket.as_raw_socket() as SOCKET,
                IPPROTO_IP,
                IP_DONTFRAGMENT,
                (&raw mut value).cast(),
                &raw mut length,
            )
        };
        assert_eq!(result, 0);
        i32::from(value != 0)
    }

    /// The kernel must report what the persona asks for, on every platform.
    #[test]
    fn the_kernel_takes_over_the_header_of_every_persona() {
        for os in [
            OsProfile::Windows,
            OsProfile::MacOS,
            OsProfile::Linux,
            OsProfile::Android,
            OsProfile::IOS,
        ] {
            let wanted = outer_header_for(os);
            for address in ["127.0.0.1:0", "[::1]:0"] {
                let Ok(socket) = std::net::UdpSocket::bind(address) else {
                    assert_ne!(address, "127.0.0.1:0", "IPv4 must exist");
                    continue;
                };
                let ipv6 = address.starts_with('[');
                let df = if ipv6 { FieldOutcome::NotRequested } else { FieldOutcome::Applied };
                assert_eq!(
                    apply_outer_header(&socket, os, ipv6),
                    OuterHeaderOutcome { ttl: FieldOutcome::Applied, df },
                    "{os:?} {address}"
                );
                let (hops, df) = kernel_values(&socket);
                assert_eq!(Some(hops), wanted.ttl.map(u32::from), "{os:?} {address}");
                let wanted_df = wanted.df.filter(|_| !ipv6).map(expected_df);
                assert_eq!(df, wanted_df, "{os:?} {address}");
            }
        }
    }

    /// Linux and macOS refuse the hop limit of IPv6 on an IPv4 socket. Windows takes it.
    #[test]
    #[cfg(unix)]
    fn a_refused_value_is_reported() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let outcome = apply_outer_header(&socket, OsProfile::Windows, true);
        assert_eq!(
            outcome,
            OuterHeaderOutcome { ttl: FieldOutcome::Refused, df: FieldOutcome::NotRequested }
        );
        assert!(!outcome.is_complete());
    }

    /// Linux has a third mode that is neither set nor cleared. The readback must not take it for either.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_third_kernel_df_mode_matches_no_persona() {
        use std::os::unix::io::AsRawFd;
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (level, name) = (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER);
        assert!(set_int_option(socket.as_raw_fd(), level, name, libc::IP_PMTUDISC_WANT));
        let (_, df) = kernel_values(&socket);
        assert_eq!(df, Some(1));
        assert_ne!(df, Some(expected_df(true)));
        assert_ne!(df, Some(expected_df(false)));
    }

    #[test]
    fn disabled_fingerprint_policy_requests_nothing() {
        let policy = outer_header_for_fingerprint(OsFingerprintProfile::Disabled);
        assert_eq!(policy.ttl, None);
        assert_eq!(policy.df, None);
    }

    #[test]
    fn ios_and_linux_personas_request_different_df() {
        // Spec sub-task: the requested TTL/DF policy must differ between an
        // iOS persona and a Linux persona (DF is the discriminator; iOS keeps
        // the Apple-stack default, Linux emits QUIC PMTUD DF).
        let ios = outer_header_for(OsProfile::IOS);
        let linux = outer_header_for(OsProfile::Linux);
        assert_eq!(ios.ttl, linux.ttl, "both are 64-hop OS families");
        assert_eq!(ios.df, Some(false), "iOS keeps the Apple UDP default");
        assert_eq!(linux.df, Some(true), "Linux persona follows QUIC PMTUD");
    }

    #[test]
    fn windows_persona_requests_128_ttl() {
        let win = outer_header_for(OsProfile::Windows);
        assert_eq!(win.ttl, Some(128));
        assert_eq!(win.df, Some(true));
    }
}
