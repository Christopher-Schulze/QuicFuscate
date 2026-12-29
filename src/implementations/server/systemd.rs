//! Status messages to systemd.

/// Systemd notify interface.
#[cfg(unix)]
pub mod notify {
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    /// Notify systemd that service is ready.
    pub fn ready() -> std::io::Result<()> {
        send_state("READY=1")
    }

    /// Notify systemd of status.
    pub fn status(msg: &str) -> std::io::Result<()> {
        send_state(&format!("STATUS={}", msg))
    }

    /// Send watchdog ping.
    pub fn watchdog() -> std::io::Result<()> {
        send_state("WATCHDOG=1")
    }

    /// Notify systemd of stopping.
    pub fn stopping() -> std::io::Result<()> {
        send_state("STOPPING=1")
    }

    /// Notify systemd of reload complete.
    pub fn reloading() -> std::io::Result<()> {
        send_state("RELOADING=1")
    }

    /// Return half of systemd's watchdog interval so heartbeats arrive with margin.
    pub fn watchdog_interval() -> Option<Duration> {
        let watchdog_usec = std::env::var("WATCHDOG_USEC").ok()?.parse::<u64>().ok()?;
        if watchdog_usec == 0 {
            return None;
        }
        if let Ok(expected_pid) = std::env::var("WATCHDOG_PID") {
            if expected_pid.parse::<u32>().ok()? != std::process::id() {
                return None;
            }
        }
        Some(Duration::from_micros((watchdog_usec / 2).max(1)))
    }

    fn send_state(state: &str) -> std::io::Result<()> {
        let socket_path = match std::env::var("NOTIFY_SOCKET") {
            Ok(path) => path,
            Err(_) => return Ok(()), // Not running under systemd
        };

        let socket = UnixDatagram::unbound()?;

        if socket_path.starts_with('@') {
            #[cfg(target_os = "linux")]
            {
                use std::os::linux::net::SocketAddrExt;
                let abstract_name = socket_path.strip_prefix('@').unwrap_or_default();
                let address = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name)?;
                socket.send_to_addr(state.as_bytes(), &address)?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "abstract Unix sockets are unsupported on this platform",
                ));
            }
        } else {
            socket.send_to(state.as_bytes(), socket_path)?;
        }
        Ok(())
    }
}
