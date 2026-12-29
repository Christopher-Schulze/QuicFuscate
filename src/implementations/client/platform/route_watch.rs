//! Event-driven notification about changes of the host routing table.

use std::io;
use std::thread::JoinHandle;
use std::time::Duration;

/// Network changes arrive as bursts of single route messages. One callback per
/// settled burst also bounds the work on hosts with a busy routing table.
const SETTLE_TIME: Duration = Duration::from_millis(500);

/// Runs a callback after every route change until it is dropped.
pub struct RouteWatch {
    source: Option<platform::Source>,
    thread: Option<JoinHandle<()>>,
}

impl RouteWatch {
    /// Subscribe to the routing table and start the callback thread.
    pub fn start(on_change: impl Fn() + Send + 'static) -> io::Result<Self> {
        let (source, events) = platform::subscribe()?;
        let thread =
            std::thread::Builder::new().name("qf-route-watch".to_string()).spawn(move || {
                while events.wait() {
                    on_change()
                }
            })?;
        Ok(Self { source: Some(source), thread: Some(thread) })
    }
}

impl Drop for RouteWatch {
    fn drop(&mut self) {
        // Closing the source ends `wait`, so the join cannot block for longer
        // than one running callback.
        self.source.take();
        if self.thread.take().is_some_and(|thread| thread.join().is_err()) {
            log::error!("route watch thread panicked");
        }
    }
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;

    /// Dropping the stream wakes and ends the watcher.
    pub type Source = UnixStream;

    pub struct Events {
        routes: std::fs::File,
        stopped: UnixStream,
    }

    #[cfg(target_os = "linux")]
    fn open_route_socket() -> io::Result<OwnedFd> {
        // SAFETY: plain socket(2) call; the result is checked before use.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor that nothing else owns.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: all-zero is a valid `sockaddr_nl`.
        let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        address.nl_groups = (libc::RTMGRP_IPV4_ROUTE | libc::RTMGRP_IPV6_ROUTE) as u32;
        // SAFETY: the pointer and length describe `address`, which outlives the call.
        let result = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&raw const address).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if result == 0 {
            Ok(socket)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn open_route_socket() -> io::Result<OwnedFd> {
        // SAFETY: plain socket(2) call; the result is checked before use.
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor that nothing else owns.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: fcntl(2) on an owned, open descriptor.
        let configured = unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) >= 0
                && libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) >= 0
        };
        if configured {
            Ok(socket)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn subscribe() -> io::Result<(Source, Events)> {
        let routes = std::fs::File::from(open_route_socket()?);
        let (source, stopped) = UnixStream::pair()?;
        Ok((source, Events { routes, stopped }))
    }

    impl Events {
        /// Block until a settled route change; `false` once the watch ended.
        pub fn wait(&self) -> bool {
            loop {
                match self.poll(true, -1) {
                    Ok(true) => return false,
                    Ok(false) => {}
                    Err(error) => return end(&error),
                }
                match self.drain() {
                    Ok(true) => break,
                    Ok(false) => {}
                    Err(error) => return end(&error),
                }
            }
            match self.poll(false, SETTLE_TIME.as_millis() as i32) {
                Ok(true) => false,
                Ok(false) => self.drain().map_or_else(|error| end(&error), |_| true),
                Err(error) => end(&error),
            }
        }

        /// Wait for a route message (optional) or the end of the watch.
        /// Returns whether the watch ended.
        fn poll(&self, routes: bool, timeout_ms: i32) -> io::Result<bool> {
            let mut descriptors = [
                libc::pollfd { fd: self.stopped.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: self.routes.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            ];
            let count = if routes { 2 } else { 1 };
            loop {
                // SAFETY: `count` never exceeds the length of `descriptors`.
                let result = unsafe { libc::poll(descriptors.as_mut_ptr(), count, timeout_ms) };
                if result >= 0 {
                    return Ok(descriptors[0].revents != 0);
                }
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }

        /// Read everything pending; `true` if any message is a real change.
        fn drain(&self) -> io::Result<bool> {
            let mut buffer = [0u8; 8192];
            let mut changed = false;
            loop {
                match (&self.routes).read(&mut buffer) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(length) => changed |= is_route_change(&buffer[..length]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(changed),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    // The kernel dropped messages, so anything may have changed.
                    Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => changed = true,
                    Err(error) => return Err(error),
                }
            }
        }
    }

    fn end(error: &io::Error) -> bool {
        log::error!("route watch stopped: {error}");
        false
    }

    /// The subscribed netlink groups carry nothing but route changes.
    #[cfg(target_os = "linux")]
    fn is_route_change(_message: &[u8]) -> bool {
        true
    }

    /// Routing sockets also echo lookups, refused changes and per-neighbor
    /// cache entries. Reacting to those would answer our own commands forever.
    #[cfg(not(target_os = "linux"))]
    fn is_route_change(message: &[u8]) -> bool {
        const RTM_ADD: u8 = 1;
        const RTM_CHANGE: u8 = 3;
        const RTM_NEWADDR: u8 = 12;
        const RTM_IFINFO: u8 = 14;
        const RTF_LLINFO: i32 = 0x400;
        const RTF_WASCLONED: i32 = 0x2_0000;
        let field = |offset: usize| {
            message
                .get(offset..offset + 4)
                .and_then(|bytes| bytes.try_into().ok())
                .map(i32::from_ne_bytes)
        };
        match message.get(3) {
            Some(RTM_ADD..=RTM_CHANGE) => {
                let (Some(flags), Some(errno)) = (field(8), field(24)) else { return false };
                errno == 0 && flags & (RTF_LLINFO | RTF_WASCLONED) == 0
            }
            Some(RTM_NEWADDR..=RTM_IFINFO) => true,
            _ => false,
        }
    }

    #[cfg(all(test, target_os = "macos"))]
    mod tests {
        use super::*;

        #[test]
        fn only_successful_changes_of_real_routes_count() {
            assert_eq!(std::mem::offset_of!(libc::rt_msghdr, rtm_type), 3);
            assert_eq!(std::mem::offset_of!(libc::rt_msghdr, rtm_flags), 8);
            assert_eq!(std::mem::offset_of!(libc::rt_msghdr, rtm_errno), 24);
            let message = |kind: u8, flags: i32, errno: i32| {
                let mut bytes = [0u8; 92];
                bytes[3] = kind;
                bytes[8..12].copy_from_slice(&flags.to_ne_bytes());
                bytes[24..28].copy_from_slice(&errno.to_ne_bytes());
                bytes
            };
            assert!(is_route_change(&message(libc::RTM_ADD as u8, libc::RTF_UP, 0)));
            assert!(is_route_change(&message(libc::RTM_DELETE as u8, libc::RTF_GATEWAY, 0)));
            assert!(is_route_change(&message(libc::RTM_IFINFO as u8, 0, 0)));
            assert!(!is_route_change(&message(libc::RTM_GET as u8, libc::RTF_UP, 0)));
            assert!(!is_route_change(&message(libc::RTM_ADD as u8, 0, libc::EEXIST)));
            assert!(!is_route_change(&message(libc::RTM_ADD as u8, libc::RTF_LLINFO, 0)));
            assert!(!is_route_change(&message(libc::RTM_ADD as u8, libc::RTF_WASCLONED, 0)));
            assert!(!is_route_change(&[0, 0, 0, 1]));
        }
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, NotifyRouteChange2, MIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    /// Kernel subscription; dropping it ends the watcher.
    pub struct Source {
        handle: HANDLE,
        /// Sends `true` for a change and `false` to end the watch.
        sender: *mut Sender<bool>,
    }

    // SAFETY: the handle and the boxed sender are used only by the owner and by
    // the kernel callback, which only sends through the thread-safe sender.
    unsafe impl Send for Source {}

    pub struct Events {
        changes: Receiver<bool>,
    }

    unsafe extern "system" fn notify(
        context: *const c_void,
        _row: *const MIB_IPFORWARD_ROW2,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: `context` is the sender boxed in `subscribe`. It stays alive
        // until `CancelMibChangeNotify2` has waited for running callbacks.
        let _ = unsafe { &*context.cast::<Sender<bool>>() }.send(true);
    }

    pub fn subscribe() -> io::Result<(Source, Events)> {
        let (sender, changes) = mpsc::channel();
        let mut source =
            Source { handle: std::ptr::null_mut(), sender: Box::into_raw(Box::new(sender)) };
        // SAFETY: the context outlives the subscription, see `Drop`.
        let status = unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(notify),
                source.sender.cast_const().cast(),
                0,
                &mut source.handle,
            )
        };
        if status == ERROR_SUCCESS {
            Ok((source, Events { changes }))
        } else {
            source.handle = std::ptr::null_mut();
            Err(io::Error::from_raw_os_error(status as i32))
        }
    }

    impl Drop for Source {
        fn drop(&mut self) {
            // SAFETY: the sender stays allocated until the end of this function.
            let _ = unsafe { &*self.sender }.send(false);
            if !self.handle.is_null() {
                // SAFETY: the handle comes from a successful subscription. The
                // call returns only after running callbacks finished.
                let status = unsafe { CancelMibChangeNotify2(self.handle) };
                if status != ERROR_SUCCESS {
                    // The callback may still run: leak the sender instead of
                    // freeing memory it uses.
                    log::error!("cancel route notifications failed: {status}");
                    return;
                }
            }
            // SAFETY: allocated by `Box::into_raw`; no callback can run any more.
            drop(unsafe { Box::from_raw(self.sender) });
        }
    }

    impl Events {
        /// Block until a settled route change; `false` once the watch ended.
        pub fn wait(&self) -> bool {
            if !self.changes.recv().unwrap_or(false) {
                return false;
            }
            let settled = std::time::Instant::now() + SETTLE_TIME;
            loop {
                let remaining = settled.saturating_duration_since(std::time::Instant::now());
                match self.changes.recv_timeout(remaining) {
                    Ok(true) if !remaining.is_zero() => {}
                    Ok(true) | Err(RecvTimeoutError::Timeout) => return true,
                    Ok(false) | Err(RecvTimeoutError::Disconnected) => return false,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropping_an_idle_watch_ends_its_thread() {
        let watch = RouteWatch::start(|| {}).expect("subscribe to route changes");
        let started = std::time::Instant::now();
        drop(watch);
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
