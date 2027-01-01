//! Packets on their way from the TUN device into the tunnel, on every platform.
use crate::implementations::server::icmp;
use crate::interface::{TunInterface, TunPacket, TunReadContract, TunReadSource};
use crate::optimize::PooledBlock;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use tokio::sync::mpsc;

/// Packets that are taken from the device before the tunnel sends them together.
pub(super) const WAVE_PACKETS: usize = 32;
/// Waves between a reader thread and the event loop. A full queue leaves further packets in the device.
const WAITING_WAVES: usize = 4;

/// The error that tells the sender of an oversized packet the size that fits, or nothing for a packet that has no sender.
pub fn packet_too_big_response(packet: &[u8], tunnel_mtu: usize) -> Vec<u8> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) if packet.len() >= 20 => icmp::build_icmpv4_error(
            packet,
            Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
            icmp::icmp_type::DESTINATION_UNREACHABLE,
            icmp::icmp_code::FRAGMENTATION_NEEDED,
            u16::try_from(tunnel_mtu).ok(),
        ),
        Some(6) if packet.len() >= 40 => icmp::build_icmpv6_error(
            packet,
            Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap_or([0; 16])),
            icmp::icmpv6_type::PACKET_TOO_BIG,
            Some(u32::try_from(tunnel_mtu).unwrap_or(u32::MAX)),
        ),
        _ => Vec::new(),
    }
}

/// Where an event loop takes the packets of a TUN device from.
pub(super) enum TunUplink {
    /// The reactor watches the descriptor of the device: Linux and macOS.
    Descriptor(TunReadSource),
    /// A thread waits for devices without a descriptor: Wintun and external ones.
    Reader(PacketReader),
}

impl TunUplink {
    pub(super) fn new(tun: &Arc<TunInterface>) -> io::Result<Self> {
        if tun.read_contract() == TunReadContract::NonBlocking {
            if let Some(source) = tun.reactor_read_end() {
                return Ok(Self::Descriptor(source));
            }
        }
        PacketReader::new(Arc::clone(tun)).map(Self::Reader)
    }

    /// The next packet that is already there.
    pub(super) fn try_next(&mut self) -> io::Result<Option<TunPacket>> {
        match self {
            Self::Descriptor(source) => Self::packet(source.try_read_packet()),
            Self::Reader(reader) => reader.try_next(),
        }
    }

    /// The next packet that is there although [`Self::readable`] did not say so. Ask this after a while without news: a
    /// lost wakeup would otherwise hold back the last packets until another one arrives.
    pub(super) fn next_unannounced(&mut self) -> io::Result<Option<TunPacket>> {
        let Self::Descriptor(source) = self else { return Ok(None) };
        let packet = Self::packet(source.read_unannounced())?;
        if packet.is_some() {
            crate::telemetry::TUN_MISSED_WAKEUPS.inc();
        }
        Ok(packet)
    }

    fn packet(read: io::Result<(PooledBlock, usize)>) -> io::Result<Option<TunPacket>> {
        match read.and_then(|(block, len)| TunPacket::new(block, len)) {
            Ok(packet) => Ok(Some(packet)),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Returns when [`Self::try_next`] may have something to say.
    pub(super) async fn readable(&mut self) {
        match self {
            Self::Descriptor(source) => source.readable().await,
            Self::Reader(reader) => reader.readable().await,
        }
    }
}

type Wave = io::Result<Vec<TunPacket>>;

/// A thread that reads the device for an event loop.
pub(super) struct PacketReader {
    waves: mpsc::Receiver<Wave>,
    /// Taken from the queue while waiting, or read in part.
    next: Option<io::Error>,
    current: std::vec::IntoIter<TunPacket>,
    stop: Arc<AtomicBool>,
    /// Missing for a device whose `read` blocks. Its thread ends with the next packet or with the device.
    thread: Option<JoinHandle<()>>,
}

impl PacketReader {
    fn new(tun: Arc<TunInterface>) -> io::Result<Self> {
        let (sender, waves) = mpsc::channel(WAITING_WAVES);
        let stop = Arc::new(AtomicBool::new(false));
        let can_stop = tun.read_contract() == TunReadContract::NonBlocking;
        let thread = std::thread::Builder::new().name("qf-tun-reader".to_owned()).spawn({
            let stop = Arc::clone(&stop);
            move || read_device(&tun, &sender, &stop)
        })?;
        Ok(Self {
            waves,
            next: None,
            current: Vec::new().into_iter(),
            stop,
            thread: can_stop.then_some(thread),
        })
    }

    fn accept(&mut self, wave: Option<Wave>) {
        match wave {
            Some(Ok(packets)) => self.current = packets.into_iter(),
            Some(Err(error)) => self.next = Some(error),
            None => {
                self.next = Some(io::Error::new(io::ErrorKind::BrokenPipe, "the TUN reader ended"))
            }
        }
    }

    fn try_next(&mut self) -> io::Result<Option<TunPacket>> {
        if self.current.len() == 0 && self.next.is_none() {
            match self.waves.try_recv() {
                Ok(wave) => self.accept(Some(wave)),
                Err(mpsc::error::TryRecvError::Empty) => return Ok(None),
                Err(mpsc::error::TryRecvError::Disconnected) => self.accept(None),
            }
        }
        match self.current.next() {
            Some(packet) => Ok(Some(packet)),
            None => self.next.take().map_or(Ok(None), Err),
        }
    }

    async fn readable(&mut self) {
        if self.current.len() == 0 && self.next.is_none() {
            let wave = self.waves.recv().await;
            self.accept(wave);
        }
    }
}

impl Drop for PacketReader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // The thread may wait for room in the queue.
        self.waves.close();
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                log::error!("the TUN reader thread panicked");
            }
        }
    }
}

fn read_device(tun: &TunInterface, waves: &mpsc::Sender<Wave>, stop: &AtomicBool) {
    let may_block = tun.read_contract() == TunReadContract::Blocking;
    let mut wave = Vec::new();
    while !stop.load(Ordering::Acquire) {
        let failed = match tun.read_block().and_then(|(block, len)| TunPacket::new(block, len)) {
            Ok(packet) => {
                wave.push(packet);
                // Asking a blocking device for more would hold back what is there.
                if !may_block && wave.len() < WAVE_PACKETS {
                    continue;
                }
                None
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if wave.is_empty() {
                    match tun.wait_for_readable(stop) {
                        Ok(true) => continue,
                        Ok(false) => return,
                        Err(error) => Some(error),
                    }
                } else {
                    None
                }
            }
            Err(error) => Some(error),
        };
        if !wave.is_empty() && waves.blocking_send(Ok(std::mem::take(&mut wave))).is_err() {
            return;
        }
        if let Some(error) = failed {
            // Nobody listens any more when this fails.
            let _ = waves.blocking_send(Err(error));
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interface::TunDevice;
    use crate::optimize::MemoryPool;
    use parking_lot::{Condvar, Mutex};
    use std::collections::VecDeque;
    use std::time::Duration;

    /// A device without a descriptor, like Wintun: `read` never waits, `wait_readable` does.
    #[derive(Default)]
    struct Ring {
        packets: Mutex<VecDeque<Vec<u8>>>,
        filled: Condvar,
        is_broken: AtomicBool,
        waits: std::sync::atomic::AtomicUsize,
    }

    struct RingDevice(Arc<Ring>);

    impl TunDevice for RingDevice {
        fn name(&self) -> &str {
            "ring"
        }
        fn mtu(&self) -> u16 {
            1280
        }
        fn read_contract(&self) -> TunReadContract {
            TunReadContract::NonBlocking
        }
        fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.0.is_broken.load(Ordering::Acquire) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let packet = self.0.packets.lock().pop_front().ok_or(io::ErrorKind::WouldBlock)?;
            buffer[..packet.len()].copy_from_slice(&packet);
            Ok(packet.len())
        }
        fn write(&self, packet: &[u8]) -> io::Result<usize> {
            Ok(packet.len())
        }
        fn wait_readable(&self, shutdown: &AtomicBool) -> io::Result<bool> {
            self.0.waits.fetch_add(1, Ordering::Relaxed);
            let mut packets = self.0.packets.lock();
            loop {
                if shutdown.load(Ordering::Acquire) {
                    return Ok(false);
                }
                if !packets.is_empty() || self.0.is_broken.load(Ordering::Acquire) {
                    return Ok(true);
                }
                self.0.filled.wait_for(&mut packets, Duration::from_millis(20));
            }
        }
    }

    impl Ring {
        fn put(&self, count: usize, first: usize) {
            let mut packets = self.packets.lock();
            packets.extend((first..first + count).map(|index| vec![0x45, (index % 251) as u8]));
            self.filled.notify_all();
        }
    }

    fn device() -> (Arc<Ring>, Arc<TunInterface>) {
        let ring = Arc::new(Ring::default());
        let tun = TunInterface::from_device_for_test(
            Box::new(RingDevice(Arc::clone(&ring))),
            Arc::new(MemoryPool::new(64, 2048)),
            false,
        );
        (ring, Arc::new(tun))
    }

    async fn take(uplink: &mut TunUplink, count: usize) -> Vec<u8> {
        let mut seen = Vec::new();
        while seen.len() < count {
            match uplink.try_next().expect("no fault") {
                Some(packet) => seen.push(packet.as_slice()[1]),
                None => tokio::time::timeout(Duration::from_secs(5), uplink.readable())
                    .await
                    .expect("a wakeup"),
            }
        }
        seen
    }

    #[tokio::test]
    async fn a_device_without_descriptor_delivers_everything_in_order_and_wakes_only_for_packets() {
        let (ring, tun) = device();
        let mut uplink = TunUplink::new(&tun).expect("uplink");
        assert!(matches!(uplink, TunUplink::Reader(_)));
        assert!(uplink.try_next().expect("no fault").is_none());
        let quiet = tokio::time::timeout(Duration::from_millis(100), uplink.readable()).await;
        assert!(quiet.is_err(), "nothing arrived, so nothing may wake the loop");
        // More than the queue between thread and loop holds.
        let count = WAVE_PACKETS * (WAITING_WAVES + 3);
        ring.put(count, 0);
        let expected: Vec<u8> = (0..count).map(|index| (index % 251) as u8).collect();
        assert_eq!(take(&mut uplink, count).await, expected);
        ring.put(1, 7);
        assert_eq!(take(&mut uplink, 1).await, [7]);
        assert!(ring.waits.load(Ordering::Relaxed) < 20, "the thread sleeps instead of asking");
    }

    #[tokio::test]
    async fn a_reader_ends_with_its_loop_and_leaves_the_device_to_the_next_one() {
        let (ring, tun) = device();
        // The first one is full and blocked when its loop ends.
        let first = TunUplink::new(&tun).expect("uplink");
        ring.put(WAVE_PACKETS * (WAITING_WAVES + 3), 0);
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(first);
        assert_eq!(Arc::strong_count(&tun), 1, "the thread released the device");
        ring.packets.lock().clear();
        ring.put(3, 100);
        let mut second = TunUplink::new(&tun).expect("uplink");
        assert_eq!(take(&mut second, 3).await, [100, 101, 102]);
    }

    #[tokio::test]
    async fn a_fault_of_the_device_arrives_after_its_last_packets() {
        let (ring, tun) = device();
        let mut uplink = TunUplink::new(&tun).expect("uplink");
        ring.put(2, 0);
        assert_eq!(take(&mut uplink, 2).await, [0, 1]);
        ring.is_broken.store(true, Ordering::Release);
        ring.filled.notify_all();
        for _ in 0..2 {
            // The second time the end of the thread wakes the loop.
            tokio::time::timeout(Duration::from_secs(5), uplink.readable())
                .await
                .expect("a wakeup");
            let error = uplink.try_next().err().map(|error| error.kind());
            assert_eq!(error, Some(io::ErrorKind::BrokenPipe));
        }
    }

    /// A device with a descriptor, as Linux and macOS have it.
    #[cfg(unix)]
    struct SocketDevice(std::os::unix::net::UnixDatagram);

    #[cfg(unix)]
    impl TunDevice for SocketDevice {
        fn name(&self) -> &str {
            "socket"
        }
        fn mtu(&self) -> u16 {
            1280
        }
        fn read_contract(&self) -> TunReadContract {
            TunReadContract::NonBlocking
        }
        fn read(&self, buffer: &mut [u8]) -> io::Result<usize> {
            self.0.recv(buffer)
        }
        fn write(&self, packet: &[u8]) -> io::Result<usize> {
            self.0.send(packet)
        }
        fn raw_fd(&self) -> Option<std::os::fd::RawFd> {
            Some(std::os::fd::AsRawFd::as_raw_fd(&self.0))
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_device_with_a_descriptor_needs_no_thread() {
        let (host, inside) = std::os::unix::net::UnixDatagram::pair().expect("pair");
        inside.set_nonblocking(true).expect("nonblocking");
        let pool = Arc::new(MemoryPool::new(64, 2048));
        let tun = TunInterface::from_device_for_test(Box::new(SocketDevice(inside)), pool, false);
        let tun = Arc::new(tun);
        for _ in 0..2 {
            // The second round is a reconnect that keeps the device.
            let mut uplink = TunUplink::new(&tun).expect("uplink");
            assert!(matches!(uplink, TunUplink::Descriptor(_)));
            assert!(uplink.try_next().expect("no fault").is_none());
            let quiet = tokio::time::timeout(Duration::from_millis(50), uplink.readable()).await;
            assert!(quiet.is_err(), "nothing arrived, so nothing may wake the loop");
            for index in 0..5 {
                host.send(&[0x45, index]).expect("packet");
            }
            assert_eq!(take(&mut uplink, 5).await, [0, 1, 2, 3, 4]);
        }
    }

    #[test]
    fn only_packets_with_a_sender_get_an_answer() {
        assert!(packet_too_big_response(&[], 1280).is_empty());
        assert!(packet_too_big_response(&[0x45; 10], 1280).is_empty());
        assert!(packet_too_big_response(&[0x15; 1500], 1280).is_empty());
        let mut packet = vec![0u8; 1400];
        packet[0] = 0x60;
        packet[6] = 17;
        packet[8..24].copy_from_slice(&[0x20; 16]);
        packet[24..40].copy_from_slice(&[0x30; 16]);
        let answer = packet_too_big_response(&packet, 1280);
        assert_eq!((answer[0] >> 4, answer[6], answer[40]), (6, 58, 2));
        assert_eq!(answer[44..48], 1280_u32.to_be_bytes());
        assert_eq!(answer[24..40], packet[8..24], "it goes back to the sender");
    }
}
