//! Passes senders that name no QKey to the cover host.
//!
//! A scanner that sends a QUIC packet to this server gets the genuine answer of the
//! cover host, from this address. Without a cover target the server stays silent.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Senders relayed at the same time. Each one needs a socket.
const MAX_SESSIONS: usize = 512;
/// Packets of one sender that may wait for the cover host.
const QUEUED_PACKETS: usize = 32;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// No QUIC server sends larger datagrams to a client that did not ask for them.
const MAX_DATAGRAM: usize = 4096;

/// Running relays by sender. A relay ends when it is idle or when this is dropped.
#[derive(Default)]
pub(super) struct ProbeRelay {
    sessions: parking_lot::Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>,
}

impl ProbeRelay {
    /// Send `packet` to the cover host on behalf of `source`. Answers go from
    /// `socket` back to `source`. Beyond a limit the packet is dropped.
    pub(super) fn forward(
        &self,
        socket: &Arc<UdpSocket>,
        cover: &str,
        source: SocketAddr,
        packet: &[u8],
    ) {
        let mut sessions = self.sessions.lock();
        let packet = match sessions.get(&source).map(|queue| queue.try_send(packet.to_vec())) {
            Some(Ok(()) | Err(mpsc::error::TrySendError::Full(_))) => return,
            Some(Err(mpsc::error::TrySendError::Closed(packet))) => packet,
            None => packet.to_vec(),
        };
        if sessions.len() >= MAX_SESSIONS {
            sessions.retain(|_, queue| !queue.is_closed());
            if sessions.len() >= MAX_SESSIONS {
                return;
            }
        }
        let (queue, packets) = mpsc::channel(QUEUED_PACKETS);
        let _ = queue.try_send(packet);
        sessions.insert(source, queue);
        drop(sessions);
        crate::telemetry::PROBE_RELAY_SESSIONS.inc();

        let (socket, cover) = (Arc::clone(socket), cover.to_string());
        tokio::spawn(async move {
            if let Err(error) = relay(&socket, &cover, source, packets).await {
                log::debug!("relay to cover host {cover} ended: {error}");
            }
        });
    }
}

async fn relay(
    socket: &UdpSocket,
    cover: &str,
    source: SocketAddr,
    mut packets: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    let cover = tokio::net::lookup_host(cover)
        .await?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address"))?;
    let any: SocketAddr = match cover {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let upstream = UdpSocket::bind(any).await?;
    upstream.connect(cover).await?;
    let mut answer = vec![0u8; MAX_DATAGRAM];
    loop {
        tokio::select! {
            packet = packets.recv() => match packet {
                Some(packet) => { upstream.send(&packet).await?; }
                None => return Ok(()),
            },
            received = upstream.recv(&mut answer) => {
                let length = received?;
                socket.send_to(&answer[..length], source).await?;
            }
            () = tokio::time::sleep(IDLE_TIMEOUT) => return Ok(()),
        }
    }
}

/// The host that answers for this server: the first cover target that the operator
/// wrote. The built-in targets of a mode are not used, their owners did not agree.
pub(super) fn cover_host(settings: &qf_engine_types::StealthSettings) -> Option<String> {
    let target = settings.stealth.written_cover_targets()?.into_iter().next()?;
    let has_port = target.rsplit_once(':').is_some_and(|(host, port)| {
        port.parse::<u16>().is_ok() && (!host.contains(':') || host.ends_with(']'))
    });
    Some(if has_port { target } else { format!("{target}:443") })
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn local_socket() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").await.expect("socket")
    }

    async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut buffer = [0u8; 2048];
        let received = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buffer));
        let (length, from) = received.await.expect("an answer").expect("receive");
        (buffer[..length].to_vec(), from)
    }

    /// Two scanners at the same time each get their own answer, from the server.
    #[tokio::test]
    async fn every_sender_gets_the_answer_of_the_cover_host_from_this_server() {
        let cover = local_socket().await;
        let cover_name = cover.local_addr().unwrap().to_string();
        let server = Arc::new(local_socket().await);
        let scanners = [local_socket().await, local_socket().await];
        let relay = ProbeRelay::default();

        for round in 0..2 {
            for (index, scanner) in scanners.iter().enumerate() {
                let probe = format!("probe {index} {round}");
                let source = scanner.local_addr().unwrap();
                relay.forward(&server, &cover_name, source, probe.as_bytes());
                let (seen, relay_address) = receive(&cover).await;
                assert_eq!(seen, probe.as_bytes(), "the packet must arrive unchanged");
                cover
                    .send_to(format!("answer {index} {round}").as_bytes(), relay_address)
                    .await
                    .unwrap();
            }
            for (index, scanner) in scanners.iter().enumerate() {
                let (answer, from) = receive(scanner).await;
                assert_eq!(answer, format!("answer {index} {round}").as_bytes());
                assert_eq!(from, server.local_addr().unwrap());
            }
        }
        assert_eq!(relay.sessions.lock().len(), 2, "one session per scanner");
    }

    #[tokio::test]
    async fn the_number_of_relays_is_limited_and_ended_ones_make_room() {
        let server = Arc::new(local_socket().await);
        let relay = ProbeRelay::default();
        let source = |port: usize| SocketAddr::from(([192, 0, 2, 1], port as u16));
        let mut ends = Vec::new();
        for port in 1..=MAX_SESSIONS {
            let (queue, end) = mpsc::channel(1);
            relay.sessions.lock().insert(source(port), queue);
            ends.push(end);
        }
        relay.forward(&server, "127.0.0.1:9", source(MAX_SESSIONS + 1), b"probe");
        assert!(!relay.sessions.lock().contains_key(&source(MAX_SESSIONS + 1)));

        ends.pop();
        relay.forward(&server, "127.0.0.1:9", source(MAX_SESSIONS + 1), b"probe");
        assert!(relay.sessions.lock().contains_key(&source(MAX_SESSIONS + 1)));
        assert_eq!(relay.sessions.lock().len(), MAX_SESSIONS);
    }

    #[test]
    fn only_a_written_target_is_a_cover_host() {
        use qf_engine_types::{StealthMode, StealthSettings};
        let mut settings = StealthSettings::for_mode(StealthMode::StealthMax);
        assert_eq!(cover_host(&settings), None, "a built-in list is no permission");
        for (written, host) in [
            ("cover.example", "cover.example:443"),
            ("cover.example:8443", "cover.example:8443"),
            ("[2001:db8::1]", "[2001:db8::1]:443"),
            ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ] {
            settings.stealth.reality_cover_targets = Some(vec![written.into(), "other".into()]);
            assert_eq!(cover_host(&settings).as_deref(), Some(host));
        }
        settings.stealth.reality_cover_targets = Some(Vec::new());
        assert_eq!(cover_host(&settings), None);
    }
}
