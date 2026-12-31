use super::super::webtransport::*;
use super::*;
use crate::transport::connection::{bench_paired_1rtt_connections, BenchConnectionPair};
use crate::transport::h3::{
    WebTransportClosure, WebTransportConfig, WebTransportRequirement, WebTransportService,
    WebTransportState, WebTransportSupport,
};
use crate::transport::Connection as Transport;

fn service() -> WebTransportService {
    WebTransportService {
        authority: "vpn.example.com".into(),
        path: "/assets/wt/session".into(),
        origins: vec!["https://vpn.example.com".into(), "https://app.example.com".into()],
        allow_without_origin: false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Client,
    Server,
}

/// Two HTTP/3 endpoints that exchange real encrypted packets.
struct Pair {
    client: Transport,
    server: Transport,
    recv_info: crate::transport::RecvInfo,
    client_h3: Connection,
    server_h3: Connection,
}

impl Pair {
    /// Connect both endpoints and exchange their settings.
    fn new(client_offers: bool, server_offers: bool) -> Self {
        let BenchConnectionPair { mut client, mut server, recv_info } =
            bench_paired_1rtt_connections();
        client.allow_reliable_reset_for_test();
        server.allow_reliable_reset_for_test();
        let config = must_succeed(Config::new());
        let mut offer = config.clone();
        offer.set_webtransport(Some(WebTransportConfig { services: vec![service()] }));
        let endpoint = |transport: &mut Transport, offers: bool| {
            must_succeed(if offers {
                {
                    transport.enable_datagrams(4, 4);
                    Connection::with_transport(transport, &offer)
                }
            } else {
                Connection::with_transport(transport, &config)
            })
        };
        let client_h3 = endpoint(&mut client, client_offers);
        let server_h3 = endpoint(&mut server, server_offers);
        let mut pair = Self { client, server, recv_info, client_h3, server_h3 };
        assert!(pair.exchange().is_empty(), "settings publish no event");
        assert!(pair.client_h3.peer_settings.is_some());
        assert!(pair.server_h3.peer_settings.is_some());
        pair
    }

    fn with_session() -> (Self, u64) {
        let mut pair = Self::new(true, true);
        assert!(pair.client_h3.peer_supports_webtransport());
        assert!(pair.server_h3.peer_supports_webtransport());
        let session_id = pair.request_session();
        pair.accept_session(session_id);
        (pair, session_id)
    }

    fn request_session(&mut self) -> u64 {
        let session_id = must_succeed(self.client_h3.open_webtransport_session(
            &mut self.client,
            "vpn.example.com",
            "/assets/wt/session",
            Some("https://vpn.example.com"),
        ));
        let events = self.exchange();
        assert!(
            matches!(
                events.as_slice(),
                [(Side::Server, stream_id, Event::Headers { list, .. })]
                    if *stream_id == session_id
                        && list.iter().any(|header| header.name() == b":protocol"
                            && header.value() == b"webtransport-h3")
            ),
            "the CONNECT request must reach the server: {events:?}"
        );
        assert!(self.server_h3.webtransport_session_pending(session_id));
        assert!(self.client_h3.webtransport_session_pending(session_id));
        session_id
    }

    fn accept_session_quietly(&mut self, session_id: u64) {
        must_succeed(self.server_h3.accept_webtransport_session(&mut self.server, session_id));
    }

    fn accept_session(&mut self, session_id: u64) {
        must_succeed(self.server_h3.accept_webtransport_session(&mut self.server, session_id));
        let events = self.exchange();
        assert!(
            events.iter().any(|(side, stream_id, event)| *side == Side::Client
                && *stream_id == session_id
                && matches!(event, Event::Headers { list, .. }
                    if list.iter().any(|header| header.name() == b":status"
                        && header.value() == b"200"))),
            "the response must reach the client: {events:?}"
        );
        assert!(self.client_h3.webtransport_session_established(session_id));
        assert!(self.server_h3.webtransport_session_established(session_id));
    }

    fn send(&mut self, side: Side, session_id: u64, kind: StreamKind, data: &[u8]) -> u64 {
        let (h3, transport) = match side {
            Side::Client => (&mut self.client_h3, &mut self.client),
            Side::Server => (&mut self.server_h3, &mut self.server),
        };
        must_succeed(h3.send_webtransport_stream(transport, session_id, kind, data, true))
    }

    fn write(&mut self, side: Side, stream_id: u64, data: &[u8], fin: bool) -> Result<(), Error> {
        let (h3, transport) = match side {
            Side::Client => (&mut self.client_h3, &mut self.client),
            Side::Server => (&mut self.server_h3, &mut self.server),
        };
        h3.write_webtransport_stream(transport, stream_id, data, fin)
    }

    fn reset(&mut self, side: Side, stream_id: u64, code: u32) -> Result<(), Error> {
        let (h3, transport) = match side {
            Side::Client => (&mut self.client_h3, &mut self.client),
            Side::Server => (&mut self.server_h3, &mut self.server),
        };
        h3.reset_webtransport_stream(transport, stream_id, code)
    }

    fn lose_packets(&mut self, from: Side, count: usize) {
        let sender = match from {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        };
        let mut packet = [0u8; 2048];
        for _ in 0..count {
            let _ = sender.send(&mut packet);
        }
    }

    fn run_recovery_timer(&mut self, side: Side) {
        let transport = match side {
            Side::Client => &mut self.client,
            Side::Server => &mut self.server,
        };
        if let Some(deadline) = transport.recovery_deadline() {
            std::thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()));
            transport.on_recovery_timeout(std::time::Instant::now());
        }
    }

    fn move_one_packet(&mut self, from: Side) {
        let back = crate::transport::RecvInfo {
            from: self.recv_info.to,
            to: self.recv_info.from,
            ecn: None,
        };
        let (sender, receiver, info) = match from {
            Side::Client => (&mut self.client, &mut self.server, &self.recv_info),
            Side::Server => (&mut self.server, &mut self.client, &back),
        };
        let mut packet = [0u8; 2048];
        match sender.send(&mut packet) {
            Ok((length, _)) => drop(must_succeed(receiver.recv(&mut packet[..length], info))),
            // The congestion window waits for acknowledgements.
            Err(_) => drop(self.exchange()),
        }
    }

    fn h3(&self, side: Side) -> &Connection {
        match side {
            Side::Client => &self.client_h3,
            Side::Server => &self.server_h3,
        }
    }

    /// Send raw bytes on a client stream, below HTTP/3.
    fn send_raw(&mut self, stream_id: u64, parts: &[&[u8]], fin: bool) {
        must_succeed(self.client.stream_send(stream_id, &parts.concat(), fin));
    }

    fn body(&mut self, side: Side, stream_id: u64) -> Vec<u8> {
        let (h3, transport) = match side {
            Side::Client => (&mut self.client_h3, &mut self.client),
            Side::Server => (&mut self.server_h3, &mut self.server),
        };
        let mut body = [0u8; 64];
        let read = must_succeed(h3.recv_body(transport, stream_id, &mut body));
        body[..read].to_vec()
    }

    fn try_exchange(&mut self) -> Result<Vec<(Side, u64, Event)>, Error> {
        let mut events = Vec::new();
        let mut packet = [0u8; 2048];
        for _ in 0..16 {
            let progress = pump_paired_1rtt_once(
                &mut self.client,
                &mut self.server,
                &self.recv_info,
                &mut packet,
            );
            for (side, h3, transport) in [
                (Side::Client, &mut self.client_h3, &mut self.client),
                (Side::Server, &mut self.server_h3, &mut self.server),
            ] {
                loop {
                    match h3.poll(transport) {
                        Ok(Some((stream_id, event))) => events.push((side, stream_id, event)),
                        Ok(None) | Err(Error::Done) => break,
                        Err(error) => return Err(error),
                    }
                }
            }
            if !progress {
                break;
            }
        }
        Ok(events)
    }

    fn exchange(&mut self) -> Vec<(Side, u64, Event)> {
        must_succeed(self.try_exchange())
    }
}

fn varints(values: &[u64]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for value in values {
        Connection::encode_varint(*value, &mut encoded);
    }
    encoded
}

fn reset_with(events: &[(Side, u64, Event)], side: Side, stream_id: u64, code: u64) -> bool {
    events.iter().any(|(at, id, event)| {
        *at == side && *id == stream_id && matches!(event, Event::Reset(got) if *got == code)
    })
}

fn has_data(events: &[(Side, u64, Event)], side: Side, stream_id: u64) -> bool {
    events
        .iter()
        .any(|(at, id, event)| *at == side && *id == stream_id && matches!(event, Event::Data))
}

#[test]
fn settings_parse_current_webtransport_draft_contract() {
    let payload = varints(&[
        SETTINGS_ENABLE_CONNECT_PROTOCOL,
        1,
        SETTINGS_H3_DATAGRAM,
        1,
        SETTINGS_WT_ENABLED,
        1,
        SETTINGS_WT_INITIAL_MAX_STREAMS_UNI,
        LOCAL_CREDIT.unidirectional_streams,
        SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI,
        LOCAL_CREDIT.bidirectional_streams,
        SETTINGS_WT_INITIAL_MAX_DATA,
        LOCAL_CREDIT.data_bytes,
    ]);
    must_succeed(Connection::parse_settings_payload(&payload));
    let peer = must_succeed(Connection::parse_webtransport_settings(&payload));
    assert!(peer.connect_protocol);
    assert!(peer.h3_datagram);
    assert!(peer.enabled);
    assert_eq!(peer.credit, LOCAL_CREDIT);

    for invalid in [
        [SETTINGS_WT_ENABLED, 2],
        [SETTINGS_WT_INITIAL_MAX_STREAMS_UNI, (1 << 60) + 1],
        [SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI, (1 << 60) + 1],
    ] {
        assert!(matches!(
            Connection::parse_webtransport_settings(&varints(&invalid)),
            Err(Error::SettingsError)
        ));
    }
}

#[test]
fn every_missing_capability_of_the_peer_prevents_a_session() {
    let complete = [
        [SETTINGS_ENABLE_CONNECT_PROTOCOL, 1],
        [SETTINGS_H3_DATAGRAM, 1],
        [SETTINGS_WT_ENABLED, 1],
        [SETTINGS_WT_INITIAL_MAX_STREAMS_UNI, 1],
        [SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI, 1],
        [SETTINGS_WT_INITIAL_MAX_DATA, 1],
    ];
    let mut pair = Pair::new(true, true);
    let mut supports = |settings: &[[u64; 2]]| {
        let payload = varints(&settings.concat());
        [&mut pair.client_h3, &mut pair.server_h3].map(|h3| {
            for (reset, datagram) in [(false, true), (true, false)] {
                must_succeed(h3.record_webtransport_settings(&payload, reset, datagram));
                assert!(!h3.peer_supports_webtransport(), "a transport parameter is missing");
            }
            must_succeed(h3.record_webtransport_settings(&payload, true, true));
            h3.peer_supports_webtransport()
        })
    };
    assert_eq!(supports(&complete), [true, true]);
    for missing in 0..complete.len() {
        let mut settings = complete.to_vec();
        settings.remove(missing);
        // Only a server offers extended CONNECT, so a server does not ask for it.
        assert_eq!(
            supports(&settings),
            [false, missing == 0],
            "without {:#x}",
            complete[missing][0]
        );
        settings.push([complete[missing][0], 0]);
        assert_eq!(supports(&settings), [false, missing == 0], "with a zero value");
    }
}

#[test]
fn webtransport_cover_session_requires_negotiated_peer_settings() {
    let mut conn = make_conn();
    let mut config = must_succeed(Config::new());
    config.set_webtransport(Some(WebTransportConfig::default()));
    let mut h3 = must_succeed(Connection::with_transport(&mut conn, &config));
    let next_stream_id = h3.next_stream_id;
    assert!(matches!(
        h3.open_webtransport_session(&mut conn, "vpn.example.com", "/assets/wt/session", None),
        Err(Error::SettingsError)
    ));
    assert_eq!(h3.webtransport_session_count(), 0);
    assert_eq!(h3.next_stream_id, next_stream_id, "a refused attempt sends nothing");

    // The settings of a peer without the extension do not help either.
    let mut pair = Pair::new(true, false);
    assert!(matches!(
        pair.client_h3.open_webtransport_session(&mut pair.client, "vpn.example.com", "/wt", None),
        Err(Error::SettingsError)
    ));
    assert!(pair.exchange().is_empty());
}

#[test]
fn webtransport_unidirectional_payload_is_not_parsed_as_h3_frames() {
    let (mut pair, session_id) = Pair::with_session();
    let stream_id =
        pair.send(Side::Client, session_id, StreamKind::Unidirectional, b"raw-webtransport");
    let events = pair.exchange();
    assert!(has_data(&events, Side::Server, stream_id), "raw data must publish an event");
    assert_eq!(pair.server_h3.webtransport_session_of(stream_id), Some(session_id));
    assert_eq!(pair.body(Side::Server, stream_id), b"raw-webtransport");
}

#[test]
fn webtransport_payload_waits_for_its_established_session() {
    let mut pair = Pair::new(true, true);
    let session_id = pair.request_session();
    let stream_id = pair.client_h3.next_uni_stream_id;
    let prefix = varints(&[UNIDIRECTIONAL_STREAM_TYPE, session_id]);
    pair.send_raw(stream_id, &[&prefix, b"buffered"], true);
    assert!(pair.exchange().is_empty(), "data of a pending session is held back");
    assert!(pair.server_h3.webtransport_stream_is_pending(stream_id));

    must_succeed(pair.server_h3.accept_webtransport_session(&mut pair.server, session_id));
    let events = pair.exchange();
    let published: Vec<&Event> = events
        .iter()
        .filter(|(side, id, _)| *side == Side::Server && *id == stream_id)
        .map(|(_, _, event)| event)
        .collect();
    assert!(matches!(published.as_slice(), [Event::Data, Event::Finished]), "{published:?}");
    assert!(!pair.server_h3.webtransport_stream_is_pending(stream_id));
    assert_eq!(pair.body(Side::Server, stream_id), b"buffered");
}

#[test]
fn webtransport_bidirectional_streams_roundtrip_from_both_endpoints() {
    let (mut pair, session_id) = Pair::with_session();
    let from_client =
        pair.send(Side::Client, session_id, StreamKind::Bidirectional, b"client-bidi");
    let from_server =
        pair.send(Side::Server, session_id, StreamKind::Bidirectional, b"server-bidi");
    let events = pair.exchange();
    assert!(has_data(&events, Side::Server, from_client));
    assert!(has_data(&events, Side::Client, from_server));
    assert_eq!(pair.body(Side::Server, from_client), b"client-bidi");
    assert_eq!(pair.body(Side::Client, from_server), b"server-bidi");
}

#[test]
fn webtransport_bidirectional_prefix_retains_fragment_boundaries() {
    for kind in [StreamKind::Bidirectional, StreamKind::Unidirectional] {
        let (mut pair, session_id) = Pair::with_session();
        let (stream_id, signal) = match kind {
            StreamKind::Bidirectional => (pair.client_h3.next_stream_id, BIDIRECTIONAL_SIGNAL),
            StreamKind::Unidirectional => {
                (pair.client_h3.next_uni_stream_id, UNIDIRECTIONAL_STREAM_TYPE)
            }
        };
        let prefix = varints(&[signal, session_id]);
        for (index, byte) in prefix.iter().enumerate() {
            pair.send_raw(stream_id, &[&[*byte]], false);
            assert!(pair.exchange().is_empty());
            if index + 1 < prefix.len() {
                assert_eq!(
                    pair.server_h3.streams.get(&stream_id).map(|stream| &stream.frame_buffer[..]),
                    Some(&prefix[..=index]),
                    "an incomplete prefix is kept"
                );
            }
        }
        pair.send_raw(stream_id, &[b"fragmented"], true);
        assert!(has_data(&pair.exchange(), Side::Server, stream_id));
        assert_eq!(pair.body(Side::Server, stream_id), b"fragmented");
    }
}

#[test]
fn webtransport_streams_reject_unnegotiated_and_unknown_sessions() {
    let prefix = varints(&[BIDIRECTIONAL_SIGNAL, 0]);
    // The peer never offered the extension.
    let mut pair = Pair::new(false, true);
    pair.send_raw(0, &[&prefix], false);
    assert!(matches!(pair.try_exchange(), Err(Error::SettingsError)));

    // Both offer it, but the session does not exist.
    let mut pair = Pair::new(true, true);
    pair.send_raw(0, &[&prefix], false);
    assert!(matches!(pair.try_exchange(), Err(Error::IdError)));
}

#[test]
fn webtransport_stream_limits_and_duplicate_acceptance_fail_closed() {
    let (mut pair, session_id) = Pair::with_session();
    assert!(matches!(
        pair.server_h3.accept_webtransport_session(&mut pair.server, session_id),
        Err(Error::FrameUnexpected)
    ));
    for kind in [StreamKind::Bidirectional, StreamKind::Unidirectional] {
        // They stay open, because a finished stream makes room for the next one.
        for _ in 0..4 {
            must_succeed(pair.client_h3.send_webtransport_stream(
                &mut pair.client,
                session_id,
                kind,
                &[],
                false,
            ));
        }
        assert!(matches!(
            pair.client_h3.send_webtransport_stream(&mut pair.client, session_id, kind, &[], true),
            Err(Error::ExcessiveLoad)
        ));
    }
    pair.exchange();

    // A peer that ignores its limit is refused by the receiver as well. Only the session ends
    // (draft 16 section 5.6.2).
    let stream_id = pair.client_h3.next_uni_stream_id;
    pair.send_raw(stream_id, &[&varints(&[UNIDIRECTIONAL_STREAM_TYPE, session_id])], false);
    let events = pair.exchange();
    for side in [Side::Client, Side::Server] {
        assert!(reset_with(&events, side, session_id, WT_FLOW_CONTROL_ERROR), "{events:?}");
        assert_eq!(pair.h3(side).webtransport_session_count(), 0);
    }
    assert!(!pair.server_h3.streams.contains_key(&stream_id));
}

#[test]
fn a_refused_or_reset_session_takes_its_streams_with_it() {
    // Refused by the server.
    let mut pair = Pair::new(true, true);
    let session_id = pair.request_session();
    let stream_id = pair.client_h3.next_uni_stream_id;
    let prefix = varints(&[UNIDIRECTIONAL_STREAM_TYPE, session_id]);
    pair.send_raw(stream_id, &[&prefix, b"early"], true);
    pair.exchange();
    assert!(pair.server_h3.webtransport_stream_is_pending(stream_id));
    let refusal = [Header::new(b":status", b"403")];
    must_succeed(pair.server_h3.send_response(&mut pair.server, session_id, &refusal, true));
    pair.exchange();
    for h3 in [&pair.client_h3, &pair.server_h3] {
        assert_eq!(h3.webtransport_session_count(), 0);
        assert_eq!(h3.webtransport_session_of(stream_id), None);
    }
    assert!(!pair.server_h3.webtransport_stream_is_pending(stream_id));
    assert!(!pair.server_h3.streams.contains_key(&stream_id));
    assert!(pair
        .client_h3
        .send_webtransport_stream(
            &mut pair.client,
            session_id,
            StreamKind::Unidirectional,
            b"late",
            true
        )
        .is_err());

    // Reset by the client after the server stopped it.
    let (mut pair, session_id) = Pair::with_session();
    let stream_id = pair.send(Side::Client, session_id, StreamKind::Unidirectional, b"data");
    pair.exchange();
    assert_eq!(pair.server_h3.webtransport_session_of(stream_id), Some(session_id));
    must_succeed(pair.client.on_stop_sending(session_id, 7));
    let events = pair.exchange();
    assert!(events.iter().any(|(side, id, event)| *side == Side::Server
        && *id == session_id
        && matches!(event, Event::Reset(7))));
    assert_eq!(pair.server_h3.webtransport_session_count(), 0);
    assert!(!pair.server_h3.streams.contains_key(&stream_id));
}

#[test]
fn the_stream_signal_is_an_error_anywhere_but_at_the_start() {
    let (mut pair, session_id) = Pair::with_session();
    let frame = varints(&[BIDIRECTIONAL_SIGNAL, 0]);
    pair.send_raw(session_id, &[&frame], false);
    assert!(matches!(pair.try_exchange(), Err(Error::FrameError)));
}

/// `with_transport` is the only constructor outside of tests. A peer that offers and
/// uses WebTransport gets nothing from it, and ordinary requests keep working.
#[test]
fn a_product_endpoint_neither_offers_nor_accepts_webtransport() {
    let mut pair = Pair::new(true, false);
    assert!(!pair.client_h3.peer_supports_webtransport(), "nothing is advertised");
    assert!(pair.server_h3.webtransport.is_none());

    let connect = [
        Header::new(b":method", b"CONNECT"),
        Header::new(b":protocol", b"webtransport-h3"),
        Header::new(b":scheme", b"https"),
        Header::new(b":authority", b"vpn.example.com"),
        Header::new(b":path", b"/wt"),
    ];
    let session_id = must_succeed(pair.client_h3.send_request(&mut pair.client, &connect, false));
    let unidirectional = pair.client_h3.next_uni_stream_id;
    let bidirectional = pair.client_h3.next_stream_id;
    pair.send_raw(
        unidirectional,
        &[&varints(&[UNIDIRECTIONAL_STREAM_TYPE, session_id]), b"data"],
        false,
    );
    pair.send_raw(bidirectional, &[&varints(&[BIDIRECTIONAL_SIGNAL, session_id])], false);
    let events = pair.exchange();
    assert!(
        matches!(events.as_slice(), [(Side::Server, id, Event::Headers { .. })] if *id == session_id),
        "only the request itself is visible, and nobody answers it: {events:?}"
    );
    assert_eq!(pair.server_h3.webtransport_session_count(), 0);
    assert!(pair.server_h3.accept_webtransport_session(&mut pair.server, session_id).is_err());

    pair.client_h3.next_stream_id = bidirectional + 4;
    let request = [
        Header::new(b":method", b"GET"),
        Header::new(b":scheme", b"https"),
        Header::new(b":authority", b"vpn.example.com"),
        Header::new(b":path", b"/"),
    ];
    let request_id = must_succeed(pair.client_h3.send_request(&mut pair.client, &request, true));
    assert!(pair.exchange().iter().any(|(side, id, event)| *side == Side::Server
        && *id == request_id
        && matches!(event, Event::Headers { .. })));
}

const BOTH_WAYS: [(Side, Side); 2] = [(Side::Client, Side::Server), (Side::Server, Side::Client)];

fn finished(events: &[(Side, u64, Event)], side: Side, stream_id: u64) -> usize {
    events
        .iter()
        .filter(|(at, id, event)| {
            *at == side && *id == stream_id && matches!(event, Event::Finished)
        })
        .count()
}

/// The registration of a stream used to end with the data of the peer, so a request could never
/// be answered on its own stream.
#[test]
fn a_reply_follows_on_the_stream_of_its_request() {
    for (asker, replier) in BOTH_WAYS {
        for read_first in [false, true] {
            let (mut pair, session_id) = Pair::with_session();
            let stream_id = pair.send(asker, session_id, StreamKind::Bidirectional, b"question");
            let mut events = pair.exchange();
            if read_first {
                assert_eq!(pair.body(replier, stream_id), b"question");
            }
            // Idle polls must not end the stream either.
            events.extend(pair.exchange());
            events.extend(pair.exchange());
            must_succeed(pair.write(replier, stream_id, b"ans", false));
            events.extend(pair.exchange());
            must_succeed(pair.write(replier, stream_id, b"wer", true));
            events.extend(pair.exchange());
            if !read_first {
                assert_eq!(pair.body(replier, stream_id), b"question");
            }
            assert_eq!(pair.body(asker, stream_id), b"answer");
            events.extend(pair.exchange());
            for side in [asker, replier] {
                assert_eq!(finished(&events, side, stream_id), 1, "{side:?} of {asker:?}");
                assert_eq!(pair.h3(side).webtransport_session_of(stream_id), None);
                assert!(!pair.h3(side).streams.contains_key(&stream_id), "nothing stays behind");
                assert!(matches!(pair.write(side, stream_id, b"late", true), Err(Error::IdError)));
            }
        }
    }
}

#[test]
fn only_an_open_bidirectional_stream_of_a_session_takes_a_reply() {
    let (mut pair, session_id) = Pair::with_session();
    let one_way = pair.send(Side::Client, session_id, StreamKind::Unidirectional, b"data");
    let two_way = pair.send(Side::Client, session_id, StreamKind::Bidirectional, b"data");
    pair.exchange();
    for stream_id in [one_way, session_id, two_way + 4] {
        assert!(matches!(pair.write(Side::Server, stream_id, b"x", false), Err(Error::IdError)));
    }
    // The client already finished its direction.
    assert!(matches!(pair.write(Side::Client, two_way, b"x", false), Err(Error::IdError)));
    must_succeed(pair.write(Side::Server, two_way, b"x", true));
}

#[test]
fn a_blocked_reply_is_taken_whole_or_not_at_all() {
    let (mut pair, session_id) = Pair::with_session();
    let stream_id = pair.send(Side::Client, session_id, StreamKind::Bidirectional, b"more");
    pair.exchange();
    let (mut sent, mut received) = (Vec::new(), Vec::new());
    let mut blocked = 0;
    for index in 0..5_000u32 {
        let chunk: Vec<u8> = (0..500u32).map(|byte| (index * 7 + byte) as u8).collect();
        while let Err(error) = pair.write(Side::Server, stream_id, &chunk, false) {
            assert!(matches!(error, Error::Done), "{error:?}");
            blocked += 1;
            assert!(blocked < 10_000, "the write never resumes");
            pair.exchange();
            loop {
                let part = pair.body(Side::Client, stream_id);
                if part.is_empty() {
                    break;
                }
                received.extend(part);
            }
        }
        sent.extend(chunk);
    }
    assert!(blocked > 0, "the test must reach the limit");
    must_succeed(pair.write(Side::Server, stream_id, &[], true));
    for _ in 0..200 {
        pair.exchange();
        loop {
            let part = pair.body(Side::Client, stream_id);
            if part.is_empty() {
                break;
            }
            received.extend(part);
        }
        if received.len() == sent.len() {
            break;
        }
    }
    assert!(received == sent, "{} of {} bytes, in order and once", received.len(), sent.len());
}

#[test]
fn a_reset_stream_leaves_its_sibling_alone() {
    let (mut pair, session_id) = Pair::with_session();
    // Its sending direction stays open, so the reset is still possible.
    let broken = must_succeed(pair.client_h3.send_webtransport_stream(
        &mut pair.client,
        session_id,
        StreamKind::Bidirectional,
        b"one",
        false,
    ));
    let healthy = pair.send(Side::Client, session_id, StreamKind::Bidirectional, b"two");
    pair.exchange();
    must_succeed(pair.client.on_stop_sending(broken, 9));
    let events = pair.exchange();
    assert!(events.iter().any(|(side, id, event)| *side == Side::Server
        && *id == broken
        && matches!(event, Event::Reset(9))));
    assert!(matches!(pair.write(Side::Server, broken, b"x", true), Err(Error::IdError)));
    must_succeed(pair.write(Side::Server, healthy, b"still here", true));
    pair.exchange();
    assert_eq!(pair.body(Side::Client, healthy), b"still here");
    assert!(pair.h3(Side::Server).webtransport_session_established(session_id));
}

/// Without new credit a session ended for good after its first streams.
#[test]
fn finished_streams_make_room_for_new_ones() {
    for (side, peer) in BOTH_WAYS {
        for kind in [StreamKind::Unidirectional, StreamKind::Bidirectional] {
            let (mut pair, session_id) = Pair::with_session();
            for round in 0..20u8 {
                let stream_id = pair.send(side, session_id, kind, &[round]);
                pair.exchange();
                assert_eq!(pair.body(peer, stream_id), [round]);
                if kind == StreamKind::Bidirectional {
                    must_succeed(pair.write(peer, stream_id, &[], true));
                }
                pair.exchange();
            }
            for h3 in [&pair.client_h3, &pair.server_h3] {
                assert_eq!(
                    h3.streams
                        .keys()
                        .filter(|id| h3.webtransport_session_of(**id).is_some())
                        .count(),
                    0
                );
            }
        }
    }
}

fn capsule(kind: u64, value: u64) -> Vec<u8> {
    Connection::encode_capsule(kind, &varints(&[value]))
}

#[test]
fn a_capsule_that_breaks_flow_control_ends_only_its_session() {
    let granted = LOCAL_CREDIT;
    for broken in [
        capsule(WT_MAX_DATA, granted.data_bytes),
        capsule(WT_MAX_DATA, granted.data_bytes - 1),
        capsule(WT_MAX_STREAMS_BIDI, granted.bidirectional_streams),
        capsule(WT_MAX_STREAMS_UNI, (1 << 60) + 1),
        // WT_MAX_STREAM_DATA and WT_STREAM_DATA_BLOCKED are prohibited over HTTP/3.
        capsule(0x190B_4D3E, 1),
        capsule(0x190B_4D42, 1),
        // The value does not fill the capsule.
        Connection::encode_capsule(WT_MAX_DATA, &[0xBF, 0xFF, 0xFF, 0xFF, 0]),
    ] {
        let (mut pair, session_id) = Pair::with_session();
        let other = pair.request_session();
        pair.accept_session(other);
        let stream_id = pair.send(Side::Server, session_id, StreamKind::Bidirectional, b"open");
        pair.exchange();
        must_succeed(pair.client_h3.send_body(&mut pair.client, session_id, &broken, false));
        let events = pair.exchange();
        for side in [Side::Client, Side::Server] {
            assert!(
                events.iter().any(|(at, id, event)| *at == side
                    && *id == session_id
                    && matches!(event, Event::Reset(WT_FLOW_CONTROL_ERROR))),
                "{side:?} must learn why: {events:?}"
            );
            assert!(!pair.h3(side).webtransport_session_established(session_id));
            assert!(pair.h3(side).webtransport_session_established(other));
        }
        assert!(matches!(pair.write(Side::Client, stream_id, b"x", true), Err(Error::IdError)));
        let healthy = pair.send(Side::Client, other, StreamKind::Bidirectional, b"fine");
        pair.exchange();
        assert_eq!(pair.body(Side::Server, healthy), b"fine");
    }
}

#[test]
fn capsules_may_be_split_anywhere_and_unknown_ones_are_skipped() {
    let (mut pair, session_id) = Pair::with_session();
    let unknown = Connection::encode_capsule(0x3F42, b"for somebody else");
    let blocked = capsule(0x190B_4D43, 4);
    let bytes = [unknown, blocked, capsule(WT_MAX_STREAMS_UNI, 9)].concat();
    for byte in bytes {
        must_succeed(pair.client_h3.send_body(&mut pair.client, session_id, &[byte], false));
        assert!(pair.exchange().is_empty(), "capsules are no data of the application");
    }
    for _ in 0..9 {
        pair.server_h3
            .send_webtransport_stream(
                &mut pair.server,
                session_id,
                StreamKind::Unidirectional,
                b"",
                false,
            )
            .expect("nine streams are allowed now");
    }
    assert!(pair
        .server_h3
        .send_webtransport_stream(
            &mut pair.server,
            session_id,
            StreamKind::Unidirectional,
            b"",
            false
        )
        .is_err());
}

#[test]
fn application_errors_skip_the_reserved_code_points() {
    for (application, http3) in [
        (0, 0x52e4_a40f_a8db),
        (0x1d, 0x52e4_a40f_a8f8),
        (0x1e, 0x52e4_a40f_a8fa),
        (u32::MAX, 0x52e5_ac98_3162),
    ] {
        assert_eq!(application_error_to_http3(application), http3);
        assert_eq!(Connection::webtransport_error_code(http3), Some(application));
    }
    for other in [0x52e4_a40f_a8f9, 0x52e4_a40f_a8da, 0x52e5_ac98_3163, WT_SESSION_GONE] {
        assert_eq!(application_error_from_http3(other), None);
    }
}

/// Without the reliable header the peer could not tell whose stream was reset, and both sides
/// would count the lost bytes differently until the session was stuck.
#[test]
fn a_reset_keeps_the_credit_of_both_sides_equal() {
    for (side, peer) in BOTH_WAYS {
        for kind in [StreamKind::Unidirectional, StreamKind::Bidirectional] {
            let (mut pair, session_id) = Pair::with_session();
            let mut moved = 0u64;
            for round in 0..12u32 {
                let (h3, transport) = match side {
                    Side::Client => (&mut pair.client_h3, &mut pair.client),
                    Side::Server => (&mut pair.server_h3, &mut pair.server),
                };
                let data = vec![7u8; 200_000];
                let stream_id = must_succeed(
                    h3.send_webtransport_stream(transport, session_id, kind, &data, false),
                );
                moved += data.len() as u64;
                assert!(moved < 12 * LOCAL_CREDIT.data_bytes);
                if round % 2 == 1 {
                    pair.exchange();
                }
                // Some bytes leave and get lost, which only the final size tells the peer.
                pair.lose_packets(side, 5);
                // Otherwise only the header and a little data leave before the reset.
                while let Err(error) = pair.reset(side, stream_id, round) {
                    assert!(matches!(error, Error::Done), "{error:?}");
                    pair.move_one_packet(side);
                }
                let code = application_error_to_http3(round);
                let mut events = Vec::new();
                for _ in 0..200 {
                    events.extend(pair.exchange());
                    if reset_with(&events, peer, stream_id, code) {
                        break;
                    }
                    while pair.h3(peer).streams.contains_key(&stream_id)
                        && !pair.body(peer, stream_id).is_empty()
                    {}
                    pair.run_recovery_timer(side);
                }
                assert!(reset_with(&events, peer, stream_id, code), "{side:?} {kind:?} {round}");
                if kind == StreamKind::Bidirectional {
                    // The other direction ends as well, which frees the stream.
                    let _ = pair.write(peer, stream_id, &[], true);
                    pair.exchange();
                }
                assert!(pair.h3(peer).webtransport_session_established(session_id));
                let (sent, _) = pair.h3(side).webtransport_data_used(session_id).unwrap();
                let (_, received) = pair.h3(peer).webtransport_data_used(session_id).unwrap();
                assert_eq!(sent, received, "{side:?} {kind:?} {round}");
            }
        }
    }
}

#[test]
fn closing_a_session_tells_the_reason_and_ends_its_streams() {
    for (side, peer) in BOTH_WAYS {
        let (mut pair, session_id) = Pair::with_session();
        let stream_id = pair.send(peer, session_id, StreamKind::Bidirectional, b"open");
        pair.exchange();
        // A long reason is cut at a character boundary.
        let closure = Closure { code: 77, reason: "ü".repeat(600) };
        let (h3, transport) = match side {
            Side::Client => (&mut pair.client_h3, &mut pair.client),
            Side::Server => (&mut pair.server_h3, &mut pair.server),
        };
        must_succeed(h3.close_webtransport_session(transport, session_id, &closure));
        assert!(h3.close_webtransport_session(transport, session_id, &closure).is_err());
        let events = pair.exchange();
        assert!(reset_with(&events, peer, stream_id, WT_SESSION_GONE), "{events:?}");
        let h3 = match peer {
            Side::Client => &mut pair.client_h3,
            Side::Server => &mut pair.server_h3,
        };
        let expected = Closure { code: 77, reason: "ü".repeat(512) };
        assert_eq!(h3.next_closed_webtransport_session(), Some((session_id, expected)));
        assert_eq!(h3.next_closed_webtransport_session(), None);
        for side in [side, peer] {
            assert_eq!(pair.h3(side).webtransport_session_count(), 0);
            assert!(!pair.h3(side).streams.contains_key(&stream_id));
        }
    }
}

#[test]
fn a_malformed_close_resets_the_session() {
    let too_long = [&[0u8; 4][..], &[b'a'; 1025]].concat();
    for payload in [&[0u8, 0, 0][..], &[0, 0, 0, 1, 0xFF], &too_long] {
        let (mut pair, session_id) = Pair::with_session();
        let capsule = Connection::encode_capsule(WT_CLOSE_SESSION, payload);
        must_succeed(pair.client_h3.send_body(&mut pair.client, session_id, &capsule, false));
        let events = pair.exchange();
        assert!(reset_with(&events, Side::Client, session_id, H3_MESSAGE_ERROR), "{events:?}");
        assert_eq!(pair.server_h3.webtransport_session_count(), 0);
        assert_eq!(pair.server_h3.next_closed_webtransport_session(), None);
    }
}

/// Status of the answer that the client got for its request.
fn answer(events: &[(Side, u64, Event)], request: u64) -> Option<Vec<u8>> {
    events.iter().find_map(|(side, id, event)| match event {
        Event::Headers { list, .. } if *side == Side::Client && *id == request => list
            .iter()
            .find(|header| header.name() == b":status")
            .map(|header| header.value().to_vec()),
        _ => None,
    })
}

#[test]
fn only_a_configured_resource_and_an_allowed_origin_get_a_session() {
    let host = "vpn.example.com";
    let path = "/assets/wt/session";
    let own = Some("https://vpn.example.com");
    let cases: [(&str, &str, Option<&str>, Option<&str>); 13] = [
        (host, path, own, None),
        ("VPN.example.com:443", path, Some("https://APP.example.com"), None),
        ("other.example.com", path, own, Some("404")),
        ("vpn.example.com:8443", path, own, Some("404")),
        (host, "/assets/wt/session/", own, Some("404")),
        (host, "/", own, Some("404")),
        (host, path, None, Some("403")),
        (host, path, Some(""), Some("403")),
        (host, path, Some("null"), Some("403")),
        (host, path, Some("http://vpn.example.com"), Some("403")),
        (host, path, Some("https://vpn.example.com:8443"), Some("403")),
        (host, path, Some("https://vpn.example.com.evil.example"), Some("403")),
        (host, path, Some("https://vpn.example.com, https://evil.example"), Some("403")),
    ];
    for (authority, path, origin, refusal) in cases {
        let mut pair = Pair::new(true, true);
        let case = format!("{authority} {path} {origin:?}");
        let request = must_succeed(pair.client_h3.open_webtransport_session(
            &mut pair.client,
            authority,
            path,
            origin,
        ));
        let events = pair.exchange();
        let told = events.iter().any(|(side, _, _)| *side == Side::Server);
        assert_eq!(told, refusal.is_none(), "{case}: the application hears only of good requests");
        assert_eq!(answer(&events, request), refusal.map(|status| status.into()), "{case}");
        assert_eq!(pair.server_h3.webtransport_session_pending(request), refusal.is_none());
        if refusal.is_some() {
            assert_eq!(pair.client_h3.webtransport_session_count(), 0, "{case}");
            assert_eq!(pair.server_h3.webtransport_session_count(), 0, "{case}");
        }
    }
}

#[test]
fn a_malformed_or_surplus_request_is_refused_without_harm() {
    let (mut pair, _) = Pair::with_session();
    for _ in 1..4 {
        let session_id = pair.request_session();
        pair.accept_session(session_id);
    }
    // The client refuses a fifth session itself, so the request is written by hand.
    let connect = |extra: &[Header]| {
        let mut headers = vec![
            Header::new(b":method", b"CONNECT"),
            Header::new(b":protocol", b"webtransport-h3"),
            Header::new(b":scheme", b"https"),
            Header::new(b":authority", b"vpn.example.com"),
            Header::new(b":path", b"/assets/wt/session"),
            Header::new(b"origin", b"https://vpn.example.com"),
        ];
        headers.extend_from_slice(extra);
        headers
    };
    let twice = connect(&[Header::new(b"origin", b"https://vpn.example.com")]);
    for (headers, status) in [(connect(&[]), "429"), (twice, "400")] {
        let request = must_succeed(pair.client_h3.send_request(&mut pair.client, &headers, false));
        let events = pair.exchange();
        assert_eq!(answer(&events, request).as_deref(), Some(status.as_bytes()));
        // What follows on a refused request is dropped.
        pair.send_raw(request, &[b"\x00\x04late"], true);
        assert!(pair.exchange().iter().all(|(side, _, _)| *side == Side::Client));
        assert!(!pair.server_h3.streams.contains_key(&request));
        assert_eq!(pair.server_h3.webtransport_session_count(), 4);
    }
}

#[test]
fn streams_may_arrive_before_the_request_of_their_session() {
    let mut pair = Pair::new(true, true);
    let session_id = pair.client_h3.next_stream_id;
    let prefix = varints(&[UNIDIRECTIONAL_STREAM_TYPE, session_id]);
    let first = pair.client_h3.next_uni_stream_id;
    for index in 0..3 {
        pair.send_raw(first + 4 * index, &[&prefix, b"early"], index == 2);
    }
    assert!(pair.exchange().is_empty(), "nobody hears of them yet");
    pair.client_h3.next_uni_stream_id = first + 12;
    assert_eq!(pair.request_session(), session_id);
    pair.accept_session_quietly(session_id);
    let events = pair.exchange();
    for index in 0..3 {
        let stream_id = first + 4 * index;
        assert!(has_data(&events, Side::Server, stream_id), "{events:?}");
        assert_eq!(pair.body(Side::Server, stream_id), b"early");
    }
    let (_, received) = pair.server_h3.webtransport_data_used(session_id).unwrap();
    assert_eq!(received, 15, "early data costs credit as well");
}

#[test]
fn early_streams_are_limited_and_end_with_a_refused_session() {
    let mut pair = Pair::new(true, true);
    let session_id = pair.client_h3.next_stream_id;
    let prefix = varints(&[UNIDIRECTIONAL_STREAM_TYPE, session_id]);
    let first = pair.client_h3.next_uni_stream_id;
    let waiting = |pair: &Pair| {
        (0..17u64)
            .filter(|index| pair.server_h3.webtransport_stream_is_pending(first + 4 * index))
            .count()
    };
    // Sixteen streams may wait. The next one is turned away, and the connection goes on.
    for index in 0..17 {
        pair.send_raw(first + 4 * index, &[&prefix, b"early"], false);
    }
    pair.exchange();
    assert_eq!(waiting(&pair), 16);
    // One stream alone may not fill the memory either.
    pair.send_raw(first, &[&[0u8; 70_000]], false);
    for _ in 0..20 {
        pair.exchange();
    }
    assert_eq!(waiting(&pair), 15);

    pair.client_h3.next_uni_stream_id = first + 68;
    let request = must_succeed(pair.client_h3.open_webtransport_session(
        &mut pair.client,
        "vpn.example.com",
        "/unknown",
        None,
    ));
    // Data that is on its way when the refusal comes is dropped.
    pair.send_raw(first + 4, &[b"rest"], false);
    let events = pair.exchange();
    assert_eq!(answer(&events, request).as_deref(), Some(&b"404"[..]));
    assert_eq!(waiting(&pair), 0);
    // A stream that still follows is no error, its session is just over.
    pair.send_raw(first + 68, &[&prefix, b"late"], false);
    assert!(pair.exchange().iter().all(|(side, _, _)| *side == Side::Client));
    assert!(!pair.server_h3.streams.contains_key(&(first + 68)));
}

#[test]
fn capsules_before_the_answer_wait_for_it() {
    let mut pair = Pair::new(true, true);
    let session_id = pair.request_session();
    let more = capsule(WT_MAX_STREAMS_UNI, 9);
    must_succeed(pair.client_h3.send_body(&mut pair.client, session_id, &more, false));
    let broken = capsule(WT_MAX_STREAMS_UNI, 9);
    must_succeed(pair.client_h3.send_body(&mut pair.client, session_id, &broken, false));
    assert!(pair.exchange().is_empty(), "a pending session takes no capsule");
    assert!(pair.server_h3.webtransport_session_pending(session_id));
    // The second one repeats a limit. It counts from the moment of the answer.
    must_succeed(pair.server_h3.accept_webtransport_session(&mut pair.server, session_id));
    let events = pair.exchange();
    assert!(reset_with(&events, Side::Client, session_id, WT_FLOW_CONTROL_ERROR), "{events:?}");
}

#[test]
fn datagrams_reach_their_own_session_only() {
    let (mut pair, session_id) = Pair::with_session();
    let other = pair.request_session();
    must_succeed(pair.client_h3.send_webtransport_datagram(
        &mut pair.client,
        session_id,
        b"unreliable",
    ));
    assert!(pair
        .client_h3
        .send_webtransport_datagram(&mut pair.client, other, b"too early")
        .is_err());
    pair.exchange();
    let datagram = pair.server.dgram_recv_vec().expect("datagram");
    let found = must_succeed(pair.server_h3.webtransport_datagram(&datagram));
    assert_eq!(found, Some((session_id, &b"unreliable"[..])));
    assert_eq!(must_succeed(pair.server_h3.webtransport_datagram(&varints(&[other / 4]))), None);
    for broken in [&[][..], &[0xC0], &varints(&[1 << 60])] {
        assert!(pair.server_h3.webtransport_datagram(broken).is_err());
    }
}

/// Configured, agreed and open are three different facts.
#[test]
fn the_state_separates_configuration_agreement_and_sessions() {
    let state = |configured, support, open_sessions: &[u64]| WebTransportState {
        configured,
        support,
        open_sessions: open_sessions.to_vec(),
    };
    use WebTransportSupport::*;
    let mut config = must_succeed(Config::new());
    assert_eq!(config.webtransport(), None, "off by default");
    let mut alone = make_conn();
    let h3 = must_succeed(Connection::with_transport(&mut alone, &config));
    assert_eq!(h3.webtransport_state(), state(false, NotConfigured, &[]));
    config.set_webtransport(Some(WebTransportConfig::default()));
    let mut alone = make_conn();
    let h3 = must_succeed(Connection::with_transport(&mut alone, &config));
    assert_eq!(h3.webtransport_state(), state(true, WaitingForSettings, &[]));

    // The peer does not offer it, or lacks a transport parameter.
    let pair = Pair::new(true, false);
    let lacking = Missing(WebTransportRequirement::WebTransport);
    assert_eq!(pair.client_h3.webtransport_state(), state(true, lacking, &[]));
    assert_eq!(pair.server_h3.webtransport_state(), state(false, NotConfigured, &[]));

    let mut pair = Pair::new(true, true);
    assert_eq!(pair.client_h3.webtransport_state(), state(true, Ready, &[]));
    let first = pair.request_session();
    assert_eq!(pair.client_h3.webtransport_state(), state(true, Ready, &[]), "only requested");
    pair.accept_session(first);
    let second = pair.request_session();
    pair.accept_session(second);
    for side in [Side::Client, Side::Server] {
        assert_eq!(pair.h3(side).webtransport_state(), state(true, Ready, &[first, second]));
    }
    let closure = WebTransportClosure::default();
    must_succeed(pair.client_h3.close_webtransport_session(&mut pair.client, first, &closure));
    pair.exchange();
    for side in [Side::Client, Side::Server] {
        assert_eq!(pair.h3(side).webtransport_state(), state(true, Ready, &[second]));
    }
}

#[test]
fn draining_is_only_a_request_to_finish() {
    let (mut pair, session_id) = Pair::with_session();
    assert!(!pair.client_h3.webtransport_session_is_draining(session_id));
    must_succeed(pair.server_h3.drain_webtransport_session(&mut pair.server, session_id));
    assert!(pair.exchange().is_empty());
    assert!(pair.client_h3.webtransport_session_is_draining(session_id));
    let stream_id = pair.send(Side::Client, session_id, StreamKind::Unidirectional, b"on");
    pair.exchange();
    assert_eq!(pair.body(Side::Server, stream_id), b"on");
}

#[test]
fn data_after_a_close_is_a_malformed_message() {
    for together in [true, false] {
        let (mut pair, session_id) = Pair::with_session();
        let close = Connection::encode_capsule(WT_CLOSE_SESSION, &[0, 0, 0, 5]);
        let frame = |body: &[u8]| {
            let mut frame = varints(&[0, body.len() as u64]);
            frame.extend_from_slice(body);
            frame
        };
        if together {
            pair.send_raw(session_id, &[&frame(&close), &frame(b"more")], false);
        } else {
            pair.send_raw(session_id, &[&frame(&close)], false);
            pair.exchange();
            pair.send_raw(session_id, &[&frame(b"more")], false);
        }
        let events = pair.exchange();
        assert!(events.iter().all(|(side, _, _)| *side == Side::Client), "{events:?}");
        let closed = pair.server_h3.next_closed_webtransport_session();
        assert_eq!(closed.map(|(_, closure)| closure.code), Some(5));
        // The client was asked to stop with the right code and reset its half.
        assert!(pair.client.stream_send(session_id, b"x", false).is_err());
        assert!(!pair.server_h3.streams.contains_key(&session_id));
        // The connection still works.
        let next = pair.request_session();
        pair.accept_session(next);
    }
}
