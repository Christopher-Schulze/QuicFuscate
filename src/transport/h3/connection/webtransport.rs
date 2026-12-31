//! WebTransport over HTTP/3 (draft-ietf-webtrans-http3-16) for both endpoints.
//!
//! Off unless [`Config::set_webtransport`] offers it. A session is a CONNECT stream. Its data streams carry raw bytes after a short prefix.

mod admission;
mod datagram;
mod ending;
mod flow_control;

use super::*;
use crate::transport::Connection as Transport;
pub use ending::Closure;
pub(super) use ending::*;
pub(super) use flow_control::*;

pub(super) const SETTINGS_WT_ENABLED: u64 = 0x2c7c_f000;
pub(super) const SETTINGS_WT_INITIAL_MAX_DATA: u64 = 0x2b61;
pub(super) const SETTINGS_WT_INITIAL_MAX_STREAMS_UNI: u64 = 0x2b64;
pub(super) const SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI: u64 = 0x2b65;
/// First bytes of a bidirectional data stream. As a frame type it is an error.
pub(super) const BIDIRECTIONAL_SIGNAL: u64 = 0x41;
pub(super) const UNIDIRECTIONAL_STREAM_TYPE: u64 = 0x54;
const MAX_STREAM_CREDIT: u64 = 1 << 60;
const MAX_SESSIONS: usize = 4;
const MAX_PENDING_STREAMS: usize = 16;
const CONNECT_PROTOCOL: &[u8] = b"webtransport-h3";

/// What this endpoint grants its peer in every session.
pub(super) const LOCAL_CREDIT: Credit =
    Credit { unidirectional_streams: 4, bidirectional_streams: 4, data_bytes: 1024 * 1024 };

/// Direction of a data stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    Unidirectional,
    Bidirectional,
}

/// Streams and bytes of one direction of a session, either granted or used.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Credit {
    pub(super) unidirectional_streams: u64,
    pub(super) bidirectional_streams: u64,
    pub(super) data_bytes: u64,
}

impl Credit {
    fn use_stream(&mut self, kind: StreamKind, granted: &Self) -> Result<(), Error> {
        let (used, limit) = match kind {
            StreamKind::Unidirectional => {
                (&mut self.unidirectional_streams, granted.unidirectional_streams)
            }
            StreamKind::Bidirectional => {
                (&mut self.bidirectional_streams, granted.bidirectional_streams)
            }
        };
        if *used >= limit {
            return Err(Error::ExcessiveLoad);
        }
        *used += 1;
        Ok(())
    }

    fn use_data(&mut self, bytes: usize, granted: &Self) -> Result<(), Error> {
        let total = u64::try_from(bytes)
            .ok()
            .and_then(|bytes| self.data_bytes.checked_add(bytes))
            .filter(|total| *total <= granted.data_bytes)
            .ok_or(Error::ExcessiveLoad)?;
        self.data_bytes = total;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct PeerCapabilities {
    pub(super) connect_protocol: bool,
    pub(super) h3_datagram: bool,
    pub(super) enabled: bool,
    /// RESET_STREAM_AT, a transport parameter. It keeps the session ID of a reset stream.
    pub(super) reliable_reset: bool,
    /// DATAGRAM frames, also a transport parameter.
    pub(super) quic_datagram: bool,
    pub(super) credit: Credit,
}

#[derive(Debug, Default)]
struct Session {
    established: bool,
    used_by_us: Credit,
    granted_to_us: Credit,
    used_by_peer: Credit,
    granted_to_peer: Credit,
    /// Bytes that the application read and streams of the peer that ended.
    consumed: Credit,
    /// Start of a capsule whose end is still missing.
    capsules: Vec<u8>,
    /// Why the session ends. Without a capsule it is a regular end.
    closure: Closure,
    /// The peer asked to finish soon.
    draining: bool,
}

#[derive(Debug, Default)]
pub(super) struct WebTransport {
    peer: PeerCapabilities,
    sessions: HashMap<u64, Session>,
    /// The session of every data stream.
    session_of_stream: HashMap<u64, u64>,
    /// Sessions that ended and that the application did not hear of yet.
    closed: VecDeque<(u64, Closure)>,
    /// What a server offers.
    services: Vec<WebTransportService>,
    /// Highest request whose headers arrived. A higher session ID may still follow.
    newest_request: Option<u64>,
    /// Streams of ended or refused sessions. Their remaining bytes are read and dropped.
    abandoned: HashSet<u64>,
    /// CONNECT streams that the peer closed with a capsule and whose FIN is still missing.
    finished_sessions: HashSet<u64>,
    /// Data streams that wait until their session is established.
    pending_streams: HashSet<u64>,
}

impl WebTransport {
    pub(super) fn from_config(config: &Config) -> Option<Self> {
        let services = config.webtransport()?.services.clone();
        Some(Self { services, ..Self::default() })
    }
}

impl Connection {
    /// Configuration, agreement with the peer and open sessions.
    pub fn webtransport_state(&self) -> WebTransportState {
        let mut open_sessions: Vec<u64> =
            self.webtransport.as_ref().map_or_else(Vec::new, |webtransport| {
                let open = webtransport.sessions.iter().filter(|(_, session)| session.established);
                open.map(|(session_id, _)| *session_id).collect()
            });
        open_sessions.sort_unstable();
        WebTransportState {
            configured: self.webtransport.is_some(),
            support: self.webtransport_support(),
            open_sessions,
        }
    }

    fn webtransport_support(&self) -> WebTransportSupport {
        use WebTransportRequirement as Requirement;
        let Some(webtransport) = self.webtransport.as_ref() else {
            return WebTransportSupport::NotConfigured;
        };
        if self.peer_settings.is_none() {
            return WebTransportSupport::WaitingForSettings;
        }
        let peer = &webtransport.peer;
        let has_credit = peer.credit.unidirectional_streams > 0
            && peer.credit.bidirectional_streams > 0
            && peer.credit.data_bytes > 0;
        let requirements = [
            (peer.enabled, Requirement::WebTransport),
            (peer.reliable_reset, Requirement::ReliableReset),
            (peer.quic_datagram, Requirement::QuicDatagram),
            (peer.h3_datagram, Requirement::HttpDatagram),
            (self.is_server || peer.connect_protocol, Requirement::ExtendedConnect),
            (has_credit, Requirement::SessionCredit),
        ];
        requirements
            .into_iter()
            .find(|(met, _)| !met)
            .map_or(WebTransportSupport::Ready, |(_, missing)| {
                WebTransportSupport::Missing(missing)
            })
    }

    pub(super) fn append_webtransport_settings(&self, payload: &mut Vec<u8>) {
        if self.webtransport.is_none() {
            return;
        }
        for (setting, value) in [
            (SETTINGS_WT_ENABLED, 1),
            (SETTINGS_WT_INITIAL_MAX_STREAMS_UNI, LOCAL_CREDIT.unidirectional_streams),
            (SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI, LOCAL_CREDIT.bidirectional_streams),
            (SETTINGS_WT_INITIAL_MAX_DATA, LOCAL_CREDIT.data_bytes),
        ] {
            Self::encode_varint(setting, payload);
            Self::encode_varint(value, payload);
        }
    }

    /// Read the capabilities from a SETTINGS payload that already passed the general checks.
    pub(super) fn parse_webtransport_settings(payload: &[u8]) -> Result<PeerCapabilities, Error> {
        let mut peer = PeerCapabilities::default();
        let mut rest = payload;
        while !rest.is_empty() {
            let (setting, setting_len) = Self::decode_varint(rest)?;
            let (value, value_len) = Self::decode_varint(&rest[setting_len..])?;
            rest = &rest[setting_len + value_len..];
            match setting {
                SETTINGS_WT_ENABLED if value > 1 => return Err(Error::SettingsError),
                SETTINGS_WT_INITIAL_MAX_STREAMS_UNI | SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI
                    if value > MAX_STREAM_CREDIT =>
                {
                    return Err(Error::SettingsError);
                }
                SETTINGS_ENABLE_CONNECT_PROTOCOL => peer.connect_protocol = value == 1,
                SETTINGS_H3_DATAGRAM => peer.h3_datagram = value == 1,
                SETTINGS_WT_ENABLED => peer.enabled = value == 1,
                SETTINGS_WT_INITIAL_MAX_STREAMS_UNI => peer.credit.unidirectional_streams = value,
                SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI => peer.credit.bidirectional_streams = value,
                SETTINGS_WT_INITIAL_MAX_DATA => peer.credit.data_bytes = value,
                _ => {}
            }
        }
        Ok(peer)
    }

    pub(super) fn record_webtransport_settings(
        &mut self,
        payload: &[u8],
        reliable_reset: bool,
        quic_datagram: bool,
    ) -> Result<(), Error> {
        if let Some(webtransport) = self.webtransport.as_mut() {
            webtransport.peer = PeerCapabilities {
                reliable_reset,
                quic_datagram,
                ..Self::parse_webtransport_settings(payload)?
            };
        }
        Ok(())
    }

    pub(super) fn peer_supports_webtransport(&self) -> bool {
        self.webtransport_support() == WebTransportSupport::Ready
    }

    fn negotiated_webtransport(&mut self) -> Result<&mut WebTransport, Error> {
        if !self.peer_supports_webtransport() {
            return Err(Error::SettingsError);
        }
        self.webtransport.as_mut().ok_or(Error::SettingsError)
    }

    pub(super) fn webtransport_session_established(&self, session_id: u64) -> bool {
        self.webtransport
            .as_ref()
            .and_then(|webtransport| webtransport.sessions.get(&session_id))
            .is_some_and(|session| session.established)
    }

    #[cfg(test)]
    pub(super) fn webtransport_session_pending(&self, session_id: u64) -> bool {
        self.webtransport
            .as_ref()
            .and_then(|webtransport| webtransport.sessions.get(&session_id))
            .is_some_and(|session| !session.established)
    }

    #[cfg(test)]
    pub(super) fn webtransport_session_count(&self) -> usize {
        self.webtransport.as_ref().map_or(0, |webtransport| webtransport.sessions.len())
    }

    /// Bytes that count for a session: what this endpoint sent, and what its peer sent.
    #[cfg(test)]
    pub(super) fn webtransport_data_used(&self, session_id: u64) -> Option<(u64, u64)> {
        let session = self.webtransport.as_ref()?.sessions.get(&session_id)?;
        Some((session.used_by_us.data_bytes, session.used_by_peer.data_bytes))
    }

    pub(super) fn webtransport_session_of(&self, stream_id: u64) -> Option<u64> {
        self.webtransport.as_ref()?.session_of_stream.get(&stream_id).copied()
    }

    /// Whether data of this stream is held back until its session is established.
    pub(super) fn webtransport_stream_is_pending(&self, stream_id: u64) -> bool {
        self.webtransport
            .as_ref()
            .is_some_and(|webtransport| webtransport.pending_streams.contains(&stream_id))
    }

    fn register_webtransport_session(&mut self, session_id: u64) -> Result<(), Error> {
        let webtransport = self.negotiated_webtransport()?;
        let granted_to_us = webtransport.peer.credit;
        let sessions = &mut webtransport.sessions;
        if session_id & 0x03 != 0 || sessions.contains_key(&session_id) {
            return Err(Error::IdError);
        }
        sessions.insert(
            session_id,
            Session { granted_to_us, granted_to_peer: LOCAL_CREDIT, ..Session::default() },
        );
        Ok(())
    }

    /// Establish a session and publish the data that arrived before its answer.
    fn establish_webtransport_session(
        &mut self,
        conn: &mut Transport,
        session_id: u64,
    ) -> Result<(), Error> {
        let webtransport = self.negotiated_webtransport()?;
        let session = webtransport.sessions.get_mut(&session_id).ok_or(Error::IdError)?;
        if session.established {
            return Err(Error::FrameUnexpected);
        }
        session.established = true;
        let session_of_stream = &webtransport.session_of_stream;
        let ready: Vec<u64> = webtransport
            .pending_streams
            .iter()
            .copied()
            .filter(|stream_id| session_of_stream.get(stream_id) == Some(&session_id))
            .collect();
        webtransport.pending_streams.retain(|stream_id| !ready.contains(stream_id));
        for stream_id in ready {
            let stream = self.streams.get(&stream_id).ok_or(Error::IdError)?;
            if !stream.body_buffer.is_empty() {
                self.pending_events.push_back((stream_id, Event::Data));
            }
            if stream.fin_received {
                self.pending_events.push_back((stream_id, Event::Finished));
            }
        }
        // Capsules count from now on.
        self.receive_webtransport_capsules(conn, session_id, &[]).map(drop)
    }

    /// Forget a finished or reset stream. A session takes its data streams with it.
    pub(super) fn forget_webtransport_stream(&mut self, stream_id: u64) {
        let Some(webtransport) = self.webtransport.as_mut() else {
            return;
        };
        let from_peer = (stream_id & 0x01 == 0) == self.is_server;
        let session = webtransport
            .session_of_stream
            .remove(&stream_id)
            .filter(|_| from_peer)
            .and_then(|session_id| webtransport.sessions.get_mut(&session_id));
        if let Some(session) = session {
            let closed = &mut session.consumed;
            if stream_id & 0x02 != 0 {
                closed.unidirectional_streams += 1;
            } else {
                closed.bidirectional_streams += 1;
            }
        }
        webtransport.pending_streams.remove(&stream_id);
        let Some(session) = webtransport.sessions.remove(&stream_id) else {
            return;
        };
        if session.established {
            webtransport.closed.push_back((stream_id, session.closure));
        }
        let mut orphans = Vec::new();
        webtransport.session_of_stream.retain(|data_stream_id, session_id| {
            let orphaned = *session_id == stream_id;
            if orphaned {
                orphans.push(*data_stream_id);
            }
            !orphaned
        });
        for orphan in orphans {
            webtransport.pending_streams.remove(&orphan);
            self.streams.remove(&orphan);
            self.finished_streams.remove(&orphan);
            self.pending_events.retain(|(event_stream_id, _)| *event_stream_id != orphan);
        }
    }

    /// Take over a new peer stream that starts with the WebTransport prefix.
    ///
    /// `Ok(true)` means that the bytes were consumed, or kept until the prefix
    /// is complete.
    pub(super) fn claim_webtransport_stream(
        &mut self,
        conn: &mut Transport,
        stream_id: u64,
        buffered: &[u8],
        fin: bool,
    ) -> Result<bool, Error> {
        if self.webtransport.is_none() {
            return Ok(false);
        }
        let (kind, expected_signal) = if stream_id & 0x02 != 0 {
            (StreamKind::Unidirectional, UNIDIRECTIONAL_STREAM_TYPE)
        } else {
            (StreamKind::Bidirectional, BIDIRECTIONAL_SIGNAL)
        };
        let prefix = Self::decode_varint(buffered).and_then(|(signal, signal_len)| {
            if signal != expected_signal {
                return Ok(None);
            }
            let (session_id, session_id_len) = Self::decode_varint(&buffered[signal_len..])?;
            Ok(Some((session_id, signal_len + session_id_len)))
        });
        match prefix {
            Ok(None) => Ok(false),
            Ok(Some((session_id, prefix_len))) => {
                if self.bind_webtransport_stream(conn, stream_id, session_id, kind)? {
                    let data = &buffered[prefix_len..];
                    self.receive_webtransport_data(conn, stream_id, data, fin)?;
                }
                Ok(true)
            }
            Err(Error::BufferTooShort) if !fin => {
                let stream = self.streams.get_mut(&stream_id).ok_or(Error::IdError)?;
                stream.frame_buffer.extend_from_slice(buffered);
                Ok(true)
            }
            Err(Error::BufferTooShort) => Err(Error::FrameError),
            Err(error) => Err(error),
        }
    }

    /// `false` if the stream exceeds the credit, which ends the session.
    fn bind_webtransport_stream(
        &mut self,
        conn: &mut Transport,
        stream_id: u64,
        session_id: u64,
        kind: StreamKind,
    ) -> Result<bool, Error> {
        let webtransport = self.negotiated_webtransport()?;
        if session_id & 0x03 != 0 || webtransport.session_of_stream.contains_key(&stream_id) {
            return Err(Error::IdError);
        }
        let Some(session) = webtransport.sessions.get_mut(&session_id) else {
            return self.keep_early_webtransport_stream(conn, stream_id, session_id);
        };
        let within_credit = session.used_by_peer.use_stream(kind, &session.granted_to_peer).is_ok();
        webtransport.session_of_stream.insert(stream_id, session_id);
        if !within_credit {
            self.abort_webtransport_session(conn, session_id, WT_FLOW_CONTROL_ERROR)?;
        }
        Ok(within_credit)
    }

    /// Buffer raw bytes of a data stream. HTTP/3 frames do not exist on it.
    pub(super) fn receive_webtransport_data(
        &mut self,
        conn: &mut Transport,
        stream_id: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), Error> {
        let webtransport = self.webtransport.as_mut().ok_or(Error::SettingsError)?;
        let session_id = *webtransport.session_of_stream.get(&stream_id).ok_or(Error::IdError)?;
        let Some(session) = webtransport.sessions.get_mut(&session_id) else {
            return self.receive_early_webtransport_data(conn, stream_id, data, fin);
        };
        let stream = self.streams.get_mut(&stream_id).ok_or(Error::IdError)?;
        if data.len() > MAX_BUFFERED_H3_FRAME.saturating_sub(stream.body_buffer.len()) {
            return Err(Error::ExcessiveLoad);
        }
        if session.used_by_peer.use_data(data.len(), &session.granted_to_peer).is_err() {
            return self.abort_webtransport_session(conn, session_id, WT_FLOW_CONTROL_ERROR);
        }
        stream._received_bytes += data.len();
        stream.body_buffer.extend_from_slice(data);
        stream.fin_received |= fin;
        if session.established {
            if !data.is_empty() {
                self.pending_events.push_back((stream_id, Event::Data));
            }
            if fin {
                self.pending_events.push_back((stream_id, Event::Finished));
            }
        } else if !data.is_empty() || fin {
            webtransport.pending_streams.insert(stream_id);
        }
        Ok(())
    }

    /// Apply the final response of a CONNECT to its session. Any other stream is ignored.
    pub(super) fn settle_webtransport_session(
        &mut self,
        conn: &mut Transport,
        stream_id: u64,
        response: &[Header],
    ) -> Result<(), Error> {
        let is_session = self
            .webtransport
            .as_ref()
            .is_some_and(|webtransport| webtransport.sessions.contains_key(&stream_id));
        if !is_session {
            return Ok(());
        }
        match Self::masque_response_status(response) {
            Some(status) if (200..300).contains(&status) => {
                self.establish_webtransport_session(conn, stream_id)?;
            }
            Some(status) if status >= 300 => {
                self.reset_webtransport_streams_of(conn, stream_id)?;
                self.forget_webtransport_stream(stream_id);
            }
            _ => {}
        }
        Ok(())
    }

    /// Request a session from a peer that supports it. Nothing is sent otherwise.
    pub fn open_webtransport_session(
        &mut self,
        conn: &mut Transport,
        authority: &str,
        path: &str,
        origin: Option<&str>,
    ) -> Result<u64, Error> {
        if self.is_server {
            return Err(Error::StreamCreationError);
        }
        if self.negotiated_webtransport()?.sessions.len() >= MAX_SESSIONS {
            return Err(Error::ExcessiveLoad);
        }
        let mut headers = vec![
            Header::new(b":method", b"CONNECT"),
            Header::new(b":protocol", CONNECT_PROTOCOL),
            Header::new(b":scheme", b"https"),
            Header::new(b":authority", authority.as_bytes()),
            Header::new(b":path", path.as_bytes()),
        ];
        headers.extend(origin.map(|origin| Header::new(b"origin", origin.as_bytes())));
        let session_id = self.send_request(conn, &headers, false)?;
        self.register_webtransport_session(session_id)?;
        Ok(session_id)
    }

    /// Accept a session that the client requested. It can be accepted only once.
    pub fn accept_webtransport_session(
        &mut self,
        conn: &mut Transport,
        session_id: u64,
    ) -> Result<(), Error> {
        if !self.is_server {
            return Err(Error::SettingsError);
        }
        let sessions = &self.negotiated_webtransport()?.sessions;
        if sessions.get(&session_id).ok_or(Error::IdError)?.established {
            return Err(Error::FrameUnexpected);
        }
        self.send_response(conn, session_id, &[Header::new(b":status", b"200")], false)
    }

    /// Whether this endpoint may still write on a bidirectional data stream. Its registration has
    /// to outlive the data of the peer, or no reply could follow.
    pub(super) fn webtransport_reply_is_open(&self, stream_id: u64) -> bool {
        stream_id & 0x02 == 0
            && self.webtransport_session_of(stream_id).is_some()
            && self.streams.get(&stream_id).is_some_and(|stream| !stream.fin_sent)
    }

    /// Whether this endpoint finished its own unidirectional data stream. The peer never answers
    /// on it, so nothing else would end its registration.
    pub(super) fn webtransport_one_way_stream_is_sent(&self, stream_id: u64) -> bool {
        stream_id & 0x02 != 0
            && self.webtransport_session_of(stream_id).is_some()
            && self.streams.get(&stream_id).is_some_and(|stream| stream.fin_sent)
    }

    /// Write more bytes on an open bidirectional data stream, whoever opened it.
    ///
    /// Either all of `data` is taken or nothing. `Error::Done` means that flow control or the
    /// credit of the session blocks it now, and the same call can be repeated later.
    pub fn write_webtransport_stream(
        &mut self,
        conn: &mut Transport,
        stream_id: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), Error> {
        if !self.webtransport_reply_is_open(stream_id) {
            return Err(Error::IdError);
        }
        if data.len() > MAX_BUFFERED_H3_FRAME {
            return Err(Error::ExcessiveLoad);
        }
        let webtransport = self.negotiated_webtransport()?;
        let session_id = webtransport.session_of_stream.get(&stream_id).ok_or(Error::IdError)?;
        let session = webtransport.sessions.get_mut(session_id).ok_or(Error::IdError)?;
        if !session.established {
            return Err(Error::FrameUnexpected);
        }
        let mut used = session.used_by_us;
        used.use_data(data.len(), &session.granted_to_us).map_err(|_| Error::Done)?;
        let sent = conn.stream_send(stream_id, data, fin).map_err(|error| match error {
            crate::error::ConnectionError::FlowControl => Error::Done,
            _ => Error::InternalError,
        })?;
        if sent != data.len() {
            return Err(Error::InternalError);
        }
        session.used_by_us = used;
        let stream = self.streams.get_mut(&stream_id).ok_or(Error::IdError)?;
        stream.sent_bytes += sent;
        stream.fin_sent = fin;
        if fin {
            self.finished_streams.insert(stream_id);
        }
        Ok(())
    }

    /// Open a data stream in an established session and send its first bytes.
    pub fn send_webtransport_stream(
        &mut self,
        conn: &mut Transport,
        session_id: u64,
        kind: StreamKind,
        data: &[u8],
        fin: bool,
    ) -> Result<u64, Error> {
        let webtransport = self.negotiated_webtransport()?;
        let session = webtransport.sessions.get(&session_id).ok_or(Error::IdError)?;
        if !session.established {
            return Err(Error::FrameUnexpected);
        }
        let mut used = session.used_by_us;
        used.use_stream(kind, &session.granted_to_us)?;
        used.use_data(data.len(), &session.granted_to_us)?;
        if data.len() > MAX_BUFFERED_H3_FRAME {
            return Err(Error::ExcessiveLoad);
        }

        let (next_stream_id, signal) = match kind {
            StreamKind::Unidirectional => {
                (&mut self.next_uni_stream_id, UNIDIRECTIONAL_STREAM_TYPE)
            }
            StreamKind::Bidirectional => (&mut self.next_stream_id, BIDIRECTIONAL_SIGNAL),
        };
        let stream_id = *next_stream_id;
        let following_stream_id = stream_id.checked_add(4).ok_or(Error::StreamCreationError)?;
        let mut payload = Vec::with_capacity(data.len().saturating_add(16));
        Self::encode_varint(signal, &mut payload);
        Self::encode_varint(session_id, &mut payload);
        payload.extend_from_slice(data);
        let sent =
            conn.stream_send(stream_id, &payload, fin).map_err(|_| Error::StreamCreationError)?;
        if sent != payload.len() {
            return Err(Error::InternalError);
        }
        *next_stream_id = following_stream_id;

        let webtransport = self.negotiated_webtransport()?;
        webtransport.sessions.get_mut(&session_id).ok_or(Error::IdError)?.used_by_us = used;
        webtransport.session_of_stream.insert(stream_id, session_id);
        self.streams.insert(
            stream_id,
            StreamState {
                _headers: Vec::new(),
                body_buffer: Vec::new(),
                frame_buffer: Vec::new(),
                _received_bytes: 0,
                _stream_type: StreamType::Request,
                sent_bytes: sent,
                fin_sent: fin,
                fin_received: false,
                masque_established: false,
                masque_capsule_buffer: Vec::new(),
                settings_received: false,
                receive_message_state: ReceiveMessageState::AwaitingHeaders,
            },
        );
        if fin {
            self.finished_streams.insert(stream_id);
        }
        Ok(stream_id)
    }
}
