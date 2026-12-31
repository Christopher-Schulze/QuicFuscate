//! Who may open a session, and what happens to data that arrives before or after it
//! (draft-ietf-webtrans-http3-16 sections 3.2 and 4.6).

use super::*;

/// A data stream was refused because its session never came.
pub(in super::super) const WT_BUFFERED_STREAM_REJECTED: u64 = 0x3994_bd84;
/// Most that one stream may send ahead of its session.
const MAX_EARLY_BYTES: usize = 64 * 1024;

/// One resource of a server that accepts sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct Service {
    pub(in super::super) authority: String,
    pub(in super::super) path: String,
    /// Web origins that may connect, for example `https://app.example.com`.
    pub(in super::super) origins: Vec<String>,
    /// Whether a client that is no browser and sends no origin may connect.
    pub(in super::super) allow_without_origin: bool,
}

/// `:443` is the default of https and names the same authority.
fn same_authority(left: &[u8], right: &[u8]) -> bool {
    let plain = |authority: &[u8]| -> Vec<u8> {
        authority.strip_suffix(b":443").unwrap_or(authority).to_ascii_lowercase()
    };
    plain(left) == plain(right)
}

impl WebTransport {
    /// Check a CONNECT request for a session. `Err` is the status that refuses it.
    fn admit(&self, headers: &[Header]) -> Result<(), u16> {
        const BAD_REQUEST: u16 = 400;
        let value = |name| Connection::unique_header_value(headers, name).map_err(|_| BAD_REQUEST);
        let https = value(b":scheme")?.is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"https"));
        let (Some(authority), Some(path)) = (value(b":authority")?, value(b":path")?) else {
            return Err(BAD_REQUEST);
        };
        if !https || value(b":method")? != Some(b"CONNECT") {
            return Err(BAD_REQUEST);
        }
        let service = self
            .services
            .iter()
            .find(|service| {
                same_authority(service.authority.as_bytes(), authority)
                    && service.path.as_bytes() == path
            })
            .ok_or(404u16)?;
        let allowed = match value(b"origin")? {
            Some(origin) => service
                .origins
                .iter()
                .any(|allowed| allowed.as_bytes().eq_ignore_ascii_case(origin)),
            None => service.allow_without_origin,
        };
        if !allowed {
            return Err(403);
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return Err(429);
        }
        Ok(())
    }
}

impl Connection {
    /// Follow received headers: a server learns of new sessions, a client of their answer.
    /// `true` if the request was refused, then the application never hears of it.
    pub(in super::super) fn track_received_webtransport_headers(
        &mut self,
        conn: &mut Transport,
        stream_id: u64,
        headers: &[Header],
    ) -> Result<bool, Error> {
        let is_request = self
            .streams
            .get(&stream_id)
            .is_some_and(|stream| stream._stream_type == StreamType::Request);
        let supported = self.peer_supports_webtransport();
        let Some(webtransport) = self.webtransport.as_mut() else {
            return Ok(false);
        };
        if !self.is_server {
            self.settle_webtransport_session(conn, stream_id, headers)?;
            return Ok(false);
        }
        if !is_request || webtransport.sessions.contains_key(&stream_id) {
            return Ok(false);
        }
        webtransport.newest_request = webtransport.newest_request.max(Some(stream_id));
        let wanted = headers
            .iter()
            .any(|header| header.name() == b":protocol" && header.value() == CONNECT_PROTOCOL);
        if !wanted {
            self.reject_early_webtransport_streams(conn, stream_id)?;
            return Ok(false);
        }
        let verdict = if supported { webtransport.admit(headers) } else { Err(400) };
        if let Err(status) = verdict {
            let status = status.to_string();
            let response = [Header::new(b":status", status.as_bytes())];
            self.send_response(conn, stream_id, &response, true)?;
            self.reject_early_webtransport_streams(conn, stream_id)?;
            return Ok(true);
        }
        self.register_webtransport_session(stream_id)?;
        self.adopt_early_webtransport_streams(conn, stream_id)?;
        Ok(false)
    }

    /// Data streams of a session in the order of their IDs, also if it did not start yet.
    pub(super) fn webtransport_streams_of(&self, session_id: u64) -> Vec<u64> {
        self.webtransport.as_ref().map_or_else(Vec::new, |webtransport| {
            let mut streams: Vec<u64> = webtransport
                .session_of_stream
                .iter()
                .filter(|(_, owner)| **owner == session_id)
                .map(|(stream_id, _)| *stream_id)
                .collect();
            streams.sort_unstable();
            streams
        })
    }

    /// Keep a stream whose session may still come. `false` if it was turned away.
    pub(super) fn keep_early_webtransport_stream(
        &mut self,
        conn: &mut Transport,
        stream_id: u64,
        session_id: u64,
    ) -> Result<bool, Error> {
        // A client knows every session that ever existed. No stream carries itself.
        if session_id == stream_id || (!self.is_server && session_id >= self.next_stream_id) {
            return Err(Error::IdError);
        }
        let is_server = self.is_server;
        let webtransport = self.webtransport.as_mut().ok_or(Error::SettingsError)?;
        let may_follow = is_server && webtransport.newest_request.is_none_or(|id| session_id > id);
        webtransport.session_of_stream.insert(stream_id, session_id);
        if may_follow && webtransport.pending_streams.len() < MAX_PENDING_STREAMS {
            webtransport.pending_streams.insert(stream_id);
            return Ok(true);
        }
        let code = if may_follow { WT_BUFFERED_STREAM_REJECTED } else { WT_SESSION_GONE };
        self.abandon_webtransport_stream(conn, stream_id, code)?;
        Ok(false)
    }

    pub(super) fn receive_early_webtransport_data(
        &mut self,
        conn: &mut Transport,
        stream_id: u64,
        data: &[u8],
        fin: bool,
    ) -> Result<(), Error> {
        let stream = self.streams.get_mut(&stream_id).ok_or(Error::IdError)?;
        if stream.body_buffer.len() + data.len() > MAX_EARLY_BYTES {
            return self.abandon_webtransport_stream(conn, stream_id, WT_BUFFERED_STREAM_REJECTED);
        }
        stream.body_buffer.extend_from_slice(data);
        stream._received_bytes += data.len();
        stream.fin_received |= fin;
        Ok(())
    }

    /// The session came: its early streams count now and are published once it is accepted.
    fn adopt_early_webtransport_streams(
        &mut self,
        conn: &mut Transport,
        session_id: u64,
    ) -> Result<(), Error> {
        for stream_id in self.webtransport_streams_of(session_id) {
            let bytes = self.streams.get(&stream_id).map_or(0, |stream| stream._received_bytes);
            let kind = if stream_id & 0x02 != 0 {
                StreamKind::Unidirectional
            } else {
                StreamKind::Bidirectional
            };
            let session = self
                .webtransport
                .as_mut()
                .and_then(|state| state.sessions.get_mut(&session_id))
                .ok_or(Error::IdError)?;
            let granted = session.granted_to_peer;
            if session.used_by_peer.use_stream(kind, &granted).is_err()
                || session.used_by_peer.use_data(bytes, &granted).is_err()
            {
                return self.abort_webtransport_session(conn, session_id, WT_FLOW_CONTROL_ERROR);
            }
        }
        Ok(())
    }

    fn reject_early_webtransport_streams(
        &mut self,
        conn: &mut Transport,
        session_id: u64,
    ) -> Result<(), Error> {
        for stream_id in self.webtransport_streams_of(session_id) {
            self.abandon_webtransport_stream(conn, stream_id, WT_BUFFERED_STREAM_REJECTED)?;
        }
        Ok(())
    }

    /// Give both directions of a data stream up. Bytes on their way are dropped later, because
    /// they would look like the start of a new stream.
    pub(super) fn abandon_webtransport_stream(
        &mut self,
        conn: &mut Transport,
        stream_id: u64,
        code: u64,
    ) -> Result<(), Error> {
        let opened_by_us = (stream_id & 0x01 == 1) == self.is_server;
        let one_way = stream_id & 0x02 != 0;
        let still_receives = (!one_way || !opened_by_us)
            && self.streams.get(&stream_id).is_some_and(|stream| !stream.fin_received);
        if !one_way || opened_by_us {
            conn.on_stop_sending(stream_id, code).map_err(|_| Error::InternalError)?;
        }
        if still_receives {
            conn.stop_receiving(stream_id, code);
        }
        self.streams.remove(&stream_id);
        self.finished_streams.remove(&stream_id);
        self.pending_events.retain(|(event_stream_id, _)| *event_stream_id != stream_id);
        if let Some(webtransport) = self.webtransport.as_mut() {
            webtransport.session_of_stream.remove(&stream_id);
            webtransport.pending_streams.remove(&stream_id);
            if still_receives {
                webtransport.abandoned.insert(stream_id);
            }
        }
        Ok(())
    }

    /// Forget a request that was refused. `fin` tells whether the client already finished it.
    pub(in super::super) fn drop_refused_webtransport_request(
        &mut self,
        stream_id: u64,
        fin: bool,
    ) {
        self.streams.remove(&stream_id);
        self.finished_streams.remove(&stream_id);
        if self.peer_request_stream_id == Some(stream_id) {
            self.peer_request_stream_id = None;
        }
        if let Some(webtransport) = self.webtransport.as_mut().filter(|_| !fin) {
            webtransport.abandoned.insert(stream_id);
        }
    }

    /// Whether these bytes belong to an abandoned stream. `ended` forgets it for good.
    pub(in super::super) fn drop_abandoned_webtransport_data(
        &mut self,
        stream_id: u64,
        ended: bool,
    ) -> bool {
        self.webtransport.as_mut().is_some_and(|webtransport| {
            if ended {
                webtransport.abandoned.remove(&stream_id)
            } else {
                webtransport.abandoned.contains(&stream_id)
            }
        })
    }
}
