//! Session flow control (draft-ietf-webtrans-http3-16 section 5): both endpoints extend the
//! credit of a session with capsules on its CONNECT stream.

use super::*;

pub(in super::super) const WT_MAX_DATA: u64 = 0x190B_4D3D;
/// Exists over HTTP/2 only and is prohibited here, like [`WT_STREAM_DATA_BLOCKED`].
const WT_MAX_STREAM_DATA: u64 = 0x190B_4D3E;
pub(in super::super) const WT_MAX_STREAMS_BIDI: u64 = 0x190B_4D3F;
pub(in super::super) const WT_MAX_STREAMS_UNI: u64 = 0x190B_4D40;
const WT_STREAM_DATA_BLOCKED: u64 = 0x190B_4D42;
const WT_STREAMS_BLOCKED_BIDI: u64 = 0x190B_4D43;
const WT_STREAMS_BLOCKED_UNI: u64 = 0x190B_4D44;
/// The session broke a flow control rule.
pub(in super::super) const WT_FLOW_CONTROL_ERROR: u64 = 0x045d_4487;
/// A data stream ends because its session ended.
pub(in super::super) const WT_SESSION_GONE: u64 = 0x170d_7b68;

/// Replace `granted` once half of `window` is used up, so the peer never waits for a round trip.
fn next_grant(granted: u64, consumed: u64, window: u64) -> Option<u64> {
    (granted.saturating_sub(consumed) <= window / 2).then(|| consumed + window)
}

/// Raise a limit of the peer. The capsules arrive in order, so a limit never stays or falls.
fn raise(limit: &mut u64, value: u64) -> Result<(), Error> {
    if value <= *limit {
        return Err(Error::ExcessiveLoad);
    }
    *limit = value;
    Ok(())
}

impl Session {
    fn apply_capsule(&mut self, capsule_type: u64, payload: &[u8]) -> Result<(), Error> {
        let value = || match Connection::decode_varint(payload) {
            Ok((value, length)) if length == payload.len() => Ok(value),
            _ => Err(Error::FrameError),
        };
        let streams = || {
            value().and_then(|count| {
                if count > MAX_STREAM_CREDIT {
                    Err(Error::ExcessiveLoad)
                } else {
                    Ok(count)
                }
            })
        };
        let granted = &mut self.granted_to_us;
        match capsule_type {
            WT_MAX_DATA => raise(&mut granted.data_bytes, value()?),
            WT_MAX_STREAMS_BIDI => raise(&mut granted.bidirectional_streams, streams()?),
            WT_MAX_STREAMS_UNI => raise(&mut granted.unidirectional_streams, streams()?),
            WT_STREAMS_BLOCKED_BIDI | WT_STREAMS_BLOCKED_UNI => streams().map(drop),
            WT_MAX_STREAM_DATA | WT_STREAM_DATA_BLOCKED => Err(Error::FrameUnexpected),
            // An unknown capsule is skipped (RFC 9297 section 3.2).
            _ => Ok(()),
        }
    }

    /// Limits that are due, as capsule types with their new values.
    fn due_grants(&self) -> impl Iterator<Item = (u64, u64)> {
        let (granted, consumed) = (self.granted_to_peer, self.consumed);
        [
            (WT_MAX_DATA, granted.data_bytes, consumed.data_bytes, LOCAL_CREDIT.data_bytes),
            (
                WT_MAX_STREAMS_BIDI,
                granted.bidirectional_streams,
                consumed.bidirectional_streams,
                LOCAL_CREDIT.bidirectional_streams,
            ),
            (
                WT_MAX_STREAMS_UNI,
                granted.unidirectional_streams,
                consumed.unidirectional_streams,
                LOCAL_CREDIT.unidirectional_streams,
            ),
        ]
        .into_iter()
        .filter_map(|(capsule, granted, consumed, window)| {
            next_grant(granted, consumed, window).map(|value| (capsule, value))
        })
    }

    fn record_grant(&mut self, capsule_type: u64, value: u64) {
        match capsule_type {
            WT_MAX_DATA => self.granted_to_peer.data_bytes = value,
            WT_MAX_STREAMS_BIDI => self.granted_to_peer.bidirectional_streams = value,
            _ => self.granted_to_peer.unidirectional_streams = value,
        }
    }
}

impl Connection {
    /// Take the DATA of a CONNECT stream as capsules. `false` if the stream is no session.
    pub(in super::super) fn receive_webtransport_capsules(
        &mut self,
        conn: &mut Transport,
        session_id: u64,
        data: &[u8],
    ) -> Result<bool, Error> {
        let Some(session) =
            self.webtransport.as_mut().and_then(|state| state.sessions.get_mut(&session_id))
        else {
            return Ok(false);
        };
        if session.capsules.len() + data.len() > MAX_BUFFERED_H3_FRAME {
            return Err(Error::ExcessiveLoad);
        }
        session.capsules.extend_from_slice(data);
        let outcome = Self::decode_masque_capsules(&mut session.capsules).and_then(|capsules| {
            for (kind, payload) in capsules {
                if kind == WT_CLOSE_SESSION {
                    return Closure::parse(&payload).map(Some);
                }
                session.apply_capsule(kind, &payload)?;
            }
            Ok(None)
        });
        match outcome {
            Ok(None) => {}
            Ok(Some(closure)) => self.finish_webtransport_session(conn, session_id, closure)?,
            Err(Error::InternalError) => {
                self.abort_webtransport_session(conn, session_id, H3_MESSAGE_ERROR)?;
            }
            Err(_) => self.abort_webtransport_session(conn, session_id, WT_FLOW_CONTROL_ERROR)?,
        }
        Ok(true)
    }

    /// End a session after an error of the peer. The HTTP/3 connection goes on.
    pub(super) fn abort_webtransport_session(
        &mut self,
        conn: &mut Transport,
        session_id: u64,
        error_code: u64,
    ) -> Result<(), Error> {
        self.reset_webtransport_streams_of(conn, session_id)?;
        conn.on_stop_sending(session_id, error_code).map_err(|_| Error::InternalError)?;
        self.forget_webtransport_stream(session_id);
        // The event says more than a regular end.
        if let Some(webtransport) = self.webtransport.as_mut() {
            webtransport.closed.retain(|(closed, _)| *closed != session_id);
        }
        self.pending_events.push_back((session_id, Event::Reset(error_code)));
        Ok(())
    }

    /// Reset our half of every data stream, because its session is over.
    pub(super) fn reset_webtransport_streams_of(
        &mut self,
        conn: &mut Transport,
        session_id: u64,
    ) -> Result<(), Error> {
        if let Some(webtransport) = self.webtransport.as_ref() {
            let one_way_from_peer =
                |stream_id: u64| stream_id & 0x02 != 0 && (stream_id & 0x01 == 0) == self.is_server;
            for (&stream_id, _) in
                webtransport.session_of_stream.iter().filter(|(_, owner)| **owner == session_id)
            {
                if !one_way_from_peer(stream_id) {
                    conn.on_stop_sending(stream_id, WT_SESSION_GONE)
                        .map_err(|_| Error::InternalError)?;
                }
            }
        }
        Ok(())
    }

    /// Count a data stream that the peer reset. Bytes that never arrived used credit as well, or
    /// both endpoints would disagree about the rest.
    pub(in super::super) fn settle_reset_webtransport_stream(
        &mut self,
        conn: &mut Transport,
        stream_id: u64,
        final_size: u64,
    ) -> Result<(), Error> {
        let Some(session_id) = self.webtransport_session_of(stream_id) else {
            return Ok(());
        };
        let Some(stream) = self.streams.get(&stream_id) else {
            return Ok(());
        };
        let unread = stream.body_buffer.len();
        let sent_by_us = (stream_id & 0x01 == 1) == self.is_server;
        // The header belongs to whoever opened the stream.
        let header = if sent_by_us { 0 } else { webtransport_header_len(session_id) };
        let missing = final_size.saturating_sub(header + stream._received_bytes as u64) as usize;
        let session = self
            .webtransport
            .as_mut()
            .and_then(|state| state.sessions.get_mut(&session_id))
            .ok_or(Error::IdError)?;
        if session.used_by_peer.use_data(missing, &session.granted_to_peer).is_err() {
            return self.abort_webtransport_session(conn, session_id, WT_FLOW_CONTROL_ERROR);
        }
        session.consumed.data_bytes += (unread + missing) as u64;
        Ok(())
    }

    /// Give the credit of `bytes` back that the application read from a data stream.
    pub(in super::super) fn credit_webtransport_data(&mut self, stream_id: u64, bytes: usize) {
        if let Some(webtransport) = self.webtransport.as_mut() {
            let session = webtransport
                .session_of_stream
                .get(&stream_id)
                .and_then(|session_id| webtransport.sessions.get_mut(session_id));
            if let Some(session) = session {
                session.consumed.data_bytes += bytes as u64;
            }
        }
    }

    /// Send the limits that are due. A blocked CONNECT stream gets them with a later poll.
    pub(in super::super) fn send_webtransport_credit(&mut self, conn: &mut Transport) {
        let Some(webtransport) = self.webtransport.as_ref() else {
            return;
        };
        let due: Vec<(u64, u64, u64)> = webtransport
            .sessions
            .iter()
            .filter(|(_, session)| session.established)
            .flat_map(|(&id, session)| {
                session.due_grants().map(move |(kind, value)| (id, kind, value))
            })
            .collect();
        for (session_id, capsule_type, value) in due {
            let mut payload = Vec::new();
            Self::encode_varint(value, &mut payload);
            let capsule = Self::encode_capsule(capsule_type, &payload);
            if self.send_body(conn, session_id, &capsule, false).is_err() {
                continue;
            }
            if let Some(session) =
                self.webtransport.as_mut().and_then(|state| state.sessions.get_mut(&session_id))
            {
                session.record_grant(capsule_type, value);
            }
        }
    }
}
