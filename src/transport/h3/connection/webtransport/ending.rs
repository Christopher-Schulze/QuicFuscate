//! How data streams and sessions end (draft-ietf-webtrans-http3-16 sections 4.4 and 6).

use super::*;

pub(in super::super) const WT_CLOSE_SESSION: u64 = 0x2843;
/// A malformed message, here a capsule (RFC 9114 section 8.1).
pub(in super::super) const H3_MESSAGE_ERROR: u64 = 0x10e;
const FIRST_APPLICATION_ERROR: u64 = 0x52e4_a40f_a8db;
const LAST_APPLICATION_ERROR: u64 = 0x52e5_ac98_3162;
const MAX_REASON_LEN: usize = 1024;

/// Why a session ended, in the words of the application.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in super::super) struct Closure {
    pub(in super::super) code: u32,
    pub(in super::super) reason: String,
}

impl Closure {
    pub(super) fn parse(payload: &[u8]) -> Result<Self, Error> {
        let (code, reason) = payload.split_first_chunk::<4>().ok_or(Error::InternalError)?;
        if reason.len() > MAX_REASON_LEN {
            return Err(Error::InternalError);
        }
        let reason = std::str::from_utf8(reason).map_err(|_| Error::InternalError)?;
        Ok(Self { code: u32::from_be_bytes(*code), reason: reason.to_owned() })
    }

    fn encode(&self) -> Vec<u8> {
        let mut end = self.reason.len().min(MAX_REASON_LEN);
        while !self.reason.is_char_boundary(end) {
            end -= 1;
        }
        let payload = [&self.code.to_be_bytes()[..], &self.reason.as_bytes()[..end]].concat();
        Connection::encode_capsule(WT_CLOSE_SESSION, &payload)
    }
}

/// HTTP/3 error code of an application error. It skips the reserved code points.
pub(in super::super) fn application_error_to_http3(code: u32) -> u64 {
    let code = u64::from(code);
    FIRST_APPLICATION_ERROR + code + code / 0x1e
}

/// Application error of an HTTP/3 error code, or `None` if it is none.
pub(in super::super) fn application_error_from_http3(code: u64) -> Option<u32> {
    let in_range = (FIRST_APPLICATION_ERROR..=LAST_APPLICATION_ERROR).contains(&code);
    if !in_range || (code - 0x21).is_multiple_of(0x1f) {
        return None;
    }
    let shifted = code - FIRST_APPLICATION_ERROR;
    u32::try_from(shifted - shifted / 0x1f).ok()
}

/// Bytes in front of the data: the signal or stream type, both two bytes, and the session ID.
pub(super) fn webtransport_header_len(session_id: u64) -> u64 {
    let mut encoded = Vec::new();
    Connection::encode_varint(session_id, &mut encoded);
    2 + encoded.len() as u64
}

impl Connection {
    /// Stop sending on a data stream. The peer still learns which session it belonged to.
    /// `Error::Done` if the start of the stream has not left yet.
    pub(in super::super) fn reset_webtransport_stream(
        &mut self,
        conn: &mut Transport,
        stream_id: u64,
        code: u32,
    ) -> Result<(), Error> {
        let session_id = self.webtransport_session_of(stream_id).ok_or(Error::IdError)?;
        let opened_by_us = (stream_id & 0x01 == 1) == self.is_server;
        if stream_id & 0x02 != 0 && !opened_by_us {
            return Err(Error::IdError);
        }
        let reliable = if opened_by_us { webtransport_header_len(session_id) } else { 0 };
        let final_size = conn
            .reset_stream_at(stream_id, application_error_to_http3(code), reliable)
            .map_err(|error| match error {
                crate::error::ConnectionError::Done => Error::Done,
                _ => Error::InternalError,
            })?;
        let stream = self.streams.get_mut(&stream_id).ok_or(Error::IdError)?;
        stream.fin_sent = true;
        // The peer counts the final size, so what never left costs no credit either.
        let unsent = (stream.sent_bytes as u64).saturating_sub(final_size);
        let session =
            self.webtransport.as_mut().and_then(|state| state.sessions.get_mut(&session_id));
        if let Some(session) = session {
            session.used_by_us.data_bytes -= unsent;
        }
        Ok(())
    }

    /// End an established session and tell the peer why.
    pub(in super::super) fn close_webtransport_session(
        &mut self,
        conn: &mut Transport,
        session_id: u64,
        closure: &Closure,
    ) -> Result<(), Error> {
        if !self.webtransport_session_established(session_id) {
            return Err(Error::IdError);
        }
        self.send_body(conn, session_id, &closure.encode(), true)?;
        self.reset_webtransport_streams_of(conn, session_id)?;
        self.forget_webtransport_stream(session_id);
        // The caller knows why.
        if let Some(webtransport) = self.webtransport.as_mut() {
            webtransport.closed.retain(|(closed, _)| *closed != session_id);
        }
        Ok(())
    }

    /// The peer closed the session: end our half of it as well.
    pub(super) fn finish_webtransport_session(
        &mut self,
        conn: &mut Transport,
        session_id: u64,
        closure: Closure,
    ) -> Result<(), Error> {
        let session =
            self.webtransport.as_mut().and_then(|state| state.sessions.get_mut(&session_id));
        if let Some(session) = session {
            session.closure = closure;
        }
        self.reset_webtransport_streams_of(conn, session_id)?;
        conn.stream_send(session_id, &[], true).map_err(|_| Error::InternalError)?;
        self.forget_webtransport_stream(session_id);
        Ok(())
    }

    /// Next session that the peer ended, and why.
    pub(in super::super) fn next_closed_webtransport_session(&mut self) -> Option<(u64, Closure)> {
        self.webtransport.as_mut()?.closed.pop_front()
    }
}
