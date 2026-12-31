//! Datagrams of a session (draft-ietf-webtrans-http3-16 section 4.5, RFC 9297 section 2.1).

use super::*;

impl Connection {
    /// Send one unreliable message in an established session. `Error::Done` if it finds no place.
    pub(in super::super) fn send_webtransport_datagram(
        &mut self,
        conn: &mut Transport,
        session_id: u64,
        data: &[u8],
    ) -> Result<(), Error> {
        if !self.webtransport_session_established(session_id) {
            return Err(Error::IdError);
        }
        let mut quarter_stream_id = Vec::new();
        Self::encode_varint(session_id / 4, &mut quarter_stream_id);
        conn.dgram_send_parts(&quarter_stream_id, data).map_err(|_| Error::Done)
    }

    /// Find the session of a received QUIC DATAGRAM. `None` if it belongs to none that is open,
    /// then the datagram is dropped or concerns another protocol.
    pub(in super::super) fn webtransport_datagram<'a>(
        &self,
        datagram: &'a [u8],
    ) -> Result<Option<(u64, &'a [u8])>, Error> {
        // RFC 9297 section 2.1: too short or beyond the largest stream is a connection error.
        let (quarter, length) = Self::decode_varint(datagram).map_err(|_| Error::FrameError)?;
        if quarter >= 1 << 60 {
            return Err(Error::FrameError);
        }
        let session_id = quarter * 4;
        let open = self.webtransport_session_established(session_id);
        Ok(open.then(|| (session_id, &datagram[length..])))
    }
}
