//! Stream limits and stream lifetime (RFC 9000 sections 2 to 4).

use super::*;
use crate::error::ConnectionError;

const FLOW_CONTROL_ERROR: u64 = 0x03;
const STREAM_LIMIT_ERROR: u64 = 0x04;
const STREAM_STATE_ERROR: u64 = 0x05;
const FINAL_SIZE_ERROR: u64 = 0x06;
const FRAME_ENCODING_ERROR: u64 = 0x07;
/// Largest stream count that fits a stream ID.
const MAX_STREAM_COUNT: u64 = 1 << 60;

/// Index of unidirectional streams in per-type counters; 0 is bidirectional.
const UNI: usize = 1;

/// What one endpoint allows the other in its transport parameters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Grant {
    pub(super) data: u64,
    /// Per bidirectional stream that the granting endpoint opens itself.
    pub(super) own_bidi: u64,
    /// Per bidirectional stream that the other endpoint opens.
    pub(super) foreign_bidi: u64,
    pub(super) uni: u64,
    /// Number of streams the other endpoint may open, by type.
    pub(super) streams: [u64; 2],
    /// The other endpoint may send RESET_STREAM_AT.
    pub(super) reliable_reset: bool,
    /// Largest DATAGRAM frame that the other endpoint may send. Zero means none.
    pub(super) datagram_size: u64,
}

impl Grant {
    fn from_config(config: &Config) -> Self {
        Self {
            data: config.initial_max_data,
            own_bidi: config.initial_max_stream_data_bidi_local,
            foreign_bidi: config.initial_max_stream_data_bidi_remote,
            uni: config.initial_max_stream_data_uni,
            streams: [config.initial_max_streams_bidi, config.initial_max_streams_uni],
            reliable_reset: false,
            datagram_size: 0,
        }
    }

    /// Record one integer transport parameter. An absent one stays zero.
    pub(super) fn set(&mut self, parameter_id: u64, value: u64) -> Result<(), ConnectionError> {
        match parameter_id {
            0x04 => self.data = value,
            0x05 => self.own_bidi = value,
            0x06 => self.foreign_bidi = value,
            0x07 => self.uni = value,
            0x08 | 0x09 if value > MAX_STREAM_COUNT => return Err(ConnectionError::InvalidPacket),
            0x08 => self.streams[0] = value,
            0x09 => self.streams[UNI] = value,
            0x20 => self.datagram_size = value,
            _ => {}
        }
        Ok(())
    }

    fn stream_data(&self, stream_id: u64, granter_opened_it: bool) -> u64 {
        match (stream_type(stream_id), granter_opened_it) {
            (UNI, _) => self.uni,
            (_, true) => self.own_bidi,
            (_, false) => self.foreign_bidi,
        }
    }
}

/// Streams of one endpoint, by type.
#[derive(Clone, Copy, Debug)]
struct Opener {
    /// Streams opened so far. Opening a stream opens all lower ones as well.
    opened: [u64; 2],
    allowed: [u64; 2],
}

#[derive(Debug)]
pub(super) struct StreamLimits {
    /// What we allow the peer.
    ours: Grant,
    /// What the peer allows us.
    theirs: Grant,
    own: Opener,
    peer: Opener,
    /// Freed streams of the peer. Each one is worth a new one.
    peer_finished: [u64; 2],
}

/// The half of a stream that a received frame is about.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Half {
    Send,
    Receive,
}

const fn stream_type(stream_id: u64) -> usize {
    (stream_id >> 1 & 1) as usize
}

impl StreamLimits {
    /// Both sides start from our configuration until the handshake replaces it.
    pub(super) fn new(config: &Config) -> Self {
        let grant = Grant::from_config(config);
        let opener = Opener { opened: [0; 2], allowed: grant.streams };
        Self { ours: grant, theirs: grant, own: opener, peer: opener, peer_finished: [0; 2] }
    }
}

impl Connection {
    fn is_own_stream(&self, stream_id: u64) -> bool {
        (stream_id & 1 == 1) == self.is_server
    }

    /// Enforce what our transport parameters really advertise. The browser
    /// persona defines them, not the configuration.
    pub(super) fn adopt_own_grant(&mut self, grant: Grant) {
        self.stream_limits.ours = grant;
        self.stream_limits.peer.allowed = grant.streams;
        self.conn_max_data = grant.data;
        let is_server = self.is_server;
        for (stream_id, stream) in &mut self.streams {
            let own = (stream_id & 1 == 1) == is_server;
            stream.max_stream_data_rx = grant.stream_data(*stream_id, own);
        }
    }

    /// Apply what the authenticated peer allows.
    pub(super) fn apply_peer_grant(&mut self, grant: Grant) {
        self.stream_limits.theirs = grant;
        self.stream_limits.own.allowed = grant.streams;
        self.peer_max_data = grant.data.min(MAX_PEER_MAX_DATA);
        let is_server = self.is_server;
        for (stream_id, stream) in &mut self.streams {
            let own = (stream_id & 1 == 1) == is_server;
            stream.max_stream_data_tx = grant.stream_data(*stream_id, !own);
        }
    }

    /// Create `stream_id` and every lower stream of the same opener and type.
    fn open_streams_up_to(&mut self, stream_id: u64) {
        let own = self.is_own_stream(stream_id);
        let kind = stream_type(stream_id);
        let limits = &mut self.stream_limits;
        let opener = if own { &mut limits.own } else { &mut limits.peer };
        let first = opener.opened[kind];
        let end = (stream_id >> 2) + 1;
        opener.opened[kind] = end;
        for index in first..end {
            let stream_id = index << 2 | stream_id & 3;
            let mut stream = Stream::new(
                limits.ours.stream_data(stream_id, own),
                limits.theirs.stream_data(stream_id, !own),
            );
            stream.recv_done = kind == UNI && own;
            stream.send_done = kind == UNI && !own;
            self.streams.insert(stream_id, stream);
        }
    }

    /// Make sure that data can be queued on `stream_id`.
    pub(super) fn open_for_sending(&mut self, stream_id: u64) -> Result<(), ConnectionError> {
        if self.streams.contains_key(&stream_id) {
            return Ok(());
        }
        let kind = stream_type(stream_id);
        let index = stream_id >> 2;
        let own = &self.stream_limits.own;
        if !self.is_own_stream(stream_id) || index < own.opened[kind] {
            return Err(ConnectionError::InvalidStreamState(stream_id));
        }
        let limit = own.allowed[kind];
        if index >= limit {
            let frame = if kind == UNI {
                Frame::StreamsBlockedUni { limit }
            } else {
                Frame::StreamsBlockedBidi { limit }
            };
            Self::queue_control_frame(&mut self.pending_control, frame);
            return Err(ConnectionError::StreamLimit);
        }
        self.open_streams_up_to(stream_id);
        Ok(())
    }

    /// Check a peer frame against the stream it names and open a new peer
    /// stream. `false` means that the stream is finished: ignore the frame.
    fn admit_stream_frame(&mut self, stream_id: u64, half: Half) -> Result<bool, ConnectionError> {
        let own = self.is_own_stream(stream_id);
        let kind = stream_type(stream_id);
        let index = stream_id >> 2;
        let missing_half = kind == UNI && own == (half == Half::Receive);
        let opener = if own { &self.stream_limits.own } else { &self.stream_limits.peer };
        let is_new = index >= opener.opened[kind];
        if missing_half || (own && is_new) {
            let error = ConnectionError::InvalidStreamState(stream_id);
            return Err(self.fail_connection(error, STREAM_STATE_ERROR));
        }
        if is_new {
            if index >= opener.allowed[kind] {
                return Err(self.fail_connection(ConnectionError::StreamLimit, STREAM_LIMIT_ERROR));
            }
            self.open_streams_up_to(stream_id);
        }
        Ok(self.streams.contains_key(&stream_id))
    }

    /// Check a STREAM frame before it changes any state. `Some` is the number
    /// of bytes it adds, `None` tells the caller to ignore a late frame.
    pub(super) fn admit_stream_data(
        &mut self,
        stream_id: u64,
        offset: u64,
        length: usize,
        fin: bool,
    ) -> Result<Option<u64>, ConnectionError> {
        if !self.admit_stream_frame(stream_id, Half::Receive)? {
            return Ok(None);
        }
        let Some(stream) = self.streams.get(&stream_id).filter(|stream| !stream.recv_done) else {
            return Ok(None);
        };
        let end = offset.saturating_add(length as u64);
        let beyond_final_size = stream
            .recv_final_size
            .is_some_and(|final_size| end > final_size || (fin && end != final_size));
        let already_counted = stream.recv_reset.is_some();
        if beyond_final_size || (fin && end < stream.recv_off) {
            return Err(self.fail_connection(ConnectionError::FinalSize, FINAL_SIZE_ERROR));
        }
        // A reset with reliable bytes counted the whole stream at once.
        let added = if already_counted {
            0
        } else {
            Self::newly_covered_bytes(stream.recv_next, &stream.recv_frags, offset, end)
        };
        if end > stream.max_stream_data_rx
            || self.conn_bytes_recvd.saturating_add(added) > self.conn_max_data
        {
            return Err(self.fail_connection(ConnectionError::FlowControl, FLOW_CONTROL_ERROR));
        }
        Ok(Some(added))
    }

    pub(super) fn on_max_stream_data(
        &mut self,
        stream_id: u64,
        max: u64,
    ) -> Result<(), ConnectionError> {
        if self.admit_stream_frame(stream_id, Half::Send)? {
            if let Some(stream) = self.streams.get_mut(&stream_id) {
                stream.max_stream_data_tx = stream.max_stream_data_tx.max(max);
            }
        }
        Ok(())
    }

    pub(super) fn on_max_streams(&mut self, uni: bool, max: u64) -> Result<(), ConnectionError> {
        if max > MAX_STREAM_COUNT {
            return Err(self.fail_connection(ConnectionError::InvalidFrame, FRAME_ENCODING_ERROR));
        }
        let allowed = &mut self.stream_limits.own.allowed[usize::from(uni)];
        *allowed = max.max(*allowed);
        Ok(())
    }

    /// The peer gave up sending: drop what was not read and tell the application.
    pub(super) fn on_reset_stream(
        &mut self,
        stream_id: u64,
        error_code: u64,
        final_size: u64,
    ) -> Result<(), ConnectionError> {
        if !self.admit_stream_frame(stream_id, Half::Receive)? {
            return Ok(());
        }
        if self.fix_final_size(stream_id, error_code, final_size)? {
            self.end_receiving_by_reset(stream_id, error_code)?;
        }
        Ok(())
    }

    /// The peer gave up sending, but the application still gets the first bytes.
    pub(super) fn on_reset_stream_at(
        &mut self,
        stream_id: u64,
        error_code: u64,
        final_size: u64,
        reliable_size: u64,
    ) -> Result<(), ConnectionError> {
        if reliable_size > final_size {
            return Err(self.fail_connection(ConnectionError::InvalidFrame, FRAME_ENCODING_ERROR));
        }
        if reliable_size == 0 {
            return self.on_reset_stream(stream_id, error_code, final_size);
        }
        if !self.admit_stream_frame(stream_id, Half::Receive)?
            || !self.fix_final_size(stream_id, error_code, final_size)?
        {
            return Ok(());
        }
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            let known = stream.recv_reset.map_or(u64::MAX, |reset| reset.reliable_size);
            // Reordering may bring an older and larger promise last. The smallest one counts.
            let reliable_size = reliable_size.min(known);
            stream.recv_reset = Some(crate::transport::ReliableReset { error_code, reliable_size });
        }
        self.finish_reliable_reset(stream_id)
    }

    /// Check and count the final size that a reset announces. `false` if the receive half is
    /// already finished.
    fn fix_final_size(
        &mut self,
        stream_id: u64,
        error_code: u64,
        final_size: u64,
    ) -> Result<bool, ConnectionError> {
        let Some(stream) = self.streams.get_mut(&stream_id).filter(|stream| !stream.recv_done)
        else {
            return Ok(false);
        };
        if final_size < stream.recv_off
            || stream.recv_final_size.is_some_and(|known| known != final_size)
        {
            return Err(self.fail_connection(ConnectionError::FinalSize, FINAL_SIZE_ERROR));
        }
        if let Some(reset) = stream.recv_reset {
            if reset.error_code != error_code {
                let error = ConnectionError::InvalidStreamState(stream_id);
                return Err(self.fail_connection(error, STREAM_STATE_ERROR));
            }
            return Ok(true);
        }
        // Bytes that never arrive still count against the connection window, gaps included.
        let missing =
            Self::newly_covered_bytes(stream.recv_next, &stream.recv_frags, 0, final_size);
        let exceeds_stream = final_size > stream.max_stream_data_rx;
        stream.recv_final_size = Some(final_size);
        self.conn_bytes_recvd = self.conn_bytes_recvd.saturating_add(missing);
        if exceeds_stream || self.conn_bytes_recvd > self.conn_max_data {
            return Err(self.fail_connection(ConnectionError::FlowControl, FLOW_CONTROL_ERROR));
        }
        Ok(true)
    }

    /// Report the reset once the application read what the peer promised.
    pub(super) fn finish_reliable_reset(&mut self, stream_id: u64) -> Result<(), ConnectionError> {
        let Some(stream) = self.streams.get(&stream_id).filter(|stream| !stream.recv_done) else {
            return Ok(());
        };
        match stream.recv_reset {
            Some(reset)
                if stream.recv_next >= reset.reliable_size && stream.recv_buf.is_empty() =>
            {
                self.end_receiving_by_reset(stream_id, reset.error_code)
            }
            _ => Ok(()),
        }
    }

    fn end_receiving_by_reset(
        &mut self,
        stream_id: u64,
        error_code: u64,
    ) -> Result<(), ConnectionError> {
        let mut final_size = 0;
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            final_size = stream.recv_final_size.unwrap_or(stream.recv_off);
            stream.discard_received();
        }
        self.enqueue_peer_stream_reset(stream_id, error_code, final_size)?;
        self.free_finished_stream(stream_id);
        Ok(())
    }

    #[cfg(test)]
    pub(in crate::transport) fn allow_reliable_reset_for_test(&mut self) {
        self.stream_limits.theirs.reliable_reset = true;
        self.stream_limits.theirs.datagram_size = 65_535;
    }

    #[cfg(test)]
    pub(super) fn stream_limits_for_test(&self) -> Grant {
        self.stream_limits.theirs
    }

    /// Whether the peer accepts DATAGRAM frames.
    #[cfg(test)]
    pub(in crate::transport) fn peer_supports_datagrams(&self) -> bool {
        self.stream_limits.theirs.datagram_size > 0
    }

    /// Ask the peer to stop sending on a stream. What still arrives has to be read as usual.
    #[cfg(test)]
    pub(in crate::transport) fn stop_receiving(&mut self, stream_id: u64, error_code: u64) {
        if self.streams.get(&stream_id).is_some_and(|stream| !stream.recv_done) {
            Self::queue_control_frame(
                &mut self.pending_control,
                Frame::StopSending { stream_id, error_code },
            );
        }
    }

    /// Whether the peer understands RESET_STREAM_AT.
    #[cfg(test)]
    pub(in crate::transport) fn peer_supports_reliable_reset(&self) -> bool {
        self.stream_limits.theirs.reliable_reset
    }

    /// End the send half early. The first `reliable_size` bytes still arrive, everything after
    /// them may get lost. `Done` if they have not left yet, then try again after sending.
    /// Returns the final size, which leaves out what was never sent.
    /// Only WebTransport needs it, which product builds do not offer yet.
    #[cfg(test)]
    pub(in crate::transport) fn reset_stream_at(
        &mut self,
        stream_id: u64,
        error_code: u64,
        reliable_size: u64,
    ) -> Result<u64, ConnectionError> {
        if !self.peer_supports_reliable_reset() {
            return Err(ConnectionError::InvalidState);
        }
        let Some(stream) = self.streams.get_mut(&stream_id).filter(|stream| !stream.send_reset)
        else {
            return Err(ConnectionError::InvalidStreamState(stream_id));
        };
        if reliable_size > stream.send_off {
            return Err(ConnectionError::Done);
        }
        let discarded = stream.discard_unsent();
        stream.send_done = false;
        let final_size = stream.send_off;
        self.send_buffered_bytes = self.send_buffered_bytes.saturating_sub(discarded);
        Self::queue_control_frame(
            &mut self.pending_control,
            Frame::ResetStreamAt { stream_id, error_code, final_size, reliable_size },
        );
        let expendable: Vec<u64> = self
            .stream_transmissions
            .iter()
            .filter(|(_, sent)| sent.stream_id == stream_id && sent.offset >= reliable_size)
            .map(|(transmission_id, _)| *transmission_id)
            .collect();
        for transmission_id in expendable {
            self.retire_stream_transmission(transmission_id);
        }
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            if stream.unacknowledged == 0 {
                stream.send_done = true;
                self.free_finished_stream(stream_id);
            }
        }
        Ok(final_size)
    }

    /// The peer does not want our data: end the stream with its error code.
    pub(in crate::transport) fn on_stop_sending(
        &mut self,
        stream_id: u64,
        error_code: u64,
    ) -> Result<(), ConnectionError> {
        if !self.admit_stream_frame(stream_id, Half::Send)? {
            return Ok(());
        }
        // After a reset neither the final size nor the error code may change any more.
        let Some(stream) = self.streams.get_mut(&stream_id).filter(|stream| !stream.send_reset)
        else {
            return Ok(());
        };
        let discarded = stream.discard_unsent();
        let final_size = stream.send_off;
        self.send_buffered_bytes = self.send_buffered_bytes.saturating_sub(discarded);
        let transmissions: Vec<u64> = self
            .stream_transmissions
            .iter()
            .filter(|(_, transmission)| transmission.stream_id == stream_id)
            .map(|(transmission_id, _)| *transmission_id)
            .collect();
        for transmission_id in transmissions {
            self.retire_stream_transmission(transmission_id);
        }
        Self::queue_control_frame(
            &mut self.pending_control,
            Frame::ResetStream { stream_id, error_code, final_size },
        );
        self.free_finished_stream(stream_id);
        Ok(())
    }

    /// Reset a stream like a peer that asked for it, which is the only cause in this transport.
    #[cfg(test)]
    pub(crate) fn abort_stream_for_test(&mut self, stream_id: u64) {
        self.on_stop_sending(stream_id, 0x10c).expect("reset the stream");
    }

    /// Call after the application has read the end of a stream.
    pub(super) fn finish_receiving(&mut self, stream_id: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.recv_done = true;
            self.free_finished_stream(stream_id);
        }
    }

    /// Call after a transmission of this stream was acknowledged.
    pub(super) fn on_stream_acknowledged(&mut self, stream_id: u64) {
        let Some(stream) = self.streams.get_mut(&stream_id) else { return };
        stream.unacknowledged = stream.unacknowledged.saturating_sub(1);
        if stream.send_fin && stream.unacknowledged == 0 && stream.unsent_len() == 0 {
            stream.send_done = true;
            self.free_finished_stream(stream_id);
        }
    }

    /// Forget a stream when both halves are finished and let the peer open
    /// another one for each stream of its own.
    fn free_finished_stream(&mut self, stream_id: u64) {
        if !self.streams.get(&stream_id).is_some_and(|stream| stream.send_done && stream.recv_done)
        {
            return;
        }
        self.streams.remove(&stream_id);
        self.zero_rtt_streams.remove(&stream_id);
        if self.writable_stream_ids.remove(&stream_id) {
            self.writable_streams.retain(|id| *id != stream_id);
        }
        if self.readable_stream_ids.remove(&stream_id) {
            self.readable_streams.retain(|id| *id != stream_id);
        }
        if self.is_own_stream(stream_id) {
            return;
        }
        let kind = stream_type(stream_id);
        let limits = &mut self.stream_limits;
        limits.peer_finished[kind] += 1;
        let max = limits.peer_finished[kind].saturating_add(limits.ours.streams[kind]);
        if max.saturating_sub(limits.peer.allowed[kind]) >= limits.ours.streams[kind].div_ceil(2) {
            limits.peer.allowed[kind] = max;
            let frame = if kind == UNI {
                Frame::MaxStreamsUni { max }
            } else {
                Frame::MaxStreamsBidi { max }
            };
            Self::queue_control_frame(&mut self.pending_control, frame);
        }
    }

    /// Number of streams that the peer may open in total.
    pub(super) fn peer_stream_limit(&self, uni: bool) -> u64 {
        self.stream_limits.peer.allowed[usize::from(uni)]
    }

    /// Close the connection because the peer broke a rule.
    pub(super) fn fail_connection(&mut self, error: ConnectionError, code: u64) -> ConnectionError {
        self.record_local_error(error.clone());
        if !self.is_closed {
            let _ = self.close(false, code, error.to_string().as_bytes());
        }
        error
    }
}
