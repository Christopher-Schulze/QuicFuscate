use super::*;

impl Connection {
    /// Server name (SNI) from TLS provider
    pub fn server_name(&self) -> Option<&str> {
        self.tls_provider.as_ref().and_then(|p| p.server_name_get())
    }

    /// Stream priority
    /// Sets urgency and incremental scheduling hints for a stream.
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn stream_priority(
        &mut self,
        stream_id: u64,
        _urgency: u8,
        _incremental: bool,
    ) -> Result<(), crate::error::ConnectionError> {
        let _stream = self
            .streams
            .get_mut(&stream_id)
            .ok_or(crate::error::ConnectionError::InvalidStreamState(stream_id))?;
        _stream.priority_urgency = _urgency;
        #[cfg(any(test, feature = "rust-tests"))]
        {
            _stream.priority_incremental = _incremental;
        }

        if self.writable_stream_ids.contains(&stream_id) {
            self.writable_streams.retain(|&id| id != stream_id);
            self.insert_writable_stream_ordered(stream_id);
        }
        Ok(())
    }

    /// Iterates over stream IDs that have readable data.
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn readable(&self) -> impl Iterator<Item = u64> + '_ {
        self.readable_streams.iter().copied()
    }

    /// Iterates over stream IDs that have pending send data.
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn writable(&self) -> impl Iterator<Item = u64> + '_ {
        self.writable_streams.iter().copied()
    }

    /// Pops and returns the next stream ID that has data ready to read.
    pub fn stream_readable_next(&mut self) -> Option<u64> {
        let stream_id = self.readable_streams.pop_front()?;
        self.readable_stream_ids.remove(&stream_id);
        Some(stream_id)
    }

    /// Pops one peer RESET_STREAM notification for the application protocol owner.
    pub fn stream_reset_next(&mut self) -> Option<(u64, u64)> {
        self.next_stream_reset().map(|(stream_id, error_code, _)| (stream_id, error_code))
    }

    /// Like [`Self::stream_reset_next`], with the final size of the stream as third value.
    pub(crate) fn next_stream_reset(&mut self) -> Option<(u64, u64, u64)> {
        let reset = self.reset_streams.pop_front()?;
        self.reset_stream_ids.remove(&reset.0);
        Some(reset)
    }

    /// Returns the number of streams with pending writable data.
    pub fn writable_streams_count(&self) -> usize {
        self.writable_streams.len()
    }

    /// Pops the next stream ID with queued send data (test helper).
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn stream_writable_next(&mut self) -> Option<u64> {
        let stream_id = self.writable_streams.pop_front()?;
        self.writable_stream_ids.remove(&stream_id);
        Some(stream_id)
    }

    /// Path migration
    pub fn migrate(
        &mut self,
        local: SocketAddr,
        peer: SocketAddr,
    ) -> Result<u64, crate::error::ConnectionError> {
        self.begin_path_validation(local, peer, PathValidationOrigin::LocalMigration, 0)
    }
    /// Returns per-path statistics for each validated path.
    pub fn path_stats(&self) -> impl Iterator<Item = PathStats> {
        std::iter::once(PathStats {
            recv: self.stats.recv_bytes,
            sent: self.stats.sent_bytes,
            lost: self.stats.lost as u64,
            rtt: self.rtt,
            cwnd: self.cwnd,
            delivery_rate: self.stats.delivery_rate,
            local_addr: self.local_addr,
            peer_addr: self.peer_addr,
        })
    }
    // Pacing / Congestion / Release hooks
    /// Whether send pacing is enabled.
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn pacing_enabled(&self) -> bool {
        self.config.pacing
    }

    /// Returns the next path event, if any
    pub fn path_event_next(&mut self) -> Option<PathEvent> {
        self.poll_path_validation_timeout(self.clock.now());
        if self.path_events.is_empty() {
            None
        } else {
            self.path_events.pop_front()
        }
    }
    /// Retired scids count
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn retired_scids(&self) -> usize {
        self.retired_scids.len()
    }
}
