use super::*;

impl Connection {
    pub(super) fn process_peer_stream_resets(
        &mut self,
        conn: &mut super::super::super::Connection,
    ) -> Result<(), Error> {
        while let Some((stream_id, error_code, _final_size)) = conn.next_stream_reset() {
            if self._peer_control_stream_id == Some(stream_id)
                || self.peer_qpack_encoder_stream_id == Some(stream_id)
                || self.peer_qpack_decoder_stream_id == Some(stream_id)
            {
                return Err(Error::ClosedCriticalStream);
            }
            self.decoder.cancel_stream(stream_id)?;
            if self.drop_abandoned_webtransport_data(stream_id, true) {
                continue;
            }
            self.settle_reset_webtransport_stream(conn, stream_id, _final_size)?;
            self.streams.remove(&stream_id);
            self.finished_streams.remove(&stream_id);
            self.masque_flow.remove(&stream_id);
            self.forget_webtransport_stream(stream_id);
            if self.peer_request_stream_id == Some(stream_id) {
                self.peer_request_stream_id = None;
            }
            self.pending_events.push_back((stream_id, Event::Reset(error_code)));
        }
        self.flush_qpack_decoder_instructions(conn)
    }
    /// Parse frame header
    pub(super) fn parse_frame_header(buf: &[u8]) -> Result<(u64, usize, usize), Error> {
        let (frame_type, type_offset) = Self::decode_varint(buf)?;
        let (frame_len, len_offset) = Self::decode_varint(&buf[type_offset..])?;
        let frame_len = usize::try_from(frame_len).map_err(|_| Error::ExcessiveLoad)?;
        let header_len = type_offset.checked_add(len_offset).ok_or(Error::ExcessiveLoad)?;
        Ok((frame_type, frame_len, header_len))
    }

    /// Encode a QUIC variable-length integer through the canonical transport codec.
    pub(super) fn encode_varint(val: u64, buf: &mut Vec<u8>) {
        let mut tmp = [0u8; 8];
        if let Ok(used) = qf_transport_pn::varint::write_varint(val, &mut tmp) {
            buf.extend_from_slice(&tmp[..used]);
        }
    }

    /// Decode a QUIC variable-length integer through the canonical transport codec.
    pub(super) fn decode_varint(buf: &[u8]) -> Result<(u64, usize), Error> {
        qf_transport_pn::varint::read_varint(buf).map_err(|error| match error {
            crate::error::ConnectionError::BufferTooShort => Error::BufferTooShort,
            crate::error::ConnectionError::InvalidPacket => Error::FrameError,
            _ => Error::InternalError,
        })
    }

    /// Decode one MASQUE capsule from a buffer
    pub(super) fn decode_capsule(buf: &[u8]) -> Result<(u64, usize, Vec<u8>), Error> {
        if buf.is_empty() {
            return Err(Error::BufferTooShort);
        }
        let (ctype, off1) = Self::decode_varint(buf)?;
        let (clen, off2) = Self::decode_varint(&buf[off1..])?;
        let payload_len = usize::try_from(clen).map_err(|_| Error::ExcessiveLoad)?;
        if payload_len > MAX_BUFFERED_H3_FRAME {
            return Err(Error::ExcessiveLoad);
        }
        let need = off1
            .checked_add(off2)
            .and_then(|header_len| header_len.checked_add(payload_len))
            .ok_or(Error::ExcessiveLoad)?;
        if buf.len() < need {
            return Err(Error::BufferTooShort);
        }
        let payload_start = off1 + off2;
        let payload_bytes = &buf[payload_start..need];
        let mut payload = Vec::with_capacity(payload_bytes.len().saturating_add(4));
        payload.extend_from_slice(payload_bytes);
        // MASQUE capsule telemetry (receive).
        crate::optimize::telemetry::MASQUE_BYTES_RECEIVED.inc_by(payload.len() as u64);
        if ctype == 0x00 {
            crate::optimize::telemetry::MASQUE_CAPSULE_00.inc();
            crate::optimize::telemetry::MASQUE_CAPSULE_00_BYTES.inc_by(payload.len() as u64);
        }
        Ok((ctype, need, payload))
    }

    /// Decode every complete capsule in a buffered MASQUE DATA byte stream.
    ///
    /// A short tail is retained because one capsule may span multiple H3 DATA frames. Any
    /// complete framing error aborts the batch before decoded events are exposed to callers.
    pub(super) fn decode_masque_capsules(
        buffer: &mut Vec<u8>,
    ) -> Result<Vec<(u64, Vec<u8>)>, Error> {
        let mut offset = 0usize;
        let mut events = Vec::new();
        while offset < buffer.len() {
            match Self::decode_capsule(&buffer[offset..]) {
                Ok((ctype, used, payload)) => {
                    if used == 0 {
                        return Err(Error::FrameError);
                    }
                    events.push((ctype, payload));
                    offset += used;
                }
                Err(Error::BufferTooShort) => break,
                Err(error) => return Err(error),
            }
        }
        if offset > 0 {
            buffer.drain(..offset);
        }
        Ok(events)
    }

    /// Establish a MASQUE CONNECT-UDP stream and return its stream id (keeps stream open).
    pub fn connect_udp(
        &mut self,
        conn: &mut super::super::super::Connection,
        proxy: &str,
        target: &str,
    ) -> Result<u64, Error> {
        self.connect_udp_with_headers(conn, proxy, target, &[])
    }

    /// Establish a MASQUE CONNECT-UDP stream with additional request headers.
    pub fn connect_udp_with_headers(
        &mut self,
        conn: &mut super::super::super::Connection,
        proxy: &str,
        target: &str,
        extra_headers: &[Header],
    ) -> Result<u64, Error> {
        self.connect_udp_for_purpose(conn, proxy, target, MasqueFlowPurpose::TunIp, extra_headers)
    }

    /// Establish a purpose-bound CONNECT-UDP stream from a strict target authority.
    pub fn connect_udp_for_purpose(
        &mut self,
        conn: &mut super::super::super::Connection,
        proxy: &str,
        target: &str,
        purpose: MasqueFlowPurpose,
        extra_headers: &[Header],
    ) -> Result<u64, Error> {
        let target = MasqueUdpTarget::parse_authority(target)?;
        let path = target.connect_udp_path();
        let mut headers = vec![
            Header::new(b":method", b"CONNECT"),
            Header::new(b":protocol", b"connect-udp"),
            Header::new(b":scheme", b"https"),
            Header::new(b":authority", proxy.as_bytes()),
            Header::new(b":path", path.as_bytes()),
            Header::new(b"capsule-protocol", b"?1"),
            Header::new(b"x-qf-flow-purpose", purpose.as_header_value()),
        ];
        if extra_headers.iter().any(|header| {
            header.name().eq_ignore_ascii_case(b"x-qf-flow-purpose")
                || header.name().starts_with(b":")
        }) {
            return Err(Error::FrameUnexpected);
        }
        headers.extend_from_slice(extra_headers);
        // Send request without FIN
        let sid = self.send_request(conn, &headers, false)?;
        if let Some(st) = self.streams.get_mut(&sid) {
            st._stream_type = StreamType::Masque;
        }
        Ok(sid)
    }

    /// Request headers of a CONNECT-IP stream.
    pub(crate) fn connect_ip_headers(proxy: &str, extra_headers: &[Header]) -> Vec<Header> {
        let mut headers = vec![
            Header::new(b":method", b"CONNECT"),
            Header::new(b":protocol", b"connect-ip"),
            Header::new(b":scheme", b"https"),
            Header::new(b":authority", proxy.as_bytes()),
            Header::new(b":path", b"/.well-known/masque/ip/*/*/"),
            Header::new(b"capsule-protocol", b"?1"),
            Header::new(b"x-qf-flow-purpose", MasqueFlowPurpose::TunIp.as_header_value()),
        ];
        headers.extend_from_slice(extra_headers);
        headers
    }

    /// Establish an RFC 9484 full-tunnel CONNECT-IP stream.
    pub fn connect_ip_with_headers(
        &mut self,
        conn: &mut super::super::super::Connection,
        proxy: &str,
        extra_headers: &[Header],
    ) -> Result<u64, Error> {
        if proxy.is_empty()
            || extra_headers.iter().any(|header| {
                header.name().eq_ignore_ascii_case(b"x-qf-flow-purpose")
                    || header.name().starts_with(b":")
            })
        {
            return Err(Error::FrameUnexpected);
        }
        let headers = Self::connect_ip_headers(proxy, extra_headers);
        let stream_id = self.send_request(conn, &headers, false)?;
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream._stream_type = StreamType::Masque;
        }
        Ok(stream_id)
    }

    /// Parse one strict peer CONNECT-UDP request and its authenticated purpose.
    pub fn masque_connect_udp_request(
        headers: &[Header],
    ) -> Result<Option<(MasqueUdpTarget, MasqueFlowPurpose)>, Error> {
        let method = Self::unique_header_value(headers, b":method")?;
        let protocol = Self::unique_header_value(headers, b":protocol")?;
        if method != Some(&b"CONNECT"[..]) || protocol != Some(&b"connect-udp"[..]) {
            return Ok(None);
        }
        let scheme = Self::unique_header_value(headers, b":scheme")?;
        let authority = Self::unique_header_value(headers, b":authority")?;
        let path = Self::unique_header_value(headers, b":path")?;
        let capsules = Self::unique_header_value(headers, b"capsule-protocol")?;
        if !scheme.is_some_and(|value| value.eq_ignore_ascii_case(b"https"))
            || !authority.is_some_and(|value| !value.is_empty())
            || capsules != Some(&b"?1"[..])
        {
            return Err(Error::FrameUnexpected);
        }
        let target = MasqueUdpTarget::parse_connect_udp_path(path.ok_or(Error::FrameUnexpected)?)?;
        let purpose = match Self::unique_header_value(headers, b"x-qf-flow-purpose")? {
            Some(value) => {
                MasqueFlowPurpose::from_header_value(value).ok_or(Error::FrameUnexpected)?
            }
            None => MasqueFlowPurpose::TunIp,
        };
        Ok(Some((target, purpose)))
    }

    /// Validate an RFC 9484 unrestricted CONNECT-IP request.
    pub fn masque_connect_ip_request(headers: &[Header]) -> Result<bool, Error> {
        let method = Self::unique_header_value(headers, b":method")?;
        let protocol = Self::unique_header_value(headers, b":protocol")?;
        if method != Some(&b"CONNECT"[..]) || protocol != Some(&b"connect-ip"[..]) {
            return Ok(false);
        }
        let scheme = Self::unique_header_value(headers, b":scheme")?;
        let authority = Self::unique_header_value(headers, b":authority")?;
        let path = Self::unique_header_value(headers, b":path")?;
        let capsules = Self::unique_header_value(headers, b"capsule-protocol")?;
        let purpose = Self::unique_header_value(headers, b"x-qf-flow-purpose")?;
        if !scheme.is_some_and(|value| value.eq_ignore_ascii_case(b"https"))
            || !authority.is_some_and(|value| !value.is_empty())
            || path != Some(&b"/.well-known/masque/ip/*/*/"[..])
            || capsules != Some(&b"?1"[..])
            || purpose != Some(MasqueFlowPurpose::TunIp.as_header_value())
        {
            return Err(Error::FrameUnexpected);
        }
        Ok(true)
    }

    pub(super) fn masque_response_status(headers: &[Header]) -> Option<u16> {
        headers.iter().find_map(|header| {
            if !header.name().eq_ignore_ascii_case(b":status") {
                return None;
            }
            std::str::from_utf8(header.value()).ok()?.parse::<u16>().ok()
        })
    }

    pub(super) fn unique_header_value<'a>(
        headers: &'a [Header],
        name: &[u8],
    ) -> Result<Option<&'a [u8]>, Error> {
        let mut value = None;
        for header in headers {
            if header.name().eq_ignore_ascii_case(name) {
                if value.is_some() {
                    return Err(Error::FrameUnexpected);
                }
                value = Some(header.value());
            }
        }
        Ok(value)
    }

    /// Enable MASQUE DATAGRAM for a CONNECT-UDP stream; returns Flow-ID (default 0)
    pub fn enable_masque_datagram(
        &mut self,
        conn: &mut super::super::super::Connection,
        stream_id: u64,
    ) -> Result<u64, Error> {
        // Provision QUIC DATAGRAM queues (idempotent)
        conn.enable_datagrams(256, 256);
        let flow_id = stream_id / 4;
        self.masque_flow.insert(stream_id, flow_id);
        Ok(flow_id)
    }

    /// Accepts a peer-initiated CONNECT-UDP stream exactly once.
    ///
    /// The successful response is the client-visible data-plane readiness
    /// barrier. The stream is not established merely because request headers or
    /// registration capsules arrived.
    pub fn accept_masque_connect(
        &mut self,
        conn: &mut super::super::super::Connection,
        stream_id: u64,
    ) -> Result<bool, Error> {
        self.accept_masque_connect_with_headers(conn, stream_id, &[])
    }

    /// [`Self::accept_masque_connect`] with additional response headers.
    pub fn accept_masque_connect_with_headers(
        &mut self,
        conn: &mut super::super::super::Connection,
        stream_id: u64,
        extra_headers: &[Header],
    ) -> Result<bool, Error> {
        if self.masque_established(stream_id) {
            return Ok(false);
        }
        if !self.streams.contains_key(&stream_id) {
            return Err(Error::IdError);
        }

        self.enable_masque_datagram(conn, stream_id)?;
        let mut headers =
            vec![Header::new(b":status", b"200"), Header::new(b"capsule-protocol", b"?1")];
        headers.extend_from_slice(extra_headers);
        self.send_response(conn, stream_id, &headers, false)?;
        let stream = self.streams.get_mut(&stream_id).ok_or(Error::IdError)?;
        stream._stream_type = StreamType::Masque;
        stream.masque_established = true;
        Ok(true)
    }

    /// Send a MASQUE UDP payload via QUIC DATAGRAM using the negotiated Flow-ID
    pub fn send_masque_datagram(
        &mut self,
        conn: &mut super::super::super::Connection,
        stream_id: u64,
        udp_payload: &[u8],
    ) -> Result<(), Error> {
        // TODO-1011: classify the inner payload so bulk-class packets skip
        // FEC framing; ambiguous payloads stay protected (super::masque_classify).
        let class = super::masque_classify::classify_tunneled_payload(udp_payload);
        self.send_masque_payload(conn, stream_id, udp_payload, class)
    }

    /// Sends a UDP payload that is no IP packet, such as a QUIC packet for the next hop. Two of a
    /// thousand encrypted packets look like bulk IP traffic. Judged by their bytes they would
    /// lose their protection and trade places with their neighbors.
    pub fn send_masque_opaque(
        &mut self,
        conn: &mut super::super::super::Connection,
        stream_id: u64,
        udp_payload: &[u8],
    ) -> Result<(), Error> {
        self.send_masque_payload(
            conn,
            stream_id,
            udp_payload,
            crate::transport::DatagramClass::Protected,
        )
    }

    fn send_masque_payload(
        &mut self,
        conn: &mut super::super::super::Connection,
        stream_id: u64,
        udp_payload: &[u8],
        class: crate::transport::DatagramClass,
    ) -> Result<(), Error> {
        let flow_id = *self.masque_flow.get(&stream_id).unwrap_or(&0);
        let mut prefix = [0u8; 8];
        let prefix_len = qf_transport_pn::varint::write_varint(flow_id, &mut prefix)
            .map_err(|_| Error::InternalError)?;
        conn.dgram_send_parts_classified(&prefix[..prefix_len], udp_payload, class).map_err(|e| {
            match e {
                crate::error::ConnectionError::DgramQueueFull => Error::DgramQueueFull,
                _ => Error::InternalError,
            }
        })
    }

    /// Takes one MASQUE DATAGRAM off the transport receive queue as an owned
    /// entry and returns `(flow_id, payload_offset, payload_len)` indexing
    /// into the region exposed by [`Self::masque_recv_region`]. No copy: the
    /// queue entry's backing allocation is the dispatch buffer, and it keeps
    /// `MASQUE_RECV_HEADROOM` writable bytes past the payload for in-place
    /// TCP option expansion. The previous entry is handed back to the
    /// transport on the next call.
    pub fn try_recv_masque_datagram(
        &mut self,
        conn: &mut super::super::super::Connection,
    ) -> Option<(u64, usize, usize)> {
        if let Some(prev) = self.masque_recv_entry.take() {
            conn.dgram_recv_return(prev);
        }
        let mut entry = conn.dgram_recv_take()?;
        let datagram_len = entry.len();
        if datagram_len == 0 || datagram_len > self.masque_recv_capacity {
            conn.dgram_recv_return(entry);
            return None;
        }
        let Ok((flow_id, used)) = Self::decode_varint(&entry) else {
            conn.dgram_recv_return(entry);
            return None;
        };
        // The buffer keeps its capacity across reuse, so this rarely allocates.
        entry.resize(datagram_len + MASQUE_RECV_HEADROOM, 0);
        self.masque_recv_entry = Some(entry);
        Some((flow_id, used, datagram_len - used))
    }

    /// Returns the live receive region starting at `offset`, spanning the
    /// payload plus the normalization headroom prepared by the last
    /// [`Self::try_recv_masque_datagram`] call.
    pub(crate) fn masque_recv_region(&mut self, offset: usize) -> &mut [u8] {
        let entry = self
            .masque_recv_entry
            .as_mut()
            .expect("masque_recv_region requires a live try_recv_masque_datagram entry");
        &mut entry[offset..]
    }

    /// Return the Flow-ID bound to one active CONNECT-UDP stream.
    pub fn masque_flow_id(&self, stream_id: u64) -> Option<u64> {
        self.masque_flow.get(&stream_id).copied()
    }

    /// Send a MASQUE capsule (raw) on the given CONNECT-UDP stream.
    pub fn send_capsule(
        &mut self,
        conn: &mut super::super::super::Connection,
        stream_id: u64,
        capsule: &[u8],
        fin: bool,
    ) -> Result<(), Error> {
        if let Ok((capsule_type, _, header_len)) = Self::parse_frame_header(capsule) {
            let payload_len = capsule.len().saturating_sub(header_len) as u64;
            crate::optimize::telemetry::MASQUE_BYTES_SENT.inc_by(payload_len);
            if capsule_type == 0x00 {
                crate::optimize::telemetry::MASQUE_CAPSULE_00.inc();
                crate::optimize::telemetry::MASQUE_CAPSULE_00_BYTES.inc_by(payload_len);
            }
        }
        self.send_body(conn, stream_id, capsule, fin).map(|_| ())
    }

    /// Build a MASQUE capsule: varint type, varint length, payload
    pub fn encode_capsule(capsule_type: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + payload.len());
        Self::encode_varint(capsule_type, &mut out);
        Self::encode_varint(payload.len() as u64, &mut out);
        out.extend_from_slice(payload);
        out
    }

    /// Register a DATAGRAM context for MASQUE with given Flow-ID and Context-ID
    pub fn register_datagram_context(
        &mut self,
        conn: &mut super::super::super::Connection,
        stream_id: u64,
        flow_id: u64,
        context_id: u64,
    ) -> Result<(), Error> {
        // Capsule type chosen in private range (spec types vary by draft)
        const REGISTER_CTX: u64 = 0x30;
        let mut payload = Vec::with_capacity(16);
        Self::encode_varint(flow_id, &mut payload);
        Self::encode_varint(context_id, &mut payload);
        let cap = Self::encode_capsule(REGISTER_CTX, &payload);
        self.send_capsule(conn, stream_id, &cap, false)?;
        self.masque_flow.insert(stream_id, flow_id);
        Ok(())
    }

    pub fn masque_established(&self, stream_id: u64) -> bool {
        self.streams.get(&stream_id).map(|st| st.masque_established).unwrap_or(false)
    }

    pub fn masque_flow_active(&self) -> bool {
        !self.masque_flow.is_empty()
    }
}
