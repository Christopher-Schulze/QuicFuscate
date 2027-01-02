use super::super::streams::Grant;
use super::*;

const MAX_UDP_PAYLOAD_SIZE_PARAMETER_ID: u64 = 0x03;
const MIN_QUIC_UDP_PAYLOAD_SIZE: usize = 1200;
const MAX_QUIC_UDP_PAYLOAD_SIZE: usize = 65_527;
const ORIGINAL_DESTINATION_CONNECTION_ID_PARAMETER_ID: u64 = 0x00;
const INITIAL_SOURCE_CONNECTION_ID_PARAMETER_ID: u64 = 0x0f;
const RETRY_SOURCE_CONNECTION_ID_PARAMETER_ID: u64 = 0x10;

struct PeerConnectionIds<'a> {
    original_destination: Option<&'a [u8]>,
    initial_source: Option<&'a [u8]>,
    retry_source: Option<&'a [u8]>,
    other_server_only: bool,
}

fn parse_peer_connection_ids(
    parameters: &[u8],
) -> Result<PeerConnectionIds<'_>, crate::error::ConnectionError> {
    let mut ids = PeerConnectionIds {
        original_destination: None,
        initial_source: None,
        retry_source: None,
        other_server_only: false,
    };
    let mut seen = std::collections::HashSet::new();
    let mut offset = 0usize;
    while offset < parameters.len() {
        let (parameter_id, id_len) = qf_transport_pn::varint::read_varint(&parameters[offset..])
            .map_err(|_| crate::error::ConnectionError::InvalidPacket)?;
        offset += id_len;
        let (value_len, length_len) = qf_transport_pn::varint::read_varint(&parameters[offset..])
            .map_err(|_| crate::error::ConnectionError::InvalidPacket)?;
        offset += length_len;
        let value_len =
            usize::try_from(value_len).map_err(|_| crate::error::ConnectionError::InvalidPacket)?;
        let end = offset
            .checked_add(value_len)
            .filter(|end| *end <= parameters.len())
            .ok_or(crate::error::ConnectionError::InvalidPacket)?;
        if !seen.insert(parameter_id) {
            return Err(crate::error::ConnectionError::InvalidPacket);
        }
        let value = &parameters[offset..end];
        match parameter_id {
            ORIGINAL_DESTINATION_CONNECTION_ID_PARAMETER_ID => {
                ids.original_destination = Some(value)
            }
            INITIAL_SOURCE_CONNECTION_ID_PARAMETER_ID => ids.initial_source = Some(value),
            RETRY_SOURCE_CONNECTION_ID_PARAMETER_ID => ids.retry_source = Some(value),
            0x02 | 0x0d => ids.other_server_only = true,
            _ => {}
        }
        if matches!(parameter_id, 0x00 | 0x0f | 0x10)
            && value_len > crate::transport::MAX_CONN_ID_LEN
        {
            return Err(crate::error::ConnectionError::InvalidPacket);
        }
        offset = end;
    }
    Ok(ids)
}

const MAX_DATAGRAM_FRAME_SIZE_PARAMETER_ID: u64 = 0x20;
/// Empty transport parameter that allows RESET_STREAM_AT frames.
const RESET_STREAM_AT_PARAMETER_ID: u64 = 0x1d;

/// Read the UDP payload limit and the flow-control grant of one endpoint.
fn parse_transport_limits(
    parameters: &[u8],
) -> Result<(Option<usize>, Grant), crate::error::ConnectionError> {
    let mut offset = 0usize;
    let mut max_udp_payload = None;
    let mut grant = Grant::default();
    let mut seen = 0u64;
    while offset < parameters.len() {
        let (parameter_id, id_len) = qf_transport_pn::varint::read_varint(&parameters[offset..])
            .map_err(|_| crate::error::ConnectionError::InvalidPacket)?;
        offset += id_len;
        let (value_len, length_len) = qf_transport_pn::varint::read_varint(&parameters[offset..])
            .map_err(|_| crate::error::ConnectionError::InvalidPacket)?;
        offset += length_len;
        let value_len =
            usize::try_from(value_len).map_err(|_| crate::error::ConnectionError::InvalidPacket)?;
        let end =
            offset.checked_add(value_len).ok_or(crate::error::ConnectionError::InvalidPacket)?;
        if end > parameters.len() {
            return Err(crate::error::ConnectionError::InvalidPacket);
        }
        let is_datagram_size = parameter_id == MAX_DATAGRAM_FRAME_SIZE_PARAMETER_ID;
        if (MAX_UDP_PAYLOAD_SIZE_PARAMETER_ID..=0x09).contains(&parameter_id) || is_datagram_size {
            let (value, used) = qf_transport_pn::varint::read_varint(&parameters[offset..end])
                .map_err(|_| crate::error::ConnectionError::InvalidPacket)?;
            if used != value_len || seen & (1 << parameter_id) != 0 {
                return Err(crate::error::ConnectionError::InvalidPacket);
            }
            seen |= 1 << parameter_id;
            if parameter_id == MAX_UDP_PAYLOAD_SIZE_PARAMETER_ID {
                let value = usize::try_from(value)
                    .map_err(|_| crate::error::ConnectionError::InvalidPacket)?;
                if !(MIN_QUIC_UDP_PAYLOAD_SIZE..=MAX_QUIC_UDP_PAYLOAD_SIZE).contains(&value) {
                    return Err(crate::error::ConnectionError::InvalidPacket);
                }
                max_udp_payload = Some(value);
            } else {
                grant.set(parameter_id, value)?;
            }
        }
        if parameter_id == RESET_STREAM_AT_PARAMETER_ID {
            if value_len != 0 || grant.reliable_reset {
                return Err(crate::error::ConnectionError::InvalidPacket);
            }
            grant.reliable_reset = true;
        }
        offset = end;
    }
    Ok((max_udp_payload, grant))
}

impl Connection {
    fn reject_received_crypto(
        &mut self,
        error: crate::error::ConnectionError,
    ) -> Result<(), crate::error::ConnectionError> {
        let error_code = match &error {
            crate::error::ConnectionError::CryptoBufferExceeded => 0x0d,
            crate::error::ConnectionError::InvalidFrame => 0x0a,
            crate::error::ConnectionError::InvalidPacket => 0x07,
            _ => 0x01,
        };
        self.record_local_error(error.clone());
        self.close(false, error_code, error.to_string().as_bytes())?;
        Err(error)
    }

    /// Process incoming CRYPTO frame
    pub(crate) fn process_crypto_frame(
        &mut self,
        level: qf_transport_types::QuicEncryptionLevel,
        offset: u64,
        data: Cow<'_, [u8]>,
    ) -> Result<(), crate::error::ConnectionError> {
        if self.tls_provider.is_some() {
            // CRYPTO frames can arrive out-of-order. Buffer and drain contiguous handshake bytes
            // before feeding into the TLS provider.
            let mut chunks: Vec<Vec<u8>> = Vec::new();
            let receive_result = {
                let mut crypto = self.crypto.write();
                let stream = match level {
                    qf_transport_types::QuicEncryptionLevel::Initial => &mut crypto.crypto_initial,
                    qf_transport_types::QuicEncryptionLevel::Handshake => {
                        &mut crypto.crypto_handshake
                    }
                    _ => &mut crypto.crypto_application,
                };
                let result = stream.recv(offset, data.into_owned());
                if result.is_ok() {
                    let mut tmp = [0u8; 2048];
                    while stream.has_data() {
                        let n = stream.read(&mut tmp);
                        if n == 0 {
                            break;
                        }
                        chunks.push(tmp[..n].to_vec());
                    }
                }
                result
            };
            if let Err(error) = receive_result {
                return self.reject_received_crypto(error);
            }

            if let Some(provider) = &mut self.tls_provider {
                for chunk in chunks {
                    if let Err(error) = provider.provide_quic_data(level, &chunk) {
                        return Err(self.fail_tls_handshake(error));
                    }
                }
            }
            // Install any newly derived secrets into the shared CryptoContext.
            // Without this, the transport would never transition to 1-RTT and application streams
            // (including HTTP/3 HEADERS carrying x-qf-auth) would stall behind the handshake gate.
            if let Err(error) = self.poll_tls_and_validate_versions() {
                return Err(self.fail_tls_handshake(error));
            }
        } else {
            // Store in crypto stream for later processing
            let receive_result = {
                let mut crypto = self.crypto.write();
                let stream = match level {
                    qf_transport_types::QuicEncryptionLevel::Initial => &mut crypto.crypto_initial,
                    qf_transport_types::QuicEncryptionLevel::Handshake => {
                        &mut crypto.crypto_handshake
                    }
                    _ => &mut crypto.crypto_application,
                };
                stream.recv(offset, data.into_owned())
            };
            if let Err(error) = receive_result {
                return self.reject_received_crypto(error);
            }
        }

        Ok(())
    }

    pub(in crate::transport::connection) fn poll_tls_and_validate_versions(
        &mut self,
    ) -> Result<(), crate::error::ConnectionError> {
        let Some(provider) = &mut self.tls_provider else {
            return Ok(());
        };
        provider.poll_secrets_and_install(&*self.crypto)?;
        // Every send gets here, so the rest runs only until its result stands.
        if self.handshake_settled {
            return Ok(());
        }
        let peer_parameters = provider.peer_quic_transport_params();
        let tls_complete = provider.handshake_complete();
        let early_data_accepted = provider.early_data_accepted();
        if let Some(accepted) = early_data_accepted {
            self.finish_zero_rtt(accepted);
        }
        if let Some(parameters) = peer_parameters.as_deref() {
            if tls_complete {
                self.validate_peer_connection_ids(parameters)?;
            }
            self.apply_peer_transport_limits(parameters, tls_complete)?;
        }
        self.refresh_short_header_tag_reserve();
        if tls_complete {
            self.validate_peer_version_information(peer_parameters)?;
        }
        self.maybe_queue_handshake_done();
        self.handshake_settled = tls_complete
            && self.peer_cids_validated
            && self.version_negotiation.peer_information_validated;
        if self.handshake_settled {
            self.prepare_next_read_key()?;
        }
        Ok(())
    }

    pub(in crate::transport::connection) fn validate_peer_connection_ids(
        &mut self,
        parameters: &[u8],
    ) -> Result<(), crate::error::ConnectionError> {
        if self.peer_cids_validated {
            return Ok(());
        }
        let parsed = parse_peer_connection_ids(parameters).map_err(|_| {
            self.fail_version_negotiation(
                super::super::version::TRANSPORT_PARAMETER_ERROR_CODE,
                "malformed or duplicate connection-ID transport parameter",
            )
        })?;
        let Some(peer_initial_scid) = self.peer_initial_scid else {
            return Ok(());
        };
        let initial_matches = parsed.initial_source == Some(peer_initial_scid.as_ref());
        let role_matches = if self.is_server {
            parsed.original_destination.is_none()
                && parsed.retry_source.is_none()
                && !parsed.other_server_only
        } else {
            parsed.original_destination == Some(self.original_dcid.as_ref())
                && parsed.retry_source == self.retry_source_cid.as_ref().map(AsRef::as_ref)
        };
        if !initial_matches || !role_matches {
            return Err(self.fail_version_negotiation(
                super::super::version::TRANSPORT_PARAMETER_ERROR_CODE,
                "connection-ID transport parameters do not match handshake history",
            ));
        }
        self.peer_cids_validated = true;
        Ok(())
    }

    pub(in crate::transport::connection) fn apply_peer_transport_limits(
        &mut self,
        parameters: &[u8],
        authenticated_current: bool,
    ) -> Result<(), crate::error::ConnectionError> {
        let (peer_max, grant) = parse_transport_limits(parameters)?;
        let local_max = self.config.max_udp_payload_size as usize;
        let current_max =
            if authenticated_current { local_max } else { self.dgram_send_max_size.min(local_max) };
        let effective_max = peer_max.map_or(current_max, |peer_max| current_max.min(peer_max));
        if effective_max != self.dgram_send_max_size {
            log::debug!(
                "applying peer max UDP payload: local={} peer={:?} effective={}",
                local_max,
                peer_max,
                effective_max
            );
        }
        self.dgram_send_max_size = effective_max;
        if authenticated_current {
            self.apply_peer_grant(grant);
        }
        Ok(())
    }

    /// Enforce the limits that our own transport parameters advertise.
    pub(in crate::transport::connection) fn adopt_advertised_limits(
        &mut self,
    ) -> Result<(), crate::error::ConnectionError> {
        if let Some(provider) = &self.tls_provider {
            let (_, grant) = parse_transport_limits(&provider.get_quic_transport_params())?;
            self.adopt_own_grant(grant);
        }
        Ok(())
    }

    pub(in crate::transport::connection) fn validate_peer_version_information(
        &mut self,
        peer_parameters: Option<Vec<u8>>,
    ) -> Result<(), crate::error::ConnectionError> {
        if self.version_negotiation.peer_information_validated {
            return Ok(());
        }
        let Some(peer_parameters) = peer_parameters else {
            return Ok(());
        };
        let information = match super::super::version::find_version_information(&peer_parameters) {
            Ok(information) => information,
            Err(_) => {
                return Err(self.fail_version_negotiation(
                    super::super::version::TRANSPORT_PARAMETER_ERROR_CODE,
                    "malformed version_information transport parameter",
                ));
            }
        };
        let required = self.config.version == super::super::PROTOCOL_VERSION_V2;
        let information = match information {
            Some(information) => information,
            None if !self.is_server
                && self.version_negotiation.reacted_to_vn
                && self.config.version == super::super::PROTOCOL_VERSION =>
            {
                super::super::version::VersionInformation {
                    chosen: super::super::PROTOCOL_VERSION,
                    available: vec![super::super::PROTOCOL_VERSION],
                }
            }
            None => {
                if required {
                    return Err(self.fail_version_negotiation(
                        super::super::version::VERSION_NEGOTIATION_ERROR_CODE,
                        "required version_information transport parameter missing",
                    ));
                }
                self.version_negotiation.peer_information_validated = true;
                return Ok(());
            }
        };

        if self.is_server && !information.available.contains(&information.chosen) {
            return Err(self.fail_version_negotiation(
                super::super::version::TRANSPORT_PARAMETER_ERROR_CODE,
                "client chosen version missing from available versions",
            ));
        }
        let valid_choice = information.chosen == self.config.version
            && self.config.supported_versions.contains(&information.chosen);
        let negotiated_preference_matches = if self.version_negotiation.reacted_to_vn
            && !self.is_server
        {
            if information.available.is_empty() {
                false
            } else {
                self.config
                    .supported_versions
                    .iter()
                    .find(|version| {
                        **version == self.config.version || information.available.contains(version)
                    })
                    .is_some_and(|version| *version == self.config.version)
            }
        } else {
            true
        };
        if !valid_choice || !negotiated_preference_matches {
            return Err(self.fail_version_negotiation(
                super::super::version::VERSION_NEGOTIATION_ERROR_CODE,
                "authenticated version_information rejected negotiated version",
            ));
        }
        self.version_negotiation.peer_information_validated = true;
        Ok(())
    }

    fn fail_version_negotiation(
        &mut self,
        error_code: u64,
        reason: &'static str,
    ) -> crate::error::ConnectionError {
        let error = crate::error::ConnectionError::Transport(reason.to_string());
        self.record_local_error(error.clone());
        let _ = self.close(false, error_code, reason.as_bytes());
        error
    }

    /// Get next CRYPTO frame to send
    fn encryption_level_for_space(
        space: recovery::PacketSpace,
    ) -> qf_transport_types::QuicEncryptionLevel {
        match space {
            recovery::PacketSpace::Initial => qf_transport_types::QuicEncryptionLevel::Initial,
            recovery::PacketSpace::Handshake => qf_transport_types::QuicEncryptionLevel::Handshake,
            recovery::PacketSpace::Application => {
                qf_transport_types::QuicEncryptionLevel::Application
            }
        }
    }

    /// The other end of a ClientHello, if this range is its start and both are still on their way. Only once: a start that is
    /// sent again travels alone.
    fn take_client_hello_tail(
        &mut self,
        space: recovery::PacketSpace,
        range: (u64, u64),
    ) -> Option<(u64, u64)> {
        let [_, tail] = self
            .client_hello_ends
            .take_if(|[head, _]| space == recovery::PacketSpace::Initial && *head == range)?;
        Some(tail)
    }

    pub(super) fn ack_crypto_range(
        &mut self,
        space: recovery::PacketSpace,
        offset: u64,
        length: u64,
    ) -> Result<(), crate::error::ConnectionError> {
        if let Some((offset, length)) = self.take_client_hello_tail(space, (offset, length)) {
            self.ack_crypto_range(space, offset, length)?;
        }
        if let Some(provider) = &mut self.tls_provider {
            return provider.ack_crypto(Self::encryption_level_for_space(space), offset, length);
        }
        let mut crypto = self.crypto.write();
        let stream = match space {
            recovery::PacketSpace::Initial => &mut crypto.crypto_initial,
            recovery::PacketSpace::Handshake => &mut crypto.crypto_handshake,
            recovery::PacketSpace::Application => &mut crypto.crypto_application,
        };
        stream.ack_crypto(offset, length)
    }

    pub(in crate::transport::connection) fn requeue_crypto_range(
        &mut self,
        space: recovery::PacketSpace,
        offset: u64,
        length: u64,
    ) -> Result<(), crate::error::ConnectionError> {
        if let Some((offset, length)) = self.take_client_hello_tail(space, (offset, length)) {
            self.requeue_crypto_range(space, offset, length)?;
        }
        if let Some(provider) = &mut self.tls_provider {
            return provider.requeue_crypto(
                Self::encryption_level_for_space(space),
                offset,
                length,
            );
        }
        let mut crypto = self.crypto.write();
        let stream = match space {
            recovery::PacketSpace::Initial => &mut crypto.crypto_initial,
            recovery::PacketSpace::Handshake => &mut crypto.crypto_handshake,
            recovery::PacketSpace::Application => &mut crypto.crypto_application,
        };
        stream.requeue_crypto(offset, length)
    }

    pub(in crate::transport::connection) fn requeue_all_crypto(
        &mut self,
        space: recovery::PacketSpace,
    ) {
        if space == recovery::PacketSpace::Initial {
            self.client_hello_ends = None;
        }
        if let Some(provider) = &mut self.tls_provider {
            provider.requeue_all_crypto(Self::encryption_level_for_space(space));
            return;
        }
        let mut crypto = self.crypto.write();
        let stream = match space {
            recovery::PacketSpace::Initial => &mut crypto.crypto_initial,
            recovery::PacketSpace::Handshake => &mut crypto.crypto_handshake,
            recovery::PacketSpace::Application => &mut crypto.crypto_application,
        };
        stream.requeue_all_unacked();
    }

    /// Both ends of the ClientHello for the first packet, if the browser sends them ahead of the middle. `room` is the space
    /// for frames in that packet.
    pub(in crate::transport::connection) fn take_client_hello_ends(
        &mut self,
        room: usize,
    ) -> Result<Option<crate::qftls::HelloEnds>, crate::error::ConnectionError> {
        let Some(profile) = self.tls_profile.as_ref().filter(|_| !self.is_server) else {
            return Ok(None);
        };
        let Some(provider) = &mut self.tls_provider else { return Ok(None) };
        let family = qf_stealth::EngineFamily::from_browser(profile.browser);
        let layout = qf_stealth::transport_params::transport_param_fixture(family).initial_layout();
        let ends = provider
            .take_client_hello_ends(&mut |hello| layout.ends_of(hello, room, &mut ::rand::rng()))?;
        self.client_hello_ends =
            ends.as_ref().map(|ends| ends.each_ref().map(|(at, data)| (*at, data.len() as u64)));
        Ok(ends)
    }

    pub(crate) fn next_crypto_frame(
        &mut self,
        level: qf_transport_types::QuicEncryptionLevel,
        max_len: usize,
    ) -> Result<Option<(u64, Vec<u8>)>, crate::error::ConnectionError> {
        if let Some(provider) = &mut self.tls_provider {
            let frame = provider.next_crypto_frame(level, max_len)?;
            // A lost start is sent again, and then nothing new is waiting behind it.
            if let (Some((0, start)), qf_transport_types::QuicEncryptionLevel::Initial, None) =
                (&frame, level, self.client_hello_cut)
            {
                let layout = self.tls_profile.as_ref().filter(|_| !self.is_server).map(|profile| {
                    let family = qf_stealth::EngineFamily::from_browser(profile.browser);
                    qf_stealth::transport_params::transport_param_fixture(family).initial_layout()
                });
                let hello = [start, provider.unsent_crypto(level)].concat();
                self.client_hello_cut = layout.and_then(|layout| layout.cut_of(&hello));
            }
            Ok(frame)
        } else {
            let mut crypto = self.crypto.write();
            let stream = match level {
                qf_transport_types::QuicEncryptionLevel::Initial => &mut crypto.crypto_initial,
                qf_transport_types::QuicEncryptionLevel::Handshake => &mut crypto.crypto_handshake,
                _ => &mut crypto.crypto_application,
            };
            stream.next_crypto_frame(max_len)
        }
    }

    // ============================================================================
    // Packet Processing Methods
    // ============================================================================

    pub(in crate::transport::connection) fn handle_version_negotiation_packet(
        &mut self,
        header: &packet::Header,
        packet_len: usize,
    ) -> Result<usize, crate::error::ConnectionError> {
        use crate::error::ConnectionError;

        let valid_context = !self.is_server
            && !self.received_non_vn_packet
            && header.dcid.as_slice() == self.scid.as_ref()
            && header.scid.as_slice() == self.initial_dcid.as_ref();
        if !valid_context {
            return Ok(packet_len);
        }
        let peer_versions = header.versions.as_deref().unwrap_or_default();
        let selected = match self
            .version_negotiation
            .select_from_vn(&self.config.supported_versions, peer_versions)
        {
            Ok(version) => version,
            Err(ConnectionError::Done) => return Ok(packet_len),
            Err(ConnectionError::VersionMismatch) => {
                self.is_closed = true;
                self.record_local_error(ConnectionError::VersionMismatch);
                return Err(ConnectionError::VersionMismatch);
            }
            Err(error) => return Err(error),
        };

        self.config.select_version(selected)?;
        self.version_negotiation.peer_information_validated = false;
        let mut scid = [0u8; super::super::MAX_CONN_ID_LEN];
        let mut dcid = [0u8; super::super::MAX_CONN_ID_LEN];
        super::super::rand::rand_bytes(&mut scid);
        super::super::rand::rand_bytes(&mut dcid);
        // New IDs, as long as before.
        self.client_hello_cut = None;
        self.client_hello_ends = None;
        self.scid = ConnectionId::from_ref(&scid[..self.scid.as_ref().len()]);
        self.initial_dcid = ConnectionId::from_ref(&dcid[..self.initial_dcid.as_ref().len()]);
        self.original_dcid = self.initial_dcid;
        self.dcid = self.initial_dcid;
        self.dest_cids = cid::ConnectionIdSet::new();
        self.dest_cids.insert(&self.dcid);
        self.is_established = false;
        self.handshake_done_queued = false;
        self.is_closed = false;
        self.is_draining = false;
        self.retry_accepted = false;
        self.retry_source_cid = None;
        self.peer_initial_scid = None;
        self.peer_cids_validated = false;
        self.handshake_settled = false;
        self.local_error = None;
        self.remote_error = None;
        self.pkt_spaces = [
            pnspace::PktNumSpace::new_with_clock(self.clock.clone()),
            pnspace::PktNumSpace::new_with_clock(self.clock.clone()),
            pnspace::PktNumSpace::new_with_clock(self.clock.clone()),
        ];
        self.next_send_pn_by_space = [0, 0, 0];
        self.start_packet_numbers();
        self.pending_control.clear();
        self.recovery.discard_space(recovery::PacketSpace::Initial);
        self.recovery.discard_space(recovery::PacketSpace::Handshake);
        self.recovery.discard_space(recovery::PacketSpace::Application);
        self.pending_probe_spaces.clear();
        self.stream_transmission_by_pn.clear();
        self.lost_stream_transmission_by_pn.clear();
        self.stream_retransmit_queue.clear();
        self.zero_rtt_streams.clear();
        self.zero_rtt_received_streams.clear();
        self.zero_rtt_sent_pns.clear();
        self.zero_rtt_received_bytes = 0;
        for (transmission_id, transmission) in &mut self.stream_transmissions {
            transmission.queued = true;
            transmission.early_data = false;
            transmission.active_packet = None;
            transmission.lost_packets.clear();
            self.stream_retransmit_queue.push_back(*transmission_id);
        }
        self.bytes_in_flight = 0;
        self.bytes_in_flight_started = None;
        self.cwnd = INITIAL_WINDOW;
        self.rtt = Duration::ZERO;
        self.timeout_count = 0;
        self.last_activity = self.clock.now();
        self.conn_bytes_sent = 0;
        self.conn_bytes_recvd = 0;
        self.peer_max_data = self.config.initial_max_data;
        self.h3 = None;
        self.pmtu_probe_pn = None;
        self.pmtu_above_floor_pns.clear();
        self.dgram_send_max_size = self.config.max_udp_payload_size as usize;
        self.recovery = Self::configured_recovery_with_snapshot(
            &self.config,
            self.dgram_send_max_size,
            &self.environment,
            &self.clock,
        );
        if self.config.initial_rtt_ms != 100 {
            self.recovery.set_initial_rtt(Duration::from_millis(self.config.initial_rtt_ms));
        }
        self.install_recovery_fec_callbacks();
        self.crypto = Arc::new(parking_lot::RwLock::new(packet::CryptoContext::default()));
        self.crypto_1rtt.store(None);
        self.short_header_tag_reserve = 0;
        let tls_was_enabled = self.tls_provider.is_some();
        self.tls_provider = None;

        if tls_was_enabled {
            let profile = self.tls_profile.clone();
            self.enable_tls("version-negotiation-restart")?;
            if let Some(profile) = profile {
                let sni = profile.sni.clone().unwrap_or_default();
                self.configure_tls(&profile, &sni)?;
            }
        }

        self.stats.recv = self.stats.recv.saturating_add(1);
        self.stats.recv_bytes = self.stats.recv_bytes.saturating_add(packet_len as u64);
        Ok(packet_len)
    }

    fn discard_initial_packet_protection(&mut self) {
        self.recovery.discard_space(recovery::PacketSpace::Initial);
        let mut crypto = self.crypto.write();
        crypto.seal_initial = None;
        crypto.open_initial = None;
    }

    pub(in crate::transport::connection) fn discard_handshake_packet_protection(&mut self) {
        self.recovery.discard_space(recovery::PacketSpace::Handshake);
        let mut crypto = self.crypto.write();
        crypto.seal_handshake = None;
        crypto.open_handshake = None;
    }

    pub(in crate::transport::connection) fn maybe_queue_handshake_done(&mut self) {
        if !self.is_server
            || self.handshake_done_queued
            || !self.version_negotiation.peer_information_validated
            || !self.tls_handshake_complete()
        {
            return;
        }
        Self::queue_control_frame(&mut self.pending_control, Frame::HandshakeDone);
        self.handshake_done_queued = true;
    }

    /// RFC 9001 sec. 4.9.1: Initial keys may go as soon as 1-RTT is in use.
    /// Handshake keys stay until the handshake is confirmed. A 1-RTT packet is
    /// not confirmation: 0.5-RTT can arrive before Finished, and dropping
    /// Handshake keys then kills Handshake PTO and Handshake ACKs.
    pub(in crate::transport::connection) fn on_peer_one_rtt_packet(&mut self) {
        self.discard_initial_packet_protection();
    }

    /// RFC 9001 sec. 4.1.2 / RFC 9002 sec. 6.2.2.1: the client confirms the handshake
    /// when Finished is ACKed or HANDSHAKE_DONE arrives.
    pub(in crate::transport::connection) fn confirm_client_handshake(&mut self) {
        if self.is_server || self.crypto.read().seal_handshake.is_none() {
            return;
        }
        self.discard_handshake_packet_protection();
    }
}
