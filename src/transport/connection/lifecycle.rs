use super::state::{StagedStreamFrame, WriteKeyUse};
use super::*;
use smallvec::SmallVec;

mod tls_and_crypto;

impl Connection {
    fn staged_stream_cursor(
        cursors: &mut SmallVec<[(u64, usize, bool); 8]>,
        stream_id: u64,
    ) -> Result<&mut (u64, usize, bool), crate::error::ConnectionError> {
        let position = match cursors.iter().position(|entry| entry.0 == stream_id) {
            Some(position) => position,
            None => {
                cursors.push((stream_id, 0, false));
                cursors.len() - 1
            }
        };
        cursors.get_mut(position).ok_or(crate::error::ConnectionError::InvalidState)
    }

    /// Retain the first error in a state slot without borrowing the whole connection.
    pub(super) fn retain_first_error(
        slot: &mut Option<crate::error::ConnectionError>,
        error: crate::error::ConnectionError,
    ) {
        if slot.is_none() {
            *slot = Some(error);
        }
    }

    /// Retain the first local failure as the root cause for this connection.
    pub(super) fn record_local_error(&mut self, error: crate::error::ConnectionError) {
        Self::retain_first_error(&mut self.local_error, error);
    }

    /// Retain the first close received from the peer independently of local state.
    pub(super) fn record_remote_error(&mut self, error: crate::error::ConnectionError) {
        Self::retain_first_error(&mut self.remote_error, error);
    }

    /// Record a TLS failure and queue the RFC 9001 CRYPTO_ERROR close frame before returning it.
    fn fail_tls_handshake(
        &mut self,
        error: crate::error::ConnectionError,
    ) -> crate::error::ConnectionError {
        self.record_local_error(error.clone());
        let reason = error.to_string();
        if !self.is_closed {
            let _ = self.close(false, 0x0100, reason.as_bytes());
        }
        error
    }

    fn fail_crypto_stream(&mut self, error: crate::error::ConnectionError) {
        self.record_local_error(error.clone());
        let reason = error.to_string();
        let _ = self.close(false, 0x0001, reason.as_bytes());
    }

    fn configured_recovery_with_snapshot(
        config: &Config,
        max_datagram_size: usize,
        environment: &crate::env_utils::EnvSnapshot,
        clock: &crate::time_source::ProtocolClock,
    ) -> recovery::Recovery {
        let algorithm = match config.cc_algorithm {
            crate::transport::CongestionControlAlgorithm::Reno => {
                crate::transport::cc::Algorithm::Reno
            }
            crate::transport::CongestionControlAlgorithm::Cubic => {
                crate::transport::cc::Algorithm::Cubic
            }
            crate::transport::CongestionControlAlgorithm::BBR2 => {
                crate::transport::cc::Algorithm::Bbr2
            }
            crate::transport::CongestionControlAlgorithm::BBR3 => {
                crate::transport::cc::Algorithm::Bbr3
            }
        };
        let mut recovery = recovery::Recovery::with_algorithm_with_snapshot_and_clock(
            INITIAL_WINDOW,
            max_datagram_size,
            algorithm,
            environment,
            clock,
        );
        recovery.set_pto_backoff_cap(config.pto_backoff_cap);
        recovery
    }

    pub(super) fn rebuild_traffic_analysis_scheduler(&mut self) {
        let policy = self.config.traffic_analysis_policy();
        let (rate_pps, constant_rate) = match policy.defense {
            crate::transport::config::TrafficAnalysisDefense::Off => (0, false),
            crate::transport::config::TrafficAnalysisDefense::FullPadding => {
                (policy.chaff_rate_pps, false)
            }
            crate::transport::config::TrafficAnalysisDefense::ConstantRate => {
                (policy.constant_rate_pps, true)
            }
        };
        let Some(rate_pps) = std::num::NonZeroU32::new(rate_pps) else {
            self.traffic_analysis = None;
            return;
        };

        let max_udp_payload_size = self.config.max_udp_payload_size as u32;
        let target_size = match policy.defense {
            crate::transport::config::TrafficAnalysisDefense::FullPadding => max_udp_payload_size,
            crate::transport::config::TrafficAnalysisDefense::ConstantRate => {
                policy.chaff_size_bytes.min(max_udp_payload_size)
            }
            crate::transport::config::TrafficAnalysisDefense::Off => 0,
        };
        log::warn!(
            "traffic-analysis defense enabled: mode={:?} rate_pps={} target_bytes={} estimated_max_bps={}",
            policy.defense,
            rate_pps,
            target_size,
            policy.estimated_max_bits_per_second(max_udp_payload_size)
        );
        self.traffic_analysis =
            Some(qf_stealth::TrafficAnalysisScheduler::with_lifecycle_with_clock(
                rate_pps.get(),
                target_size,
                true,
                constant_rate,
                Duration::from_millis(policy.idle_timeout_ms),
                Duration::from_millis(policy.ramp_down_ms),
                &self.clock,
            ));
    }

    /// Set the Destination Connection ID retained for the Initial packet space.
    ///
    /// For clients this also initializes the current destination CID used in the first Initial
    /// packet. For servers the current destination CID is learned from the peer's SCID when the
    /// first packet is received.
    pub(crate) fn set_initial_dcid(&mut self, dcid: ConnectionId) {
        self.initial_dcid = dcid;
        if !self.is_server {
            self.original_dcid = dcid;
            self.dcid = dcid;
        }
    }

    /// Retain the canonical client original DCID independently from Initial key derivation.
    pub(crate) fn set_original_dcid(&mut self, dcid: ConnectionId) {
        self.original_dcid = dcid;
    }

    pub(crate) fn set_retry_source_cid(&mut self, cid: ConnectionId) {
        self.retry_source_cid = Some(cid);
    }

    /// Set the current destination CID (what we put into outgoing DCID fields).
    pub(crate) fn set_destination_cid(&mut self, dcid: ConnectionId) {
        self.dcid = dcid;
        self.dest_cids.insert(&self.dcid);
    }

    /// Replace the construction snapshot before the connection's first TLS provider is enabled.
    pub(crate) fn set_environment_snapshot(
        &mut self,
        environment: Arc<crate::env_utils::EnvSnapshot>,
    ) {
        debug_assert!(self.tls_provider.is_none());
        debug_assert_eq!(self.recovery.bytes_in_flight, 0);
        let mut recovery = Self::configured_recovery_with_snapshot(
            &self.config,
            self.dgram_send_max_size,
            &environment,
            &self.clock,
        );
        recovery.set_initial_rtt(Duration::from_millis(self.config.initial_rtt_ms));
        self.recovery = recovery;
        // The replacement recovery carries a fresh congestion controller without
        // the FEC send/loss callbacks installed at construction; without this
        // reinstall the feedback counters stay zero forever and adaptive FEC
        // never observes transport evidence.
        self.install_recovery_fec_callbacks();
        self.environment = environment;
    }

    #[cfg(any(test, feature = "benches"))]
    pub(crate) fn new_with_role(
        scid: &[u8],
        local: SocketAddr,
        peer: SocketAddr,
        config: Config,
        is_server: bool,
    ) -> Result<Self, crate::error::ConnectionError> {
        Self::new_with_role_and_clock(
            scid,
            local,
            peer,
            config,
            is_server,
            crate::time_source::ProtocolClock::default(),
        )
    }

    pub(crate) fn new_with_role_and_clock(
        scid: &[u8],
        local: SocketAddr,
        peer: SocketAddr,
        config: Config,
        is_server: bool,
        clock: crate::time_source::ProtocolClock,
    ) -> Result<Self, crate::error::ConnectionError> {
        let dgram_send_max_size = config.max_udp_payload_size as usize;
        let initial_max_data = config.initial_max_data;
        let stream_limits = super::streams::StreamLimits::new(&config);
        let pmtu_enabled = config.pmtu_discovery_enabled();
        let pmtu_policy = config.pmtu_policy();
        let traffic_analysis_base_policy = config.traffic_analysis_policy();
        let version_negotiation = super::version::VersionNegotiationState::new(config.version);
        let environment = Arc::new(crate::env_utils::EnvSnapshot::capture());
        let initial_now = clock.now();
        let recovery = Self::configured_recovery_with_snapshot(
            &config,
            dgram_send_max_size,
            &environment,
            &clock,
        );
        let mut conn = Self {
            clock: clock.clone(),
            scid: ConnectionId::from_ref(scid),
            dcid: ConnectionId::default(),
            initial_dcid: ConnectionId::default(),
            original_dcid: ConnectionId::default(),
            is_server,
            is_established: false,
            handshake_done_queued: false,
            is_closed: false,
            is_draining: false,
            received_non_vn_packet: false,
            retry_accepted: false,
            retry_source_cid: None,
            peer_initial_scid: None,
            peer_cids_validated: false,
            handshake_settled: false,
            #[cfg(any(test, feature = "benches"))]
            test_only_transport_fixture: false,
            streams: HashMap::new(),
            local_addr: local,
            peer_addr: peer,
            config,
            version_negotiation,
            stats: Stats::default(),
            dgram_recv_queue: VecDeque::new(),
            dgram_send_queue: VecDeque::new(),
            protects_bulk: false,
            fec_frame_costs: VecDeque::new(),
            fec_recv_queue: VecDeque::new(),
            received_fec_tag: None,
            dgram_recv_freelist: Vec::new(),
            dgram_send_freelist: Vec::new(),
            dgram_send_max_size,
            timeout_count: 0,
            rtt: Duration::from_millis(0),
            cwnd: INITIAL_WINDOW,
            bytes_in_flight: 0,
            send_buffered_bytes: 0,
            path_id: 0,
            path_events: VecDeque::new(),
            validated_paths: HashSet::from([(local, peer)]),
            pending_path_validation: None,
            pending_path_frames: VecDeque::new(),
            last_migration_at: None,
            dest_cids: cid::ConnectionIdSet::new(),
            pkt_spaces: [
                pnspace::PktNumSpace::new_with_clock(clock.clone()),
                pnspace::PktNumSpace::new_with_clock(clock.clone()),
                pnspace::PktNumSpace::new_with_clock(clock.clone()),
            ],
            next_send_pn_by_space: [0, 0, 0],
            key_phase: false,
            write_key: WriteKeyUse::default(),
            readable_streams: VecDeque::new(),
            readable_stream_ids: HashSet::new(),
            reset_streams: VecDeque::new(),
            reset_stream_ids: HashSet::new(),
            writable_streams: VecDeque::new(),
            writable_stream_ids: HashSet::new(),
            local_error: None,
            remote_error: None,
            #[cfg(any(test, feature = "rust-tests"))]
            retired_scids: VecDeque::new(),
            bytes_in_flight_started: None,
            last_activity: initial_now,
            conn_max_data: initial_max_data,
            conn_bytes_recvd: 0,
            peer_max_data: initial_max_data,
            stream_limits,
            tls_provider: None,
            tls_profile: None,
            client_hello_cut: None,
            client_hello_ends: None,
            environment,
            conn_bytes_sent: 0,
            pending_control: VecDeque::new(),
            sent_control: std::collections::BTreeMap::new(),
            crypto: Arc::new(parking_lot::RwLock::new(packet::CryptoContext::default())),
            crypto_1rtt: arc_swap::ArcSwapOption::new(None),
            short_header_tag_reserve: 0,
            ecn_ect0: 0,
            ecn_ect1: 0,
            ecn_ce: 0,
            recovery,
            fec_escalation_threshold: 0.05,
            fec_cb_sent_packets: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            fec_cb_lost_packets: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            fec_cb_sent_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            fec_cb_lost_bytes: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            fec_acked_packets: 0,
            pending_probe_spaces: VecDeque::new(),
            zero_rtt_streams: HashSet::new(),
            zero_rtt_received_streams: HashSet::new(),
            zero_rtt_sent_pns: HashSet::new(),
            zero_rtt_received_bytes: 0,
            stream_transmissions: HashMap::new(),
            stream_retransmit_queue: VecDeque::new(),
            stream_transmission_by_pn: BTreeMap::new(),
            lost_stream_transmission_by_pn: BTreeMap::new(),
            next_stream_transmission_id: 0,
            stream_retransmit_bytes: 0,

            controller_permissions: crate::transport::ControllerPermissions::default(),
            observer: None,
            h3: None,
            strike_register: None,
            pmtu: PmtuState::new(pmtu_enabled, pmtu_policy)?,
            pmtu_probe_pn: None,
            pmtu_above_floor_pns: HashSet::new(),
            traffic_analysis: None,
            traffic_analysis_base_policy,
            traffic_analysis_escalation_ceiling: None,
            admitted_batch_defer: false,
            admitted_batch_reserved: 0,
            admitted_batch_dgram_skip: 0,
            admitted_batch_frames: Vec::new(),
            admitted_batch_control_indices: Vec::new(),
            admitted_batch_wire_reserved: 0,
            wire_ledger: None,
            idle_keepalive_mark: None,
            #[cfg(test)]
            admitted_seal_batch_calls: 0,
            #[cfg(test)]
            admitted_seal_batch_packets: 0,
        };
        conn.rebuild_traffic_analysis_scheduler();
        // Inherit strike register from config (server-side 0-RTT anti-replay).
        conn.strike_register = conn.config.strike_register.clone();
        // Apply configured initial RTT estimate before the first real measurement.
        conn.recovery.set_initial_rtt(Duration::from_millis(conn.config.initial_rtt_ms));
        conn.install_recovery_fec_callbacks();
        conn.refresh_path_count();
        Ok(conn)
    }

    #[cfg(any(test, feature = "benches"))]
    pub(crate) fn new_client(
        scid: &[u8],
        local: SocketAddr,
        peer: SocketAddr,
        config: Config,
    ) -> Result<Self, crate::error::ConnectionError> {
        Self::new_with_role(scid, local, peer, config, false)
    }

    #[cfg(any(test, feature = "benches"))]
    pub(crate) fn new_server(
        scid: &[u8],
        local: SocketAddr,
        peer: SocketAddr,
        config: Config,
    ) -> Result<Self, crate::error::ConnectionError> {
        Self::new_with_role(scid, local, peer, config, true)
    }

    /// Public wrapper to enable QUIC DATAGRAM queues via config
    pub fn enable_datagrams(&mut self, recv_q: usize, send_q: usize) {
        self.config.enable_dgram(recv_q, send_q);
    }
    pub(super) fn total_send_buffered_bytes(&self) -> usize {
        self.send_buffered_bytes
    }

    #[inline]
    fn stream_ledger_has_capacity(&self, payload_len: usize) -> bool {
        self.stream_transmissions.len() < MAX_STREAM_ORIGINAL_TRANSMISSIONS
            && self.stream_retransmit_bytes.saturating_add(payload_len)
                <= MAX_STREAM_RETRANSMIT_BYTES
    }

    pub(super) fn has_sendable_stream_frame(&self) -> bool {
        self.has_sendable_stream_frame_for(false)
    }

    pub(super) fn has_sendable_early_stream_frame(&self) -> bool {
        self.has_sendable_stream_frame_for(true)
    }

    fn has_sendable_stream_frame_for(&self, early_data_only: bool) -> bool {
        if self.stream_retransmit_queue.iter().any(|transmission_id| {
            self.stream_transmissions.get(transmission_id).is_some_and(|transmission| {
                transmission.queued && (!early_data_only || transmission.early_data)
            })
        }) {
            return true;
        }
        self.writable_streams.iter().any(|stream_id| {
            if early_data_only && !self.zero_rtt_streams.contains(stream_id) {
                return false;
            }
            let Some(stream) = self.streams.get(stream_id) else {
                return false;
            };
            let has_data = !stream.send_buf.is_empty();
            if has_data {
                self.stream_ledger_has_capacity(1)
            } else {
                stream.wants_fin() && self.stream_ledger_has_capacity(0)
            }
        })
    }

    pub(super) fn stage_stream_transmission(
        &mut self,
        stream_id: u64,
        offset: u64,
        data: Arc<[u8]>,
        fin: bool,
        early_data: bool,
    ) -> Result<u64, crate::error::ConnectionError> {
        if !self.stream_ledger_has_capacity(data.len()) {
            return Err(crate::error::ConnectionError::Done);
        }

        let transmission_id = self.allocate_stream_transmission_id()?;

        self.stream_retransmit_bytes = self.stream_retransmit_bytes.saturating_add(data.len());
        self.stream_transmissions.insert(
            transmission_id,
            StreamTransmission {
                stream_id,
                offset,
                data,
                fin,
                early_data,
                queued: true,
                active_packet: None,
                lost_packets: VecDeque::new(),
            },
        );
        self.count_unacknowledged(stream_id);
        self.stream_retransmit_queue.push_back(transmission_id);
        Ok(transmission_id)
    }

    fn count_unacknowledged(&mut self, stream_id: u64) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.unacknowledged = stream.unacknowledged.saturating_add(1);
        }
    }

    fn allocate_stream_transmission_id(&mut self) -> Result<u64, crate::error::ConnectionError> {
        let transmission_id = self.next_stream_transmission_id;
        self.next_stream_transmission_id = self.next_stream_transmission_id.wrapping_add(1);
        if self.stream_transmissions.contains_key(&transmission_id) {
            return Err(crate::error::ConnectionError::InvalidState);
        }
        Ok(transmission_id)
    }

    pub(super) fn split_queued_stream_transmission(
        &mut self,
        transmission_id: u64,
        prefix_len: usize,
    ) -> Result<u64, crate::error::ConnectionError> {
        let Some(transmission) = self.stream_transmissions.get(&transmission_id) else {
            return Err(crate::error::ConnectionError::InvalidState);
        };
        if !transmission.queued
            || transmission.active_packet.is_some()
            || prefix_len == 0
            || prefix_len >= transmission.data.len()
        {
            return Err(crate::error::ConnectionError::InvalidState);
        }
        if self.stream_transmissions.len() >= MAX_STREAM_TRANSMISSIONS {
            return Err(crate::error::ConnectionError::Done);
        }

        let stream_id = transmission.stream_id;
        let tail_offset = transmission.offset.saturating_add(prefix_len as u64);
        let prefix = Arc::<[u8]>::from(&transmission.data[..prefix_len]);
        let tail = Arc::<[u8]>::from(&transmission.data[prefix_len..]);
        let tail_fin = transmission.fin;
        let early_data = transmission.early_data;
        let lost_packets = transmission.lost_packets.clone();
        let tail_id = self.allocate_stream_transmission_id()?;

        let Some(transmission) = self.stream_transmissions.get_mut(&transmission_id) else {
            return Err(crate::error::ConnectionError::InvalidState);
        };
        transmission.data = prefix;
        transmission.fin = false;
        self.stream_transmissions.insert(
            tail_id,
            StreamTransmission {
                stream_id,
                offset: tail_offset,
                data: tail,
                fin: tail_fin,
                early_data,
                queued: true,
                active_packet: None,
                lost_packets: lost_packets.clone(),
            },
        );
        self.count_unacknowledged(stream_id);
        let tail_position = self
            .stream_retransmit_queue
            .iter()
            .position(|id| *id == transmission_id)
            .map_or(self.stream_retransmit_queue.len(), |position| position + 1);
        self.stream_retransmit_queue.insert(tail_position, tail_id);
        for packet_number in lost_packets {
            let transmission_ids =
                self.lost_stream_transmission_by_pn.entry(packet_number).or_default();
            if !transmission_ids.contains(&tail_id) {
                transmission_ids.push(tail_id);
            }
        }
        Ok(tail_id)
    }

    pub(super) fn preflight_staged_stream_frames(
        &self,
        frames: &[(u64, &StagedStreamFrame)],
    ) -> Result<(), crate::error::ConnectionError> {
        use crate::error::ConnectionError;

        let mut entries = self.stream_transmissions.len();
        let mut retained_bytes = self.stream_retransmit_bytes;
        let mut next_id = self.next_stream_transmission_id;
        let mut reserved_ids = SmallVec::<[u64; 8]>::new();
        let mut retained_cursors = SmallVec::<[(u64, usize, bool); 8]>::new();
        let mut fresh_cursors = SmallVec::<[(u64, usize, bool); 8]>::new();
        for &(_, stream_frame) in frames {
            let allocates_id = match stream_frame {
                StagedStreamFrame::Retained { source_id, start, len, offset, fin } => {
                    let source = self
                        .stream_transmissions
                        .get(source_id)
                        .ok_or(ConnectionError::InvalidState)?;
                    let cursor = Self::staged_stream_cursor(&mut retained_cursors, *source_id)?;
                    if !source.queued
                        || source.active_packet.is_some()
                        || cursor.2
                        || *start != cursor.1
                        || *offset != source.offset.saturating_add(*start as u64)
                        || *len > source.data.len().saturating_sub(*start)
                        || *fin != (source.fin && *start + *len == source.data.len())
                    {
                        return Err(ConnectionError::InvalidState);
                    }
                    cursor.1 += *len;
                    if cursor.1 == source.data.len() {
                        cursor.2 = true;
                        false
                    } else {
                        if entries >= MAX_STREAM_TRANSMISSIONS {
                            return Err(ConnectionError::Done);
                        }
                        entries += 1;
                        true
                    }
                }
                StagedStreamFrame::Fresh { stream_id, offset, data, fin, .. } => {
                    let stream =
                        self.streams.get(stream_id).ok_or(ConnectionError::InvalidState)?;
                    let cursor = Self::staged_stream_cursor(&mut fresh_cursors, *stream_id)?;
                    let available = stream.send_buf.len();
                    if cursor.2
                        || *offset != stream.send_off.saturating_add(cursor.1 as u64)
                        || data.len() > available.saturating_sub(cursor.1)
                        || *fin != (stream.wants_fin() && cursor.1 + data.len() == available)
                        || entries >= MAX_STREAM_ORIGINAL_TRANSMISSIONS
                    {
                        return Err(ConnectionError::InvalidState);
                    }
                    cursor.1 += data.len();
                    if *fin {
                        cursor.2 = true;
                    }
                    retained_bytes = retained_bytes.saturating_add(data.len());
                    if retained_bytes > MAX_STREAM_RETRANSMIT_BYTES {
                        return Err(ConnectionError::Done);
                    }
                    entries += 1;
                    true
                }
            };
            if allocates_id {
                if self.stream_transmissions.contains_key(&next_id)
                    || reserved_ids.contains(&next_id)
                {
                    return Err(ConnectionError::InvalidState);
                }
                reserved_ids.push(next_id);
                next_id = next_id.wrapping_add(1);
            }
        }
        Ok(())
    }

    pub(super) fn commit_staged_stream_frames(
        &mut self,
        frames: &[(u64, &StagedStreamFrame)],
    ) -> Result<(), crate::error::ConnectionError> {
        use crate::error::ConnectionError;

        let mut tails = SmallVec::<[(u64, u64); 8]>::new();
        for &(packet_number, stream_frame) in frames {
            match stream_frame {
                StagedStreamFrame::Retained { source_id, len, .. } => {
                    let current_id = tails
                        .iter()
                        .find(|(original_id, _)| original_id == source_id)
                        .map_or(*source_id, |(_, tail_id)| *tail_id);
                    let current_len = self
                        .stream_transmissions
                        .get(&current_id)
                        .ok_or(ConnectionError::InvalidState)?
                        .data
                        .len();
                    if *len < current_len {
                        let tail_id = self.split_queued_stream_transmission(current_id, *len)?;
                        if let Some((_, current_tail)) =
                            tails.iter_mut().find(|(original_id, _)| original_id == source_id)
                        {
                            *current_tail = tail_id;
                        } else {
                            tails.push((*source_id, tail_id));
                        }
                    }
                    self.commit_stream_transmission(current_id, packet_number);
                }
                StagedStreamFrame::Fresh { stream_id, offset, data, fin, early_data } => {
                    let transmission_id = self.stage_stream_transmission(
                        *stream_id,
                        *offset,
                        Arc::clone(data),
                        *fin,
                        *early_data,
                    )?;
                    let stream =
                        self.streams.get_mut(stream_id).ok_or(ConnectionError::InvalidState)?;
                    stream.send_off = stream.send_off.saturating_add(data.len() as u64);
                    stream.send_buf.drain(..data.len());
                    self.send_buffered_bytes = self.send_buffered_bytes.saturating_sub(data.len());
                    self.conn_bytes_sent = self.conn_bytes_sent.saturating_add(data.len() as u64);
                    self.stats.stream_sent_bytes =
                        self.stats.stream_sent_bytes.saturating_add(data.len() as u64);
                    let emptied = stream.send_buf.is_empty();
                    if emptied {
                        self.remove_front_writable_stream(*stream_id);
                    }
                    self.commit_stream_transmission(transmission_id, packet_number);
                }
            }
        }
        Ok(())
    }

    fn remove_stream_retransmit_queue_entry(&mut self, transmission_id: u64) {
        if self.stream_retransmit_queue.front() == Some(&transmission_id) {
            self.stream_retransmit_queue.pop_front();
        } else {
            self.stream_retransmit_queue.retain(|id| *id != transmission_id);
        }
    }

    pub(super) fn commit_stream_transmission(&mut self, transmission_id: u64, packet_number: u64) {
        let Some(transmission) = self.stream_transmissions.get_mut(&transmission_id) else {
            return;
        };
        transmission.queued = false;
        transmission.active_packet = Some(packet_number);
        self.remove_stream_retransmit_queue_entry(transmission_id);
        self.stream_transmission_by_pn.insert(packet_number, transmission_id);
    }

    pub(super) fn retire_stream_transmission(&mut self, transmission_id: u64) {
        let Some(transmission) = self.stream_transmissions.remove(&transmission_id) else {
            return;
        };
        self.stream_retransmit_bytes =
            self.stream_retransmit_bytes.saturating_sub(transmission.data.len());
        if let Some(packet_number) = transmission.active_packet {
            self.stream_transmission_by_pn.remove(&packet_number);
        }
        for packet_number in transmission.lost_packets {
            let remove_packet = if let Some(transmission_ids) =
                self.lost_stream_transmission_by_pn.get_mut(&packet_number)
            {
                transmission_ids.retain(|id| *id != transmission_id);
                transmission_ids.is_empty()
            } else {
                false
            };
            if remove_packet {
                self.lost_stream_transmission_by_pn.remove(&packet_number);
            }
        }
        if transmission.queued {
            self.remove_stream_retransmit_queue_entry(transmission_id);
        }
        self.on_stream_acknowledged(transmission.stream_id);
    }

    fn acknowledge_stream_transmission_packet(&mut self, packet_number: u64) {
        if let Some(transmission_id) = self.stream_transmission_by_pn.get(&packet_number).copied() {
            self.retire_stream_transmission(transmission_id);
            return;
        }
        let transmission_ids =
            self.lost_stream_transmission_by_pn.get(&packet_number).cloned().unwrap_or_default();
        for transmission_id in transmission_ids {
            self.retire_stream_transmission(transmission_id);
        }
    }

    /// Remember the control frames of one sent packet until its fate is known.
    pub(super) fn retain_control_frames(&mut self, packet_number: u64, indices: &[usize]) {
        let frames: smallvec::SmallVec<[Frame<'static>; 2]> = indices
            .iter()
            .filter_map(|&index| self.pending_control.get(index))
            .filter(|frame| Self::is_reliable_control_frame(frame))
            .cloned()
            .collect();
        if !frames.is_empty() {
            self.sent_control.insert(packet_number, frames);
        }
    }

    /// Whether the peer needs this frame even if its packet is lost (RFC 9000 section 13.3).
    /// Path validation repeats its own frames, and a blocked write reports itself again.
    fn is_reliable_control_frame(frame: &Frame<'_>) -> bool {
        matches!(
            frame,
            Frame::MaxData { .. }
                | Frame::MaxStreamData { .. }
                | Frame::MaxStreamsBidi { .. }
                | Frame::MaxStreamsUni { .. }
                | Frame::ResetStream { .. }
                | Frame::ResetStreamAt { .. }
                | Frame::StopSending { .. }
                | Frame::NewToken { .. }
                | Frame::NewConnectionId { .. }
                | Frame::RetireConnectionId { .. }
                | Frame::HandshakeDone
        )
    }

    /// Let a probe carry what has waited longest for its ACK (RFC 9002, section 6.2.4). A bare PING would only find out that
    /// it is missing, and the data would follow another round trip later. If the first copy arrives after all, its ACK
    /// retires both.
    fn resend_oldest_data(&mut self) {
        if let Some(number) = self.stream_transmission_by_pn.keys().min().copied() {
            self.lose_stream_transmission_packet(number);
        }
        if let Some(number) = self.sent_control.keys().min().copied() {
            self.restore_lost_control_frames(number);
        }
    }

    /// Queue what a lost packet carried. A limit returns with its present value, because an old
    /// one would be a promise that is long outdated.
    pub(super) fn restore_lost_control_frames(&mut self, packet_number: u64) {
        for frame in self.sent_control.remove(&packet_number).unwrap_or_default() {
            let frame = match frame {
                Frame::MaxData { .. } => Frame::MaxData { max: self.conn_max_data },
                Frame::MaxStreamsBidi { .. } => {
                    Frame::MaxStreamsBidi { max: self.peer_stream_limit(false) }
                }
                Frame::MaxStreamsUni { .. } => {
                    Frame::MaxStreamsUni { max: self.peer_stream_limit(true) }
                }
                Frame::MaxStreamData { stream_id, .. } => {
                    match self.streams.get(&stream_id) {
                        Some(stream) if stream.recv_final_size.is_none() && !stream.recv_done => {
                            Frame::MaxStreamData { stream_id, max: stream.max_stream_data_rx }
                        }
                        // The peer has nothing left to send.
                        _ => continue,
                    }
                }
                other => other,
            };
            if !self.pending_control.contains(&frame) {
                self.pending_control.push_front(frame);
            }
        }
    }

    pub(super) fn lose_stream_transmission_packet(&mut self, packet_number: u64) {
        let Some(transmission_id) = self.stream_transmission_by_pn.remove(&packet_number) else {
            return;
        };

        let mut evicted_packet = None;
        if let Some(transmission) = self.stream_transmissions.get_mut(&transmission_id) {
            if transmission.active_packet == Some(packet_number) {
                transmission.active_packet = None;
            }
            if transmission.lost_packets.len() == MAX_STREAM_LOST_PACKET_HISTORY {
                evicted_packet = transmission.lost_packets.pop_front();
            }
            transmission.lost_packets.push_back(packet_number);
            if !transmission.queued {
                transmission.queued = true;
                self.stream_retransmit_queue.push_back(transmission_id);
            }
        }
        if let Some(evicted_packet) = evicted_packet {
            let remove_packet = if let Some(transmission_ids) =
                self.lost_stream_transmission_by_pn.get_mut(&evicted_packet)
            {
                transmission_ids.retain(|id| *id != transmission_id);
                transmission_ids.is_empty()
            } else {
                false
            };
            if remove_packet {
                self.lost_stream_transmission_by_pn.remove(&evicted_packet);
            }
        }
        let transmission_ids =
            self.lost_stream_transmission_by_pn.entry(packet_number).or_default();
        if !transmission_ids.contains(&transmission_id) {
            transmission_ids.push(transmission_id);
        }
    }

    /// Apply the early-data decision. TLS reports it together with completion,
    /// before the first 1-RTT packet, so a rejection finds only 0-RTT packets.
    pub(super) fn finish_zero_rtt(&mut self, accepted: bool) {
        self.zero_rtt_streams.clear();
        let sent_packets = std::mem::take(&mut self.zero_rtt_sent_pns);
        if !accepted {
            for packet_number in &sent_packets {
                self.lose_stream_transmission_packet(*packet_number);
                self.pmtu_above_floor_pns.remove(packet_number);
            }
            if !sent_packets.is_empty() {
                self.recovery.discard_space(recovery::PacketSpace::Application);
                self.bytes_in_flight = self.recovery.bytes_in_flight;
                self.cwnd = self.recovery.cwnd;
                if self.bytes_in_flight == 0 {
                    self.bytes_in_flight_started = None;
                }
            }
        }
        for transmission in self.stream_transmissions.values_mut() {
            transmission.early_data = false;
        }
        if !self.is_server {
            self.crypto.write().clear_zero_rtt_keys();
        }
    }

    /// Retire what a packet carried that was taken for lost and arrived after all. `ranges` are half-open like those of
    /// every ACK: the packet at their end is the first one that is missing.
    pub(super) fn acknowledge_late_stream_packets(&mut self, ranges: &[(u64, u64)]) {
        let mut transmission_ids = Vec::new();
        for (start, end) in ranges.iter().filter(|(start, end)| start < end) {
            transmission_ids.extend(
                self.lost_stream_transmission_by_pn
                    .range(*start..*end)
                    .flat_map(|(_, transmission_ids)| transmission_ids.iter().copied()),
            );
        }
        transmission_ids.sort_unstable();
        transmission_ids.dedup();
        for transmission_id in transmission_ids {
            self.retire_stream_transmission(transmission_id);
        }
    }

    /// Whether the peer's address counts as validated for recovery purposes
    /// (RFC 9002 sec. 6.2.2.1). Clients are never amplification-limited; for a
    /// server, handshake completion implies validation happened by then.
    fn client_address_validated(&self) -> bool {
        !self.is_server || self.tls_handshake_complete()
    }

    /// Earliest loss/PTO deadline across all packet number spaces
    /// (RFC 9002 sec. 6.1.2/sec. 6.2.1). `None` disarms the recovery timer.
    pub fn recovery_deadline(&self) -> Option<Instant> {
        self.recovery.loss_detection_timeout(
            self.tls_handshake_complete(),
            self.is_server,
            self.client_address_validated(),
        )
    }

    /// Earliest instant at which the TLS provider releases deferred handshake
    /// output (cosmetic profile timing). `None` when no provider gate is armed.
    /// Callers must keep polling `send` at this deadline: the first flight is
    /// intentionally held and never dropped.
    pub fn handshake_send_ready_at(&self) -> Option<Instant> {
        self.tls_provider.as_ref().and_then(|provider| provider.handshake_send_ready_at())
    }

    /// Runs the recovery loss-detection timer: declares time-threshold losses
    /// or queues PTO probes (RFC 9002 A.8). Event loops call this when
    /// [`recovery_deadline`](Self::recovery_deadline) expires.
    pub fn on_recovery_timeout(&mut self, now: Instant) {
        let outcome = self.recovery.on_loss_detection_timeout(
            self.tls_handshake_complete(),
            self.is_server,
            now,
        );
        // Time-threshold losses: retire stream transmissions, PMTU, crypto.
        for (space, pn, sz) in &outcome.lost {
            self.stats.lost = self.stats.lost.saturating_add(1);
            self.stats.lost_bytes = self.stats.lost_bytes.saturating_add(*sz as u64);
            if *space == recovery::PacketSpace::Application {
                crate::telemetry::QUIC_PACKETS_LOST.inc();
                self.zero_rtt_sent_pns.remove(pn);
                self.lose_stream_transmission_packet(*pn);
                self.restore_lost_control_frames(*pn);
                self.pmtu_above_floor_pns.remove(pn);
                if self.pmtu_probe_pn == Some(*pn) {
                    self.pmtu.on_probe_lost();
                    self.pmtu_probe_pn = None;
                }
            }
        }
        if !outcome.crypto_lost.is_empty() {
            let mut crypto_error = None;
            for (space, off, len) in &outcome.crypto_lost {
                if let Err(error) = self.requeue_crypto_range(*space, *off, *len) {
                    crypto_error = Some(error);
                    break;
                }
            }
            if let Some(error) = crypto_error {
                self.fail_crypto_stream(error);
                return;
            }
        }
        if !outcome.lost.is_empty() {
            self.cwnd = self.recovery.cwnd;
        }
        // PTO probes: handshake spaces requeue their retained CRYPTO (the
        // flight loop re-emits it or sends a PING-only probe), the app space
        // gets a PING in the 1-RTT assembly, together with its oldest data.
        for space in outcome.probe_spaces {
            match space {
                recovery::PacketSpace::Application => {
                    self.resend_oldest_data();
                    // Two packets, so that one more loss does not double the wait again.
                    self.pending_probe_spaces.push_back(space);
                }
                recovery::PacketSpace::Initial | recovery::PacketSpace::Handshake => {
                    self.requeue_all_crypto(space);
                }
            }
            self.pending_probe_spaces.push_back(space);
        }
    }

    /// Applies the connection-level reactions of an ACK processed by the
    /// canonical recovery owner: stream retirement, PMTU bookkeeping, CRYPTO
    /// range ack/requeue, stats, RTT mirror, and the FEC clean-ACK counter.
    pub(super) fn apply_ack_outcome(
        &mut self,
        space: recovery::PacketSpace,
        outcome: recovery::AckOutcome,
        now: Instant,
    ) {
        if !outcome.crypto_acked.is_empty() || !outcome.crypto_lost.is_empty() {
            let mut crypto_error = None;
            for (off, len) in &outcome.crypto_acked {
                if let Err(error) = self.ack_crypto_range(space, *off, *len) {
                    crypto_error = Some(error);
                    break;
                }
            }
            if crypto_error.is_none() {
                for (off, len) in &outcome.crypto_lost {
                    if let Err(error) = self.requeue_crypto_range(space, *off, *len) {
                        crypto_error = Some(error);
                        break;
                    }
                }
            }
            if let Some(error) = crypto_error {
                self.fail_crypto_stream(error);
                return;
            }
        }
        if space == recovery::PacketSpace::Application {
            crate::telemetry::QUIC_PACKETS_LOST.inc_by(outcome.lost.len() as u64);
            crate::telemetry::QUIC_PACKETS_FALSELY_LOST.inc_by(outcome.falsely_lost as u64);
        }
        let mut above_floor_acked = false;
        let acked_packet_count = outcome.acked_on_path as u64;
        let mut acked_bytes = 0usize;
        for &(pn, sz) in &outcome.newly_acked {
            acked_bytes = acked_bytes.saturating_add(sz);
            if space == recovery::PacketSpace::Application {
                self.zero_rtt_sent_pns.remove(&pn);
                self.sent_control.remove(&pn);
                self.acknowledge_stream_transmission_packet(pn);
                above_floor_acked |= self.pmtu_above_floor_pns.remove(&pn);
                if self.pmtu_probe_pn == Some(pn) {
                    let previous_mtu = self.pmtu.effective_mtu();
                    self.pmtu.on_probe_acked(now);
                    if self.pmtu.effective_mtu() != previous_mtu {
                        log::info!(
                            "DPLPMTUD confirmed path MTU: {}B -> {}B",
                            previous_mtu,
                            self.pmtu.effective_mtu()
                        );
                    }
                    self.pmtu_probe_pn = None;
                }
            }
        }
        for &(pn, sz) in &outcome.lost {
            self.stats.lost = self.stats.lost.saturating_add(1);
            self.stats.lost_bytes = self.stats.lost_bytes.saturating_add(sz as u64);
            if space == recovery::PacketSpace::Application {
                self.lose_stream_transmission_packet(pn);
                self.restore_lost_control_frames(pn);
                self.pmtu_above_floor_pns.remove(&pn);
                if self.pmtu_probe_pn == Some(pn) {
                    self.pmtu.on_probe_lost();
                    self.pmtu_probe_pn = None;
                }
            }
        }
        if let Some(sample) = outcome.rtt_sample {
            self.rtt = sample;
        }
        self.stats.acked_bytes = self.stats.acked_bytes.saturating_add(acked_bytes as u64);
        if !outcome.newly_acked.is_empty() || !outcome.lost.is_empty() {
            self.cwnd = self.recovery.cwnd;
        }
        // Only a packet above the safe floor proves that the discovered
        // capacity remains usable. Floor-sized ACKs cannot mask a black hole.
        if above_floor_acked {
            self.pmtu.on_packet_acked(self.pmtu.effective_mtu(), now);
        }
        if space == recovery::PacketSpace::Application {
            self.fec_acked_packets = self.fec_acked_packets.saturating_add(acked_packet_count);
        }
        // An ACK of a mere probe says nothing about Finished. Without the keys it could never be sent again, and both ends
        // would wait for each other for good.
        if space == recovery::PacketSpace::Handshake
            && !outcome.crypto_acked.is_empty()
            && !self.recovery.has_unacked_crypto(space)
            && self.tls_handshake_complete()
        {
            self.confirm_client_handshake();
        }
        if let Some(evidence) = outcome.persistent_congestion_evidence {
            log::info!(
                "persistent congestion established; cwnd={} space={:?} pmtu_effective={} largest_acked={} ack_delay_us={} largest_acked_age_known={} largest_acked_age_us={} acked_packets={} ack_lost_packets={} ack_packet_threshold_losses={} ack_time_threshold_losses={} run_start_pn={} run_min_packet_size={} run_max_packet_size={} run_control_packets={} run_stream_packets={} run_stream_fresh_packets={} run_stream_retransmission_packets={} run_datagram_packets={} terminal_lost_pn={} terminal_packet_threshold={} terminal_time_threshold={} lost_packets={} smoothed_rtt_us={} rtt_variance_us={} loss_delay_us={} period_us={} run_us={}",
                self.recovery.cwnd,
                space,
                self.pmtu.effective_mtu(),
                evidence.largest_acked,
                evidence.triggering_ack_delay.as_micros(),
                evidence.largest_acked_packet_age.is_some(),
                evidence
                    .largest_acked_packet_age
                    .map(|age| age.as_micros())
                    .unwrap_or(0),
                evidence.triggering_ack_newly_acked_packets,
                evidence.triggering_ack_lost_packets,
                evidence.triggering_ack_packet_threshold_losses,
                evidence.triggering_ack_time_threshold_losses,
                evidence.run_start_pn,
                evidence.run_min_packet_size,
                evidence.run_max_packet_size,
                evidence.run_control_packets,
                evidence.run_stream_packets,
                evidence.run_stream_fresh_packets,
                evidence.run_stream_retransmission_packets,
                evidence.run_datagram_packets,
                evidence.terminal_lost_pn,
                evidence.terminal_loss_by_packet_threshold,
                evidence.terminal_loss_by_time_threshold,
                evidence.lost_packet_count,
                evidence.smoothed_rtt.as_micros(),
                evidence.rtt_variance.as_micros(),
                evidence.loss_delay.as_micros(),
                evidence.period.as_micros(),
                evidence.run_end.saturating_duration_since(evidence.run_start).as_micros(),
            );
        }
    }

    pub(super) fn refresh_path_count(&mut self) {
        self.stats.paths_count = self
            .validated_paths
            .len()
            .saturating_add(usize::from(self.pending_path_validation.is_some()));
    }

    fn path_validation_budget_allows(
        &self,
        path: &PendingPathValidation,
        frame: &Frame<'_>,
    ) -> bool {
        if path.origin != PathValidationOrigin::PeerPath {
            return true;
        }
        let Some(frame_len) = frames::wire_len(frame).ok() else {
            return false;
        };
        let estimated_packet_len = 1usize
            .saturating_add(self.dcid.as_ref().len())
            .saturating_add(4)
            .saturating_add(frame_len)
            .saturating_add(self.tag_reserve_1rtt());
        let max_factor = self.config.max_amplification_factor.max(1);
        path.sent_bytes.saturating_add(estimated_packet_len)
            <= path.received_bytes.saturating_mul(max_factor)
    }

    fn queue_targeted_path_frame(
        &mut self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        frame: Frame<'static>,
    ) {
        self.pending_path_frames.push_back(PendingPathFrame { local_addr, peer_addr, frame });
    }

    fn count_pending_path_responses(&self, local_addr: SocketAddr, peer_addr: SocketAddr) -> usize {
        self.pending_path_frames
            .iter()
            .filter(|item| {
                item.local_addr == local_addr
                    && item.peer_addr == peer_addr
                    && matches!(item.frame, Frame::PathResponse { .. })
            })
            .count()
    }

    pub(super) fn pop_targeted_path_frame_for_send(&mut self) -> Option<PendingPathFrame> {
        self.poll_path_validation_timeout(self.clock.now());

        if let Some(front) = self.pending_path_frames.front() {
            if let Some(path) = self.pending_path_validation.as_ref() {
                if path.matches_path(front.local_addr, front.peer_addr)
                    && !self.path_validation_budget_allows(path, &front.frame)
                {
                    return None;
                }
            }
        }

        self.pending_path_frames.pop_front()
    }

    /// Returns whether a queued PATH_CHALLENGE or PATH_RESPONSE can be emitted now.
    ///
    /// Outer datagram owners use this to prioritize validation traffic ahead of
    /// buffered application/FEC output without bypassing the server amplification
    /// budget enforced by `Self::pop_targeted_path_frame_for_send`.
    pub fn has_sendable_path_control(&mut self) -> bool {
        self.poll_path_validation_timeout(self.clock.now());

        let Some(front) = self.pending_path_frames.front() else {
            return false;
        };
        self.pending_path_validation.as_ref().is_none_or(|path| {
            !path.matches_path(front.local_addr, front.peer_addr)
                || self.path_validation_budget_allows(path, &front.frame)
        })
    }

    pub(super) fn mark_unvalidated_path_send(
        &mut self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        bytes: usize,
    ) {
        if let Some(path) = self.pending_path_validation.as_mut() {
            if path.matches_path(local_addr, peer_addr) {
                path.sent_bytes = path.sent_bytes.saturating_add(bytes);
            }
        }
    }

    pub(super) fn enqueue_path_response(
        &mut self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        data: [u8; 8],
    ) {
        if self.count_pending_path_responses(local_addr, peer_addr)
            >= self.config.path_challenge_recv_max_queue_len.max(1)
        {
            return;
        }
        self.queue_targeted_path_frame(local_addr, peer_addr, Frame::PathResponse { data });
    }

    fn emit_failed_validation(&mut self, local_addr: SocketAddr, peer_addr: SocketAddr) {
        self.path_events.push_back(PathEvent::FailedValidation(local_addr, peer_addr));
    }

    fn discard_own_path_challenge(&mut self, path: &PendingPathValidation) {
        self.pending_path_frames.retain(|frame| {
            let is_own_challenge = path.matches_path(frame.local_addr, frame.peer_addr)
                && matches!(
                    &frame.frame,
                    Frame::PathChallenge { data } if *data == path.challenge
                );
            !is_own_challenge
        });
    }

    pub(super) fn poll_path_validation_timeout(&mut self, now: Instant) {
        let should_fail = self.pending_path_validation.as_ref().is_some_and(|path| {
            now.saturating_duration_since(path.issued_at) >= PATH_VALIDATION_TIMEOUT
        });
        if !should_fail {
            return;
        }

        let Some(path) = self.pending_path_validation.take() else {
            return;
        };
        self.discard_own_path_challenge(&path);
        self.emit_failed_validation(path.local_addr, path.peer_addr);
        self.refresh_path_count();
    }

    pub(super) fn begin_path_validation(
        &mut self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        origin: PathValidationOrigin,
        initial_received_bytes: usize,
    ) -> Result<u64, crate::error::ConnectionError> {
        self.poll_path_validation_timeout(self.clock.now());

        if self.validated_paths.contains(&(local_addr, peer_addr)) {
            return Ok(self.path_id);
        }

        if let Some(path) = self.pending_path_validation.as_ref() {
            if path.matches_path(local_addr, peer_addr) {
                return Ok(path.path_id);
            }
            return Err(crate::error::ConnectionError::InvalidState);
        }

        if origin != PathValidationOrigin::PeerPath
            && self.last_migration_at.is_some_and(|last| {
                self.clock.elapsed_since(last) < self.config.migration_policy.cooldown
            })
        {
            return Err(crate::error::ConnectionError::InvalidState);
        }

        let mut challenge = [0u8; 8];
        crate::transport::rand::rand_bytes(&mut challenge);
        let next_path_id = self.path_id.wrapping_add(1);
        let issued_at = self.clock.now();
        let path = PendingPathValidation {
            path_id: next_path_id,
            old_local_addr: self.local_addr,
            old_peer_addr: self.peer_addr,
            local_addr,
            peer_addr,
            challenge,
            issued_at,
            received_bytes: initial_received_bytes,
            sent_bytes: 0,
            origin,
        };
        self.pending_path_validation = Some(path);
        self.queue_targeted_path_frame(
            local_addr,
            peer_addr,
            Frame::PathChallenge { data: challenge },
        );
        self.path_events.push_back(PathEvent::New(local_addr, peer_addr));
        self.refresh_path_count();
        Ok(next_path_id)
    }

    pub(super) fn observe_incoming_path(
        &mut self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        received_bytes: usize,
    ) {
        if self.local_addr == local_addr && self.peer_addr == peer_addr {
            return;
        }

        if let Some(path) = self.pending_path_validation.as_mut() {
            if path.matches_path(local_addr, peer_addr) {
                path.received_bytes = path.received_bytes.saturating_add(received_bytes);
            }
            return;
        }

        if self.config.disable_active_migration {
            return;
        }

        if self.last_migration_at.is_some_and(|last| {
            self.clock.elapsed_since(last) < self.config.migration_policy.cooldown
        }) {
            return;
        }

        let _ = self.begin_path_validation(
            local_addr,
            peer_addr,
            PathValidationOrigin::PeerPath,
            received_bytes,
        );
    }

    pub(super) fn handle_path_response_frame(
        &mut self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        data: [u8; 8],
    ) {
        self.poll_path_validation_timeout(self.clock.now());

        let Some(path) = self.pending_path_validation.as_ref() else {
            return;
        };
        if !path.matches_path(local_addr, peer_addr) || path.challenge != data {
            return;
        }

        let Some(path) = self.pending_path_validation.take() else {
            return;
        };
        let now = self.clock.now();
        self.discard_own_path_challenge(&path);
        self.local_addr = path.local_addr;
        self.peer_addr = path.peer_addr;
        self.path_id = path.path_id;
        let kind = if path.old_local_addr.ip() == path.local_addr.ip()
            && path.old_peer_addr.ip() == path.peer_addr.ip()
        {
            crate::transport::cc::PathChangeKind::PortRebinding
        } else {
            crate::transport::cc::PathChangeKind::NewAddress
        };
        self.recovery.on_path_change(
            kind,
            now.saturating_duration_since(path.issued_at),
            self.config.migration_policy,
            now,
        );
        self.cwnd = self.recovery.cwnd;
        self.validated_paths.insert((path.local_addr, path.peer_addr));
        self.last_migration_at = Some(now);
        self.path_events.push_back(PathEvent::Validated(path.local_addr, path.peer_addr));
        if path.old_local_addr != path.local_addr || path.old_peer_addr != path.peer_addr {
            self.path_events.push_back(PathEvent::PeerMigrated(path.old_peer_addr, path.peer_addr));
        }
        self.refresh_path_count();
    }

    /// Returns whether validation is active for the exact network path.
    pub fn is_path_validation_pending(
        &self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
    ) -> bool {
        self.pending_path_validation
            .as_ref()
            .is_some_and(|path| path.matches_path(local_addr, peer_addr))
    }

    /// Returns pending path validation state for test assertions.
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn pending_path_validation_for_test(
        &self,
    ) -> Option<(u64, SocketAddr, SocketAddr, [u8; 8])> {
        self.pending_path_validation
            .as_ref()
            .map(|path| (path.path_id, path.local_addr, path.peer_addr, path.challenge))
    }

    /// Injects a PATH_RESPONSE for test-driven path validation.
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn receive_path_response_for_test(
        &mut self,
        local_addr: SocketAddr,
        peer_addr: SocketAddr,
        data: [u8; 8],
    ) {
        self.handle_path_response_frame(local_addr, peer_addr, data);
    }

    /// Forces the pending path validation to expire for timeout testing.
    #[cfg(any(test, feature = "rust-tests"))]
    pub fn expire_pending_path_validation_for_test(&mut self) {
        if let Some(path) = self.pending_path_validation.as_mut() {
            path.issued_at = Instant::now() - PATH_VALIDATION_TIMEOUT - Duration::from_millis(1);
        }
        self.poll_path_validation_timeout(Instant::now());
    }

    // ============================================================================
    // Real-TLS Integration Methods
    // ============================================================================

    /// Enable the rustls-backed TLS provider.
    pub(crate) fn enable_tls(
        &mut self,
        profile_name: &str,
    ) -> Result<(), crate::error::ConnectionError> {
        if self.is_server && self.original_dcid.is_empty() {
            return Err(crate::error::ConnectionError::TlsError(
                "server original destination connection ID is unavailable".to_string(),
            ));
        }
        log::info!("Enabling rustls TLS provider with profile: {}", profile_name);

        // The TLS provider emits complete packet-key bundles through the transport-owned
        // installation port after each rustls key transition.
        let mut available_versions = self.config.supported_versions.clone();
        available_versions.push(self.version_negotiation.grease);
        let version_information = super::version::VersionInformation {
            chosen: self.config.version,
            available: available_versions,
        }
        .encode_parameter()?;

        let server_early_data_ready = self
            .strike_register
            .as_ref()
            .is_some_and(|register| register.max_early_data_size() > 0);
        let early_data =
            self.config.enable_early_data && (!self.is_server || server_early_data_ready);
        if self.config.enable_early_data && self.is_server && !server_early_data_ready {
            log::warn!(
                "server 0-RTT remains disabled without a valid anti-replay register and byte limit"
            );
        }
        let connection_ids = if self.is_server {
            qf_stealth::transport_params::HandshakeConnectionIds::server(
                self.scid.as_ref(),
                self.original_dcid.as_ref(),
                self.retry_source_cid.as_ref().map(AsRef::as_ref),
            )
        } else {
            qf_stealth::transport_params::HandshakeConnectionIds::client(self.scid.as_ref())
        };
        let mut provider = crate::qftls::create_provider_for_version_with_ca_with_snapshot_and_clock_and_max_udp_payload(
            self.is_server,
            self.config.verify_peer,
            self.config.version,
            &version_information,
            self.config.verify_locations_file.as_deref(),
            &self.environment,
            &self.clock,
            self.config.max_udp_payload_size as usize,
            &connection_ids,
            self.config.ech_config_list.as_deref(),
            early_data,
        )?;
        if early_data {
            provider.enable_0rtt()?;
        }

        // Store provider
        self.tls_provider = Some(provider);
        self.adopt_advertised_limits()?;

        if let Some(provider_ref) = self.tls_provider.as_ref() {
            log::info!("TLS provider enabled: {}", provider_ref.provider_name());
        } else {
            return Err(crate::error::ConnectionError::InvalidState);
        }

        // Install Initial secrets/HP from DCID for early Long Header encryption.
        // QUIC initial keys are direction-specific:
        // - Client: write=client_secret, read=server_secret
        // - Server: write=server_secret, read=client_secret
        // RFC 9001: Initial secrets derive from the Destination Connection ID
        // in the packet being accepted. After Retry the server receives its
        // Retry SCID in that field, while the client re-derives explicitly in
        // the Retry receive path.
        let initial_dcid = if !self.initial_dcid.is_empty() {
            self.initial_dcid.as_ref()
        } else {
            self.dcid.as_ref()
        };
        let (client_secret, server_secret) =
            packet::derive_initial_secrets(initial_dcid, self.config.version)?;
        {
            let (read_secret, write_secret) = if self.is_server {
                (client_secret.as_slice(), server_secret.as_slice())
            } else {
                (server_secret.as_slice(), client_secret.as_slice())
            };
            let mut crypto = self.crypto.write();
            crypto.install_aes_gcm_initial(read_secret, write_secret, self.config.version)?;
            crypto.install_hp_initial(read_secret, write_secret, self.config.version)?;
        }

        Ok(())
    }

    /// Configure TLS provider with a specific profile and SNI.
    pub(crate) fn configure_tls(
        &mut self,
        profile: &qf_stealth::TlsProfile,
        sni: &str,
    ) -> Result<(), crate::error::ConnectionError> {
        let Some(provider) = &mut self.tls_provider else {
            return Err(crate::error::ConnectionError::InvalidState);
        };

        let mut effective = profile.clone();
        if !sni.is_empty() {
            effective.sni = Some(sni.to_string());
        }
        provider.configure(&effective)?;
        self.tls_profile = Some(effective);
        self.start_packet_numbers();
        self.adopt_advertised_limits()
    }

    /// Count the first packets from where the browser does. Without effect once one was sent.
    pub(super) fn start_packet_numbers(&mut self) {
        let Some(profile) = self.tls_profile.as_ref().filter(|_| !self.is_server) else { return };
        let initial = &mut self.next_send_pn_by_space[0];
        if *initial == 0 {
            let family = qf_stealth::EngineFamily::from_browser(profile.browser);
            *initial = qf_stealth::transport_params::transport_param_fixture(family)
                .first_packet_number(&mut ::rand::rng());
        }
    }

    /// Process TLS handshake with optional cover CH override.
    pub(crate) fn do_tls_handshake(
        &mut self,
        override_template: Option<&str>,
    ) -> Result<bool, crate::error::ConnectionError> {
        if let Some(provider) = &mut self.tls_provider {
            // Apply cover layer CH override if supported and requested.
            if let Some(template_name) = override_template {
                if provider.supports_ch_override() {
                    // Create simple template bytes; cover layer expands details.
                    let template_bytes = template_name.as_bytes();
                    provider.apply_ch_override(template_bytes)?;
                }
            }

            // HTTP/3 is an application-layer owner configured by
            // QuicFuscateConnection after transport establishment. Creating a
            // second default H3 owner here would queue another control-stream
            // SETTINGS prologue before the persona-configured owner starts.
            Ok(provider.handshake_complete()
                && self.version_negotiation.peer_information_validated
                && self.peer_cids_validated)
        } else {
            #[cfg(any(test, feature = "benches"))]
            if self.test_only_transport_fixture {
                return Ok(true);
            }
            Err(crate::error::ConnectionError::InvalidState)
        }
    }

    /// Returns true after rustls completes and authenticated peer version information is valid.
    /// This is intentionally distinct from transport liveness/establishment.
    pub fn tls_handshake_complete(&self) -> bool {
        self.tls_provider
            .as_ref()
            .map(|provider| {
                provider.handshake_complete()
                    && self.version_negotiation.peer_information_validated
                    && self.peer_cids_validated
            })
            .unwrap_or({
                #[cfg(any(test, feature = "benches"))]
                {
                    self.test_only_transport_fixture
                }
                #[cfg(not(any(test, feature = "benches")))]
                {
                    false
                }
            })
    }
}

#[cfg(test)]
mod simultaneous_path_validation_tests {
    use super::*;

    fn migrating_connection() -> (Connection, SocketAddr, SocketAddr, [u8; 8]) {
        let mut config =
            Config::new_with_version(crate::transport::PROTOCOL_VERSION).expect("transport config");
        config
            .set_migration_policy(crate::transport::MigrationPolicy {
                port_rebinding_cwnd_factor: 0.5,
                cooldown: Duration::ZERO,
                probe_target: crate::transport::MigrationProbeTarget::PreviousWindow,
            })
            .expect("migration policy");
        let local: SocketAddr = "127.0.0.1:41000".parse().expect("local address");
        let migrated_local: SocketAddr = "127.0.0.1:41001".parse().expect("migrated local address");
        let peer: SocketAddr = "127.0.0.1:4433".parse().expect("peer address");
        let scid = ConnectionId::from_ref(b"path-race");
        let mut connection =
            packet::connect(None, scid.as_ref(), local, peer, &mut config).expect("connection");
        connection.migrate(migrated_local, peer).expect("migration");
        let (_, _, _, challenge) =
            connection.pending_path_validation_for_test().expect("pending validation");
        (connection, migrated_local, peer, challenge)
    }

    #[test]
    fn successful_validation_preserves_peer_path_response() {
        let (mut connection, migrated_local, peer, own_challenge) = migrating_connection();
        let peer_challenge = [0xA5; 8];
        connection.enqueue_path_response(migrated_local, peer, peer_challenge);

        connection.handle_path_response_frame(migrated_local, peer, own_challenge);

        let queued = connection
            .pop_targeted_path_frame_for_send()
            .expect("peer PATH_RESPONSE must remain queued");
        assert_eq!(queued.local_addr, migrated_local);
        assert_eq!(queued.peer_addr, peer);
        assert!(matches!(
            queued.frame,
            Frame::PathResponse { data } if data == peer_challenge
        ));
    }

    #[test]
    fn validation_timeout_preserves_peer_path_response() {
        let (mut connection, migrated_local, peer, _) = migrating_connection();
        let peer_challenge = [0x5A; 8];
        connection.enqueue_path_response(migrated_local, peer, peer_challenge);

        connection.expire_pending_path_validation_for_test();

        let queued = connection
            .pop_targeted_path_frame_for_send()
            .expect("peer PATH_RESPONSE must survive local validation timeout");
        assert_eq!(queued.local_addr, migrated_local);
        assert_eq!(queued.peer_addr, peer);
        assert!(matches!(
            queued.frame,
            Frame::PathResponse { data } if data == peer_challenge
        ));
    }

    /// A connection on its first path, without any migration of its own.
    fn resting_connection(config: impl FnOnce(&mut Config)) -> (Connection, SocketAddr) {
        let mut settings =
            Config::new_with_version(crate::transport::PROTOCOL_VERSION).expect("transport config");
        config(&mut settings);
        let local: SocketAddr = "127.0.0.1:41000".parse().expect("local address");
        let peer: SocketAddr = "127.0.0.1:4433".parse().expect("peer address");
        let scid = ConnectionId::from_ref(b"path-rest");
        let connection =
            packet::connect(None, scid.as_ref(), local, peer, &mut settings).expect("connection");
        (connection, local)
    }

    /// Anybody can send from a forged address. The victim there must not get more than three times as much.
    #[test]
    fn an_unproven_address_gets_at_most_three_times_what_it_sent() {
        let (mut connection, local) = resting_connection(|_| {});
        let claimed: SocketAddr = "198.51.100.7:4433".parse().expect("claimed address");
        // Header byte, connection ID, packet number, PATH_CHALLENGE and authentication tag.
        let challenge = 1 + connection.dcid.as_ref().len() + 4 + 9 + connection.tag_reserve_1rtt();
        let needed = challenge.div_ceil(3);
        connection.observe_incoming_path(local, claimed, needed - 1);
        assert!(!connection.has_sendable_path_control());
        assert!(connection.pop_targeted_path_frame_for_send().is_none());
        connection.observe_incoming_path(local, claimed, 1);
        assert!(connection.has_sendable_path_control());
        assert!(connection.pop_targeted_path_frame_for_send().is_some());

        connection.mark_unvalidated_path_send(local, claimed, challenge);
        connection.enqueue_path_response(local, claimed, [7; 8]);
        assert!(!connection.has_sendable_path_control(), "the allowance is used up");
        connection.observe_incoming_path(local, claimed, needed);
        assert!(connection.has_sendable_path_control());
    }

    #[test]
    fn a_flood_of_challenges_queues_a_bounded_number_of_answers() {
        let (mut connection, local) =
            resting_connection(|config| config.path_challenge_recv_max_queue_len = 3);
        let peer = connection.peer_addr;
        for value in 0..50 {
            connection.enqueue_path_response(local, peer, [value; 8]);
        }
        assert_eq!(connection.count_pending_path_responses(local, peer), 3);
    }

    #[test]
    fn the_right_answer_from_another_address_proves_nothing() {
        let (mut connection, migrated_local, peer, challenge) = migrating_connection();
        let elsewhere: SocketAddr = "198.51.100.7:4433".parse().expect("another address");
        connection.handle_path_response_frame(migrated_local, elsewhere, challenge);
        assert!(connection.is_path_validation_pending(migrated_local, peer));
        assert_ne!(connection.local_addr, migrated_local);
        connection.handle_path_response_frame(migrated_local, peer, challenge);
        assert_eq!((connection.local_addr, connection.peer_addr), (migrated_local, peer));
    }

    #[test]
    fn a_new_address_is_ignored_if_migration_is_off_or_was_just_done() {
        let moved: SocketAddr = "198.51.100.7:4433".parse().expect("new address");
        for (disabled, just_moved) in [(false, false), (true, false), (false, true)] {
            let (mut connection, local) =
                resting_connection(|config| config.disable_active_migration = disabled);
            assert!(connection.config.migration_policy.cooldown > Duration::ZERO);
            connection.last_migration_at = just_moved.then(|| connection.clock.now());
            connection.observe_incoming_path(local, moved, 1_200);
            let is_followed = connection.is_path_validation_pending(local, moved);
            assert_eq!(is_followed, !disabled && !just_moved, "{disabled} {just_moved}");
        }
    }
}
