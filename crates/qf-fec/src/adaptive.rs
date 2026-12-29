//! Sending side of FEC: decides from the measured loss whether and how often a
//! repair is sent, and codes it.

use crate::cadence::{repair_interval, ADAPTIVE_WINDOW, MAX_REPAIR_INTERVAL, REPAIR_ORDINALS};
use crate::manager::ModeManager;
use crate::wire::{self, WireError, WireProfile};
use crate::{
    Encoder, FecConfig, FecControlPolicy, FecMode, FecPacket, FecPolicyChange, FecRuntimePolicy,
    FecTelemetrySnapshot, LossEstimator,
};
use qf_common::env_utils::EnvSnapshot;
use qf_memory_pool::MemoryPool;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Adaptive FEC controller and encoder of one connection.
pub struct AdaptiveFec {
    /// Kept for policy changes. The packet path never reads it.
    config: FecConfig,
    encoder: Encoder,
    /// Changes whenever the encoder loses its window. The wire owner must then
    /// start a new epoch.
    encoder_generation: u64,
    mode: FecMode,
    mode_manager: ModeManager,
    mem_pool: Arc<MemoryPool>,
    /// Sources per repair.
    stream_every: usize,
    /// Slowest cadence the operator accepts. Loss only makes it faster.
    stream_every_limit: usize,
    sources_since_repair: usize,
    /// Sequence number that the next source must have. The receiver derives what a
    /// repair covers from it, so after a gap nothing is coded until the wire owner
    /// starts the next epoch.
    next_source: Option<u64>,
    next_ordinal: usize,
    loss_estimator: LossEstimator,
    force_on: bool,
    telemetry: FecTelemetrySnapshot,
}

impl AdaptiveFec {
    /// Create an instance with its own small pool, for tools and tests.
    pub fn new(config: FecConfig) -> Self {
        let environment = EnvSnapshot::capture();
        let pool = Arc::new(MemoryPool::new_with_snapshot(64, 8192, &environment));
        Self::new_with_snapshot_and_pool(config, &environment, pool)
    }

    /// Construct with one immutable environment generation and an explicit memory pool.
    #[doc(hidden)]
    pub fn new_with_snapshot_and_pool(
        mut config: FecConfig,
        environment: &EnvSnapshot,
        mem_pool: Arc<MemoryPool>,
    ) -> Self {
        if let Err(error) = config.validate() {
            log::warn!("FecConfig validation failed: {error}; using product defaults");
            config = FecConfig::product_default();
        }
        let policy = FecRuntimePolicy::detect_with_snapshot(environment);
        let mode = match config.control_policy {
            FecControlPolicy::Off => FecMode::Zero,
            FecControlPolicy::Auto if config.force_on => FecMode::Streaming,
            FecControlPolicy::Auto => config.initial_mode,
        };
        let stream_every_limit = policy
            .stream_every_override
            .or(config.configured_stream_every)
            .unwrap_or(MAX_REPAIR_INTERVAL)
            .clamp(1, ADAPTIVE_WINDOW);
        let telemetry_enabled = qf_telemetry::TELEMETRY_ENABLED.load(Ordering::Relaxed);
        if telemetry_enabled {
            qf_telemetry::fec_instance_opened(mode.telemetry_id(), Self::window_of(mode));
        }
        log::info!("FEC runtime active_mode={mode:?} force_on={}", config.force_on);
        Self {
            encoder: Encoder::new(ADAPTIVE_WINDOW),
            encoder_generation: 0,
            mode,
            mode_manager: ModeManager::new(mode, config.hysteresis, &policy),
            mem_pool,
            stream_every: stream_every_limit,
            stream_every_limit,
            sources_since_repair: 0,
            next_source: Some(0),
            next_ordinal: 0,
            loss_estimator: LossEstimator::from_parameters(
                config.lambda,
                config.burst_window,
                config.kalman_enabled,
                policy.kalman_q_override.unwrap_or(config.kalman_q),
                policy.kalman_r_override.unwrap_or(config.kalman_r),
            ),
            force_on: config.force_on,
            telemetry: FecTelemetrySnapshot::new(
                telemetry_enabled,
                config.control_policy,
                mode,
                Self::window_of(mode),
            ),
            config,
        }
    }

    fn window_of(mode: FecMode) -> usize {
        match mode {
            FecMode::Zero => 0,
            FecMode::Streaming => ADAPTIVE_WINDOW,
        }
    }

    /// Pass one source on and code the repair that is due with it. Its ID is its
    /// sequence number, which starts at 0 after [`Self::restart_send_window`].
    ///
    /// `output` is cleared and then holds the source and at most one repair. With
    /// `may_repair` false a due repair is not coded: the caller knows what it may
    /// send, and computing a repair only to drop it can stall the data path.
    /// Returns whether a due repair was left out.
    pub fn encode_into(
        &mut self,
        source: FecPacket,
        may_repair: bool,
        output: &mut Vec<FecPacket>,
    ) -> bool {
        output.clear();
        if self.mode == FecMode::Zero {
            output.push(source);
            return false;
        }
        if self.next_source != Some(source.id) {
            if self.next_source.take().is_some() {
                self.encoder_generation = self.encoder_generation.wrapping_add(1);
            }
            output.push(source);
            return false;
        }
        self.next_source = Some(source.id + 1);
        output.push(source.clone());
        self.encoder.take_packet(source);
        self.sources_since_repair += 1;
        if self.sources_since_repair < self.stream_every {
            return false;
        }
        self.sources_since_repair = 0;
        if !may_repair {
            return true;
        }
        let ordinal = (self.next_ordinal % REPAIR_ORDINALS) as u16;
        self.next_ordinal = self.next_ordinal.wrapping_add(1);
        output.extend(self.encoder.generate_repair_packet(ordinal, &self.mem_pool));
        false
    }

    /// Change the mode at once. The code needs no block boundary, and every repair
    /// describes itself.
    fn switch_mode(&mut self, mode: FecMode, forced: bool) {
        if self.mode == mode {
            return;
        }
        let old_mode = std::mem::replace(&mut self.mode, mode);
        self.restart_send_window();
        let old_window =
            std::mem::replace(&mut self.telemetry.effective_window, Self::window_of(mode));
        self.telemetry.active_mode = mode;
        self.telemetry.mode_transitions = self.telemetry.mode_transitions.saturating_add(1);
        if self.telemetry.enabled {
            qf_telemetry::fec_instance_transition(
                old_mode.telemetry_id(),
                old_window,
                mode.telemetry_id(),
                self.telemetry.effective_window,
            );
        }
        qf_telemetry::FEC_MODE_SWITCHES.fetch_add(1, Ordering::Relaxed);
        let reason = if forced {
            &qf_telemetry::FEC_SWITCH_REASON_FORCE_ON
        } else {
            &qf_telemetry::FEC_SWITCH_REASON_ADAPTIVE
        };
        reason.fetch_add(1, Ordering::Relaxed);
    }

    /// Switch to `mode` without waiting for a measured loss.
    #[doc(hidden)]
    #[cfg(any(test, feature = "rust-tests", feature = "benches"))]
    pub fn transition_to_mode(&mut self, mode: FecMode) {
        if self.control_policy() == FecControlPolicy::Auto {
            self.switch_mode(mode, false);
            let policy = FecRuntimePolicy::detect_with_snapshot(&EnvSnapshot::capture());
            self.mode_manager = ModeManager::new(mode, self.config.hysteresis, &policy);
        }
    }

    /// Set the slowest repair cadence, one repair for `every` sources, and use it
    /// until loss asks for more. Clamped to [1, 32].
    #[doc(hidden)]
    pub fn set_stream_every(&mut self, every: usize) {
        self.stream_every_limit = every.clamp(1, ADAPTIVE_WINDOW);
        self.stream_every = self.stream_every_limit;
    }

    /// Consume transport-owned counters and its congestion controller's smoothed loss signal.
    #[doc(hidden)]
    pub fn report_transport_loss(
        &mut self,
        sent_packets: usize,
        acknowledged_packets: usize,
        lost_packets: usize,
        smoothed_loss: f32,
    ) {
        if self.telemetry.enabled {
            // The raw values stay visible, also when a loss is reported late.
            let (sent, lost) = (sent_packets as u64, lost_packets as u64);
            self.telemetry.observed_packets = self.telemetry.observed_packets.saturating_add(sent);
            self.telemetry.observed_lost_packets =
                self.telemetry.observed_lost_packets.saturating_add(lost);
            qf_telemetry::fec_observe_transport_loss(lost, sent);
        }
        if self.control_policy() == FecControlPolicy::Off {
            return;
        }
        // Lost packets never exceed sent ones here. Acknowledged packets stay as
        // they are, so a report without new packets still proves a clean link.
        self.loss_estimator
            .report_actual_observation(acknowledged_packets, lost_packets.min(sent_packets));
        self.loss_estimator.report_smoothed_rate(smoothed_loss, sent_packets);
        let loss = self.loss_estimator.smoothed_loss();
        if !self.force_on {
            let mode = self.mode_manager.update(loss, self.loss_estimator.clean_link_confirmed());
            self.switch_mode(mode, false);
        }
        self.stream_every =
            repair_interval(self.loss_estimator.repair_loss()).min(self.stream_every_limit);
        if self.telemetry.enabled {
            qf_telemetry::fec_observe_adaptation_state(
                (loss.clamp(0.0, 1.0) * 1_000_000.0) as u64,
                u64::from(self.loss_estimator.clean_streak()),
            );
        }
    }

    /// What the encoder currently does.
    pub fn current_mode(&self) -> FecMode {
        self.mode
    }

    /// Return the immutable operator-owned control policy.
    pub fn control_policy(&self) -> FecControlPolicy {
        self.config.control_policy
    }

    /// Start over in Zero mode under `policy`. Loss history and window are gone,
    /// the counters of the connection stay.
    ///
    /// The connection owner must serialize this with send and receive.
    pub fn set_control_policy(&mut self, policy: FecControlPolicy) -> FecPolicyChange {
        let previous_policy = self.control_policy();
        let previous_mode = self.mode;
        if previous_policy != policy {
            let previous = self.telemetry;
            let config = FecConfig {
                control_policy: policy,
                initial_mode: FecMode::Zero,
                force_on: false,
                ..self.config.clone()
            };
            let environment = EnvSnapshot::capture();
            let pool = Arc::clone(&self.mem_pool);
            let generation = self.encoder_generation;
            *self = Self::new_with_snapshot_and_pool(config, &environment, pool);
            self.encoder_generation = generation.wrapping_add(1);
            let left_streaming = u64::from(previous_mode != FecMode::Zero);
            self.telemetry = FecTelemetrySnapshot {
                control_policy: policy,
                active_mode: FecMode::Zero,
                effective_window: 0,
                mode_transitions: previous.mode_transitions.saturating_add(left_streaming),
                policy_transitions: previous.policy_transitions.saturating_add(1),
                ..previous
            };
            qf_telemetry::FEC_POLICY_TRANSITIONS.fetch_add(1, Ordering::Relaxed);
            qf_telemetry::FEC_MODE_SWITCHES.fetch_add(left_streaming, Ordering::Relaxed);
        }
        FecPolicyChange {
            previous_policy,
            previous_mode,
            effective_policy: self.control_policy(),
            effective_mode: self.mode,
        }
    }

    /// Return exact connection-local FEC evidence.
    pub fn telemetry_snapshot(&self) -> FecTelemetrySnapshot {
        self.telemetry
    }

    #[doc(hidden)]
    pub fn telemetry_enabled(&self) -> bool {
        self.telemetry.enabled
    }

    #[doc(hidden)]
    pub fn observe_wire_send(
        &mut self,
        systematic: bool,
        source_payload_bytes: usize,
        wire_bytes: usize,
    ) {
        if !self.telemetry.enabled {
            return;
        }
        if systematic {
            self.telemetry.source_packets_sent =
                self.telemetry.source_packets_sent.saturating_add(1);
            self.telemetry.source_payload_bytes_sent = self
                .telemetry
                .source_payload_bytes_sent
                .saturating_add(source_payload_bytes as u64);
            self.telemetry.source_wire_bytes_sent =
                self.telemetry.source_wire_bytes_sent.saturating_add(wire_bytes as u64);
        } else {
            self.telemetry.repair_packets_sent =
                self.telemetry.repair_packets_sent.saturating_add(1);
            self.telemetry.repair_wire_bytes_sent =
                self.telemetry.repair_wire_bytes_sent.saturating_add(wire_bytes as u64);
        }
        qf_telemetry::fec_observe_wire_send(
            systematic,
            source_payload_bytes as u64,
            wire_bytes as u64,
        );
    }

    #[doc(hidden)]
    pub fn observe_wire_receive(&mut self, report: wire::WireReceiveReport) {
        if !self.telemetry.enabled {
            return;
        }
        if report.systematic {
            self.telemetry.source_packets_received =
                self.telemetry.source_packets_received.saturating_add(1);
            self.telemetry.source_payload_bytes_received = self
                .telemetry
                .source_payload_bytes_received
                .saturating_add(report.source_payload_bytes as u64);
            self.telemetry.source_wire_bytes_received =
                self.telemetry.source_wire_bytes_received.saturating_add(report.wire_bytes as u64);
        } else {
            self.telemetry.repair_packets_received =
                self.telemetry.repair_packets_received.saturating_add(1);
            self.telemetry.repair_wire_bytes_received =
                self.telemetry.repair_wire_bytes_received.saturating_add(report.wire_bytes as u64);
        }
        self.telemetry.decoded_packets =
            self.telemetry.decoded_packets.saturating_add(report.decoded_packets as u64);
        self.telemetry.recovered_packets =
            self.telemetry.recovered_packets.saturating_add(report.recovered_packets as u64);
        self.telemetry.recovered_payload_bytes = self
            .telemetry
            .recovered_payload_bytes
            .saturating_add(report.recovered_payload_bytes as u64);
        qf_telemetry::fec_observe_wire_receive(
            report.systematic,
            report.source_payload_bytes as u64,
            report.wire_bytes as u64,
            report.decoded_packets as u64,
            report.recovered_packets as u64,
            report.recovered_payload_bytes as u64,
        );
    }

    /// Shape of the next symbols, or an error while no repairs are sent.
    pub fn wire_profile(&self, epoch: u32) -> Result<WireProfile, WireError> {
        if self.mode == FecMode::Zero {
            return Err(WireError::ZeroModeMustRemainRaw);
        }
        WireProfile {
            epoch,
            source_count: ADAPTIVE_WINDOW as u16,
            total_count: (ADAPTIVE_WINDOW + REPAIR_ORDINALS) as u16,
        }
        .validate()
    }

    /// Drop the sources of an unfinished window. A new wire epoch restarts its
    /// sequence numbers, so no equation may span the boundary.
    #[doc(hidden)]
    pub fn restart_send_window(&mut self) {
        self.encoder.clear_window();
        self.next_source = Some(0);
        self.sources_since_repair = 0;
        self.encoder_generation = self.encoder_generation.wrapping_add(1);
    }

    #[doc(hidden)]
    pub fn encoder_generation(&self) -> u64 {
        self.encoder_generation
    }
}

impl Drop for AdaptiveFec {
    fn drop(&mut self) {
        if self.telemetry.enabled {
            qf_telemetry::fec_instance_closed(
                self.mode.telemetry_id(),
                self.telemetry.effective_window,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::WirePacketMeta;
    use crate::WireFecReceiver;

    /// Independent random losses from SplitMix64.
    struct RandomLoss {
        state: u64,
        percent: u64,
    }

    impl RandomLoss {
        fn next(&mut self) -> bool {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut value = self.state;
            value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            (value ^ (value >> 31)) % 100 < self.percent
        }
    }

    struct Outcome {
        link_loss: f64,
        residual_loss: f64,
        repairs_per_source: f64,
    }

    /// Send `sources` packets through the product controller, encoder and wire
    /// receiver. `budget` repairs per source are affordable on average.
    fn run(percent: u64, budget: f64, sources: u64) -> Outcome {
        let pool = Arc::new(MemoryPool::new(256, 2048));
        let mut fec = AdaptiveFec::new(FecConfig::product_default());
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut link = RandomLoss { state: percent, percent };
        let (mut epoch, mut generation, mut sequence) = (0, u64::MAX, 0u64);
        let (mut link_lost, mut delivered, mut repairs) = (0u64, 0u64, 0u64);
        let mut credit = 0.0;
        let mut coded = Vec::new();
        let mut output = Vec::new();
        let mut report = (0usize, 0usize);
        for id in 0..sources {
            let content = vec![id as u8; 200 + (id % 7) as usize];
            let datagram = [&(content.len() as u16).to_be_bytes()[..], &content[..]].concat();
            let profile = fec.wire_profile(epoch.max(1)).ok();
            if profile.is_some() && fec.encoder_generation() != generation {
                epoch += 1;
                sequence = 0;
                fec.restart_send_window();
                generation = fec.encoder_generation();
            }
            let mut lost_packets = Vec::new();
            if let Some(profile) = profile {
                let profile = wire::WireProfile { epoch, ..profile };
                let mut symbol = pool.alloc();
                let len = wire::write_source_symbol(&datagram, &mut symbol).unwrap();
                let source =
                    FecPacket::new(sequence, Some(symbol), len, true, None, 0, Arc::clone(&pool));
                credit = f64::min(credit + budget, 32.0);
                fec.encode_into(source, credit >= 1.0, &mut coded);
                for packet in coded.drain(..) {
                    let meta = WirePacketMeta {
                        profile,
                        sequence: packet.id,
                        repair: (!packet.is_systematic).then_some(packet.seq as u16),
                    };
                    let body = match packet.payload_slice().unwrap() {
                        symbol if packet.is_systematic => &symbol[wire::SOURCE_LENGTH_LEN..],
                        symbol => symbol,
                    };
                    let mut frame = vec![0u8; 512];
                    let len = wire::write_packet(meta, body, &mut frame).unwrap();
                    let lost = link.next();
                    lost_packets.push(lost);
                    if packet.is_systematic {
                        link_lost += u64::from(lost);
                    } else {
                        repairs += 1;
                        credit -= 1.0;
                    }
                    if !lost {
                        receiver.receive(&frame[..len], &mut output).unwrap();
                        delivered += output.len() as u64;
                    }
                }
                sequence += 1;
            } else {
                let lost = link.next();
                lost_packets.push(lost);
                link_lost += u64::from(lost);
                delivered += u64::from(!lost);
            }
            report.0 += lost_packets.len();
            report.1 += lost_packets.iter().filter(|lost| **lost).count();
            if report.0 >= 4 {
                let rate = report.1 as f32 / report.0 as f32;
                fec.report_transport_loss(report.0, report.0 - report.1, report.1, rate);
                report = (0, 0);
            }
        }
        Outcome {
            link_loss: link_lost as f64 / sources as f64,
            residual_loss: (sources - delivered) as f64 / sources as f64,
            repairs_per_source: repairs as f64 / sources as f64,
        }
    }

    /// A clean link stays free. A lossy one is repaired as far as the budget
    /// reaches, and a budget that is far too small still never adds loss.
    #[test]
    fn adaptive_protection_repairs_what_the_budget_can_pay() {
        // Loss percent, affordable repairs per source, largest share of lost
        // packets that may stay lost.
        for (percent, budget, unrepaired) in [
            (0, 4.0, 0.0),
            (5, 4.0, 0.02),
            (10, 4.0, 0.02),
            (20, 4.0, 0.02),
            (30, 4.0, 0.02),
            (5, 0.25, 0.02),
            (10, 0.25, 0.02),
            (20, 0.25, 0.60),
            (30, 0.25, 1.0),
            (20, 0.05, 1.0),
        ] {
            let outcome = run(percent, budget, 6_000);
            assert!(
                outcome.residual_loss <= outcome.link_loss * unrepaired,
                "{percent}% loss, budget {budget}: {:.3} lost on the link, {:.3} left, {:.2} repairs per source",
                outcome.link_loss,
                outcome.residual_loss,
                outcome.repairs_per_source
            );
            if percent == 0 {
                assert_eq!(outcome.repairs_per_source, 0.0);
            }
        }
    }

    fn fec<const N: usize>(config: FecConfig, environment: [(&str, &str); N]) -> AdaptiveFec {
        let environment = EnvSnapshot::from_pairs(environment);
        let pool = Arc::new(MemoryPool::new(64, 256));
        AdaptiveFec::new_with_snapshot_and_pool(config, &environment, pool)
    }

    fn source(fec: &AdaptiveFec, id: u64) -> FecPacket {
        FecPacket::from_block(id, &[id as u8; 50], Arc::clone(&fec.mem_pool)).expect("source")
    }

    /// Which of the next `count` sources are followed by a repair.
    fn repairs_after(fec: &mut AdaptiveFec, count: u64) -> Vec<u64> {
        let mut output = Vec::new();
        fec.restart_send_window();
        (0..count)
            .filter(|&id| {
                assert!(!fec.encode_into(source(fec, id), true, &mut output));
                assert!(output[0].is_systematic);
                output.len() == 2 && !output[1].is_systematic
            })
            .collect()
    }

    #[test]
    fn a_clean_link_passes_the_packet_itself_and_has_no_profile() {
        let mut fec = fec(FecConfig::product_default(), []);
        let mut output = Vec::new();
        assert!(!fec.encode_into(source(&fec, 1), true, &mut output));
        // The sole owner can decrypt in place.
        assert!(output.len() == 1 && output[0].payload_mut_unique().is_some());
        assert_eq!(fec.wire_profile(1), Err(WireError::ZeroModeMustRemainRaw));
    }

    #[test]
    fn repairs_follow_the_loss_and_the_operator_limit() {
        let config = FecConfig { force_on: true, ..FecConfig::product_default() };
        let mut by_config = fec(config.clone(), []);
        assert_eq!(repairs_after(&mut by_config, 12), [4, 9]);
        assert_eq!(
            repairs_after(&mut fec(config, [("QUICFUSCATE_FEC_STREAM_EVERY", "3")]), 7),
            [2, 5]
        );

        for _ in 0..40 {
            by_config.report_transport_loss(20, 16, 4, 0.2);
        }
        assert_eq!(by_config.stream_every, 2);
        for _ in 0..200 {
            by_config.report_transport_loss(20, 20, 0, 0.0);
        }
        assert_eq!(by_config.stream_every, 5, "never slower than configured");
        assert_eq!(by_config.current_mode(), FecMode::Streaming, "force_on keeps repairs running");
    }

    #[test]
    fn a_repair_nobody_can_pay_is_counted_but_not_coded() {
        let mut fec = fec(FecConfig::product_default(), []);
        fec.transition_to_mode(FecMode::Streaming);
        fec.set_stream_every(1);
        let mut output = Vec::new();
        assert!(fec.encode_into(source(&fec, 0), false, &mut output));
        assert_eq!((output.len(), fec.next_ordinal), (1, 0));
    }

    #[test]
    fn repair_ordinals_stay_inside_the_announced_profile() {
        let mut fec = fec(FecConfig::product_default(), []);
        fec.transition_to_mode(FecMode::Streaming);
        fec.set_stream_every(1);
        let profile = fec.wire_profile(3).expect("profile");
        let mut output = Vec::new();
        for id in 0..3 * REPAIR_ORDINALS as u64 {
            fec.encode_into(source(&fec, id), true, &mut output);
            let repair = Some(output[1].seq as u16);
            let meta = WirePacketMeta { profile, sequence: output[1].id, repair };
            assert_eq!((output[1].id, meta.validate()), (id, Ok(meta)));
        }
    }

    /// The receiver derives the covered sources from the anchor. A repair over other
    /// ones would give it wrong data.
    #[test]
    fn a_gap_in_the_sequence_stops_repairs_until_the_next_epoch() {
        let mut fec = fec(FecConfig::product_default(), []);
        fec.transition_to_mode(FecMode::Streaming);
        fec.set_stream_every(1);
        let mut output = Vec::new();
        let generation = fec.encoder_generation();
        for (id, packets) in [(0, 2), (1, 2), (3, 1), (4, 1), (2, 1)] {
            fec.encode_into(source(&fec, id), true, &mut output);
            assert_eq!(output.len(), packets, "source {id}");
        }
        assert_eq!(fec.encoder_generation(), generation + 1, "one new epoch is enough");
        fec.restart_send_window();
        fec.encode_into(source(&fec, 0), true, &mut output);
        assert_eq!(output.len(), 2);
    }

    #[test]
    fn losing_the_window_always_changes_the_generation() {
        let mut fec = fec(FecConfig::product_default(), []);
        let mut generation = fec.encoder_generation();
        let changes: [fn(&mut AdaptiveFec); 4] = [
            |fec| fec.transition_to_mode(FecMode::Streaming),
            |fec| fec.restart_send_window(),
            |fec| fec.transition_to_mode(FecMode::Zero),
            |fec| {
                fec.set_control_policy(FecControlPolicy::Off);
            },
        ];
        for change in changes {
            change(&mut fec);
            assert_ne!(fec.encoder_generation(), generation);
            assert_eq!(fec.encoder.packets_in_window(), 0);
            generation = fec.encoder_generation();
        }
        fec.transition_to_mode(FecMode::Zero);
        assert_eq!(fec.encoder_generation(), generation, "nothing changed");
    }

    #[test]
    fn an_off_policy_never_codes_and_auto_starts_over() {
        let off = FecConfig { control_policy: FecControlPolicy::Off, ..FecConfig::default() };
        let mut fec = fec(off, []);
        fec.transition_to_mode(FecMode::Streaming);
        for _ in 0..50 {
            fec.report_transport_loss(10, 5, 5, 0.5);
        }
        assert!(repairs_after(&mut fec, 40).is_empty());

        let change = fec.set_control_policy(FecControlPolicy::Auto);
        assert_eq!(change.previous_policy, FecControlPolicy::Off);
        assert_eq!(
            (change.effective_policy, change.effective_mode),
            (FecControlPolicy::Auto, FecMode::Zero)
        );
        assert_eq!(fec.loss_estimator.smoothed_loss(), 0.0, "old losses do not count");
        fec.report_transport_loss(10, 5, 5, 0.5);
        for _ in 0..3 {
            fec.report_transport_loss(10, 5, 5, 0.5);
        }
        assert_eq!(fec.current_mode(), FecMode::Streaming);

        let change = fec.set_control_policy(FecControlPolicy::Off);
        assert_eq!(
            (change.previous_mode, change.effective_mode),
            (FecMode::Streaming, FecMode::Zero)
        );
        let snapshot = fec.telemetry_snapshot();
        assert_eq!((snapshot.mode_transitions, snapshot.policy_transitions), (2, 2));
        assert!(repairs_after(&mut fec, 40).is_empty());
    }

    #[test]
    fn a_long_clean_run_ends_protection_before_the_average_is_clean() {
        let mut fec =
            fec(FecConfig::product_default(), [("QUICFUSCATE_FEC_SWITCH_MIN_DOWN_MS", "0")]);
        for _ in 0..10 {
            fec.report_transport_loss(20, 16, 4, 0.2);
        }
        assert_eq!(fec.current_mode(), FecMode::Streaming);
        // Delayed feedback: no new packets, only acknowledgements, and the
        // congestion controller still remembers the loss.
        let mut reports = 0;
        while fec.current_mode() == FecMode::Streaming {
            fec.report_transport_loss(0, 64, 0, 0.05);
            reports += 1;
            assert!(reports < 100, "protection never ends");
        }
        assert!(repairs_after(&mut fec, 40).is_empty());
    }

    #[test]
    fn an_invalid_configuration_falls_back_to_the_product_defaults() {
        let fec = fec(FecConfig { lambda: f32::NAN, ..FecConfig::default() }, []);
        assert_eq!(fec.config.lambda, FecConfig::product_default().lambda);
    }
}
