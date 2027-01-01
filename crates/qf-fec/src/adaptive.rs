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

/// Loss from which bulk data is protected, and below which it no longer is.
const BULK_LOSS_START: f32 = 0.02;
const BULK_LOSS_END: f32 = 0.01;

/// What one source caused.
pub enum Coded {
    /// No repair is due.
    Nothing,
    /// A repair is due but was not coded, because the caller cannot send it.
    Unaffordable,
    Repair(FecPacket),
}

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
    protects_bulk: bool,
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
            protects_bulk: false,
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

    /// Learn one source and code the repair that is due with it. The ID of the
    /// source is its sequence number, which starts at 0 after
    /// [`Self::restart_send_window`].
    ///
    /// With `may_repair` false a due repair is not coded: the caller knows what it
    /// may send, and computing a repair only to drop it can stall the data path.
    pub fn encode(&mut self, source: FecPacket, may_repair: bool) -> Coded {
        if self.mode == FecMode::Zero {
            return Coded::Nothing;
        }
        if self.next_source != Some(source.id) {
            if self.next_source.take().is_some() {
                self.encoder_generation = self.encoder_generation.wrapping_add(1);
            }
            return Coded::Nothing;
        }
        self.next_source = Some(source.id + 1);
        self.encoder.take_packet(source);
        self.sources_since_repair += 1;
        if self.sources_since_repair < self.stream_every {
            return Coded::Nothing;
        }
        self.sources_since_repair = 0;
        if !may_repair {
            return Coded::Unaffordable;
        }
        let ordinal = (self.next_ordinal % REPAIR_ORDINALS) as u16;
        self.next_ordinal = self.next_ordinal.wrapping_add(1);
        self.encoder
            .generate_repair_packet(ordinal, &self.mem_pool)
            .map_or(Coded::Nothing, Coded::Repair)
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
        // The weight is the number of known outcomes. Outcomes belong to older packets
        // than the send counter, which may be zero when a loss is finally known.
        self.loss_estimator.report_actual_observation(acknowledged_packets, lost_packets);
        self.loss_estimator
            .report_smoothed_rate(smoothed_loss, acknowledged_packets.saturating_add(lost_packets));
        let loss = self.loss_estimator.smoothed_loss();
        // A few packets without a loss look clean in the smoothed value, but at 5% loss every link
        // has such moments. Protection goes on until the counted loss or a clean run says otherwise.
        let loss = match self.loss_estimator.clean_link_confirmed() || self.mode == FecMode::Zero {
            true => loss,
            false => loss.max(self.loss_estimator.repair_loss()),
        };
        if !self.force_on {
            let mode = self.mode_manager.update(loss, self.loss_estimator.clean_link_confirmed());
            self.switch_mode(mode, false);
        }
        let repair_loss = self.loss_estimator.repair_loss();
        self.stream_every = repair_interval(repair_loss).min(self.stream_every_limit);
        let threshold = if self.protects_bulk { BULK_LOSS_END } else { BULK_LOSS_START };
        self.protects_bulk = self.mode != FecMode::Zero && repair_loss >= threshold;
        if self.telemetry.enabled {
            qf_telemetry::fec_observe_adaptation_state(
                (loss.clamp(0.0, 1.0) * 1_000_000.0) as u64,
                u64::from(self.loss_estimator.clean_streak()),
            );
        }
    }

    /// Whether the link loses so much that bulk data needs protection as well.
    ///
    /// Its protocol retransmits, but CUBIC, which most devices use, takes every loss for
    /// congestion. At 5% loss a download through the tunnel keeps a quarter of its speed without
    /// protection. Below 2% it hardly suffers, and repairs would only cost bandwidth.
    pub fn protects_bulk(&self) -> bool {
        self.protects_bulk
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
    use qf_common::time_source::{install_for_test, test_support::ManualTimeSource};
    use qf_memory_pool::PooledBlock;
    use std::time::{Duration, Instant, SystemTime};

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
    /// Time passes by `interval` per packet, because protection never ends within its first 450 ms.
    fn run(percent: u64, budget: f64, sources: u64, interval: Duration) -> Outcome {
        let time = ManualTimeSource::new(Instant::now(), SystemTime::now());
        let _clock = install_for_test(time.clone());
        let pool = Arc::new(MemoryPool::new(256, 2048));
        let mut fec = AdaptiveFec::new(FecConfig::product_default());
        let mut receiver = WireFecReceiver::new(Arc::clone(&pool));
        let mut link = RandomLoss { state: percent, percent };
        let (mut epoch, mut generation, mut sequence) = (0, u64::MAX, 0u64);
        let (mut link_lost, mut delivered, mut repairs) = (0u64, 0u64, 0u64);
        let mut credit = 0.0;
        let mut recovered = Vec::new();
        let mut report = (0usize, 0usize);
        for id in 0..sources {
            time.advance(interval);
            let packet = vec![id as u8; 200 + (id % 7) as usize];
            let profile = fec.wire_profile(epoch.max(1)).ok();
            if profile.is_some() && fec.encoder_generation() != generation {
                epoch += 1;
                sequence = 0;
                fec.restart_send_window();
                generation = fec.encoder_generation();
            }
            let source_lost = link.next();
            let mut lost_packets = vec![source_lost];
            link_lost += u64::from(source_lost);
            delivered += u64::from(!source_lost);
            if let Some(profile) = profile {
                let profile = WireProfile { epoch, ..profile };
                let symbol = || {
                    let mut block = PooledBlock::new(Arc::clone(&pool));
                    block[..2].copy_from_slice(&(packet.len() as u16).to_be_bytes());
                    block[2..2 + packet.len()].copy_from_slice(&packet);
                    block
                };
                let len = 2 + packet.len();
                let source = FecPacket::from_pooled_blocks(
                    sequence,
                    Some(symbol()),
                    len,
                    true,
                    None,
                    0,
                    Arc::clone(&pool),
                )
                .unwrap();
                if !source_lost {
                    let meta = WirePacketMeta { profile, sequence, repair: None };
                    receiver.receive_source_symbol(meta, symbol(), len, &mut recovered).unwrap();
                    delivered += recovered.len() as u64;
                }
                credit = f64::min(credit + budget, 32.0);
                if let Coded::Repair(repair) = fec.encode(source, credit >= 1.0) {
                    repairs += 1;
                    credit -= 1.0;
                    let meta =
                        WirePacketMeta { profile, sequence, repair: Some(repair.seq as u16) };
                    let header = wire::encode_repair_header(meta).unwrap();
                    let frame = [&header[..], repair.payload_slice().unwrap()].concat();
                    let lost = link.next();
                    lost_packets.push(lost);
                    if !lost {
                        receiver.receive_repair_symbol(&frame, &mut recovered).unwrap();
                        delivered += recovered.len() as u64;
                    }
                }
                sequence += 1;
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
            let outcome = run(percent, budget, 6_000, Duration::from_millis(1));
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
        fec.restart_send_window();
        (0..count)
            .filter(|&id| matches!(fec.encode(source(fec, id), true), Coded::Repair(_)))
            .collect()
    }

    #[test]
    fn bulk_data_is_protected_only_while_the_link_loses_much() {
        let mut fec = AdaptiveFec::new(FecConfig::product_default());
        let mut report = |lost_per_thousand: usize| {
            for _ in 0..100 {
                let rate = lost_per_thousand as f32 / 1000.0;
                fec.report_transport_loss(
                    200,
                    200 - lost_per_thousand / 5,
                    lost_per_thousand / 5,
                    rate,
                );
            }
            fec.protects_bulk()
        };
        assert!(!report(0));
        assert!(!report(15), "1.5% is not worth it");
        assert!(report(30));
        assert!(report(15), "a small improvement does not switch back and forth");
        assert!(!report(5));
        assert!(report(50));
        assert!(!report(0));

        let off =
            FecConfig { control_policy: FecControlPolicy::Off, ..FecConfig::product_default() };
        let mut fec = AdaptiveFec::new(off);
        fec.report_transport_loss(100, 50, 50, 0.5);
        assert!(!fec.protects_bulk(), "the operator decides first");
    }

    #[test]
    fn a_clean_link_codes_nothing_and_has_no_profile() {
        let mut fec = fec(FecConfig::product_default(), []);
        assert!(repairs_after(&mut fec, 100).is_empty());
        assert_eq!(fec.encoder.packets_in_window(), 0, "no source is kept");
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

    /// The outcome of a packet arrives long after it was sent, and the send counter may have
    /// been read in between. The decision must not depend on when that happened.
    #[test]
    fn a_loss_reported_after_its_packets_were_counted_weighs_the_same() {
        let mut together = fec(FecConfig::product_default(), []);
        let mut late = fec(FecConfig::product_default(), []);
        for step in 0..40 {
            together.report_transport_loss(20, 16, 4, 0.2);
            late.report_transport_loss(0, 16, 4, 0.2);
            assert_eq!(late.current_mode(), together.current_mode(), "step {step}");
            assert_eq!(late.stream_every, together.stream_every, "step {step}");
        }
        assert_eq!((late.current_mode(), late.stream_every), (FecMode::Streaming, 2));
    }

    #[test]
    fn a_late_loss_alone_ends_a_clean_run() {
        let mut fec = fec(FecConfig::product_default(), []);
        fec.report_transport_loss(100, 100, 0, 0.0);
        assert!(fec.loss_estimator.clean_link_confirmed());
        fec.report_transport_loss(0, 0, 1, 0.01);
        assert_eq!(fec.loss_estimator.clean_streak(), 0);
        assert!(!fec.loss_estimator.clean_link_confirmed());
        // More losses than new packets: the older ones count as well.
        for _ in 0..3 {
            fec.report_transport_loss(1, 0, 8, 0.5);
        }
        assert_eq!(fec.current_mode(), FecMode::Streaming);
    }

    /// Feedback arrives with nearly every packet. It once restarted the packet counter, so a
    /// cadence above one hardly ever produced a repair.
    #[test]
    fn feedback_between_packets_does_not_postpone_repairs() {
        // Without loss the operator limit of 5 holds, 10% loss asks for one repair per 4.
        for (loss, due) in [
            (0.0, [4, 9, 14, 19, 24, 29, 34, 39].as_slice()),
            (0.1, &[3, 7, 11, 15, 19, 23, 27, 31, 35, 39]),
        ] {
            let config = FecConfig { force_on: true, ..FecConfig::product_default() };
            let mut fec = fec(config, []);
            let report = |fec: &mut AdaptiveFec| {
                let lost = (loss * 10.0) as usize;
                fec.report_transport_loss(10, 10 - lost, lost, loss);
            };
            for _ in 0..40 {
                report(&mut fec);
            }
            let quiet = repairs_after(&mut fec, 40);
            fec.restart_send_window();
            let mut busy = Vec::new();
            for id in 0..40 {
                if matches!(fec.encode(source(&fec, id), true), Coded::Repair(_)) {
                    busy.push(id);
                }
                report(&mut fec);
            }
            assert_eq!((busy.as_slice(), quiet.as_slice()), (due, due), "{loss}");
        }
    }

    #[test]
    fn a_repair_nobody_can_pay_is_counted_but_not_coded() {
        let mut fec = fec(FecConfig::product_default(), []);
        fec.transition_to_mode(FecMode::Streaming);
        fec.set_stream_every(1);
        assert!(matches!(fec.encode(source(&fec, 0), false), Coded::Unaffordable));
        assert_eq!(fec.next_ordinal, 0);
    }

    #[test]
    fn repair_ordinals_stay_inside_the_announced_profile() {
        let mut fec = fec(FecConfig::product_default(), []);
        fec.transition_to_mode(FecMode::Streaming);
        fec.set_stream_every(1);
        let profile = fec.wire_profile(3).expect("profile");
        for id in 0..3 * REPAIR_ORDINALS as u64 {
            let Coded::Repair(repair) = fec.encode(source(&fec, id), true) else {
                panic!("source {id} must be followed by a repair");
            };
            let ordinal = Some(repair.seq as u16);
            let meta = WirePacketMeta { profile, sequence: repair.id, repair: ordinal };
            assert_eq!((repair.id, meta.validate()), (id, Ok(meta)));
        }
    }

    /// The receiver derives the covered sources from the anchor. A repair over other
    /// ones would give it wrong data.
    #[test]
    fn a_gap_in_the_sequence_stops_repairs_until_the_next_epoch() {
        let mut fec = fec(FecConfig::product_default(), []);
        fec.transition_to_mode(FecMode::Streaming);
        fec.set_stream_every(1);
        let generation = fec.encoder_generation();
        for (id, repaired) in [(0, true), (1, true), (3, false), (4, false), (2, false)] {
            let coded = fec.encode(source(&fec, id), true);
            assert_eq!(matches!(coded, Coded::Repair(_)), repaired, "source {id}");
        }
        assert_eq!(fec.encoder_generation(), generation + 1, "one new epoch is enough");
        assert_eq!(repairs_after(&mut fec, 1), [0]);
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
