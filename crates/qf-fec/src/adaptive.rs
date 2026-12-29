use crate::{
    codec_for_mode, fec_backend_family, fec_simd_level_for_features, mode_for_target,
    repair_interval, target_from_mode, wire_safe_encoder_params, FecAmbientInputs,
    FecBackendFamily, FecConfig, FecControlPolicy, FecGlobalResources, FecMode, FecPacket,
    FecPolicyChange, FecProtectionTarget, FecRuntimePlan, FecRuntimePolicy, FecTelemetrySnapshot,
    LossEstimator, SimdLevel, ADAPTIVE_WINDOW, DEFAULT_FOUNTAIN_SEED, MAX_REPAIR_INTERVAL,
};

mod internal {
    pub use crate::{InterleavedDecoder, InterleavedEncoder, ModeManager};
}

mod adaptive_controller;

pub use adaptive_controller::{AdaptiveFec, FecSwitchReason};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{self, WirePacketMeta};
    use crate::WireFecReceiver;
    use qf_memory_pool::MemoryPool;
    use std::sync::Arc;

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
                let mut source =
                    FecPacket::new(sequence, Some(symbol), len, true, None, 0, Arc::clone(&pool));
                source.seq = sequence;
                credit = f64::min(credit + budget, 32.0);
                fec.encode_into(source, credit as usize, &mut coded);
                for packet in coded.drain(..) {
                    let meta = WirePacketMeta {
                        profile,
                        window: (sequence / u64::from(profile.source_count)) as u32,
                        sequence: packet.id,
                        repair_index: if packet.is_systematic {
                            wire::SYSTEMATIC_REPAIR_INDEX
                        } else {
                            (packet.seq >> 4) as u16
                        },
                        block_index: 0,
                        systematic: packet.is_systematic,
                        sliding: !packet.is_systematic,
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
}
