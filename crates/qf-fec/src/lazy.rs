//! Keeps sources out of the decoder until a repair shows that one is missing.

use crate::codecs::FecPacket;
use crate::decoder::Decoder;
use qf_memory_pool::MemoryPool;
use std::collections::VecDeque;
use std::sync::Arc;

pub(crate) struct LazyDecoder {
    inner: Decoder,
    /// The newest sources. A repair can only cover these and older ones.
    waiting: VecDeque<FecPacket>,
    window: usize,
    /// Newest source that an equation in the decoder covers. A source up to here
    /// can complete that equation when it arrives late.
    covered_until: Option<u64>,
}

impl LazyDecoder {
    pub(crate) fn new(window: usize, pool: Arc<MemoryPool>) -> Self {
        Self {
            inner: Decoder::new(window, pool),
            waiting: VecDeque::with_capacity(window),
            window,
            covered_until: None,
        }
    }

    pub(crate) fn take_packet(&mut self, packet: FecPacket) {
        if !packet.is_systematic {
            self.waiting.drain(..).for_each(|source| self.inner.take_packet(source));
            self.covered_until = self.covered_until.max(Some(packet.id));
            self.inner.take_packet(packet);
        } else if self.covered_until.is_some_and(|newest| packet.id <= newest) {
            self.inner.take_packet(packet);
        } else {
            if self.waiting.len() >= self.window {
                self.waiting.pop_front();
            }
            self.waiting.push_back(packet);
        }
    }

    /// Take the sources that were recovered since the last call.
    pub(crate) fn take_recovered(&mut self) -> VecDeque<FecPacket> {
        self.inner.take_recovered()
    }

    /// Forget sources before `horizon` and every equation that needs one.
    pub(crate) fn forget_before(&mut self, horizon: u64) {
        self.waiting.retain(|source| source.id >= horizon);
        self.inner.forget_before(horizon);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codecs::Encoder;

    fn source(id: u64, pool: &Arc<MemoryPool>) -> FecPacket {
        FecPacket::from_block(id, &[id as u8 + 1; 24], Arc::clone(pool)).expect("source")
    }

    #[test]
    fn a_clean_stream_keeps_one_window_and_decodes_nothing() {
        let pool = Arc::new(MemoryPool::new(64, 256));
        let mut decoder = LazyDecoder::new(4, Arc::clone(&pool));
        for id in 0..40 {
            decoder.take_packet(source(id, &pool));
        }
        assert_eq!(
            decoder.waiting.iter().map(|source| source.id).collect::<Vec<_>>(),
            [36, 37, 38, 39]
        );
        assert_eq!(decoder.inner.known_sources(), 0);
        assert!(decoder.take_recovered().is_empty());
    }

    #[test]
    fn a_late_source_completes_the_equation_that_waits_for_it() {
        let pool = Arc::new(MemoryPool::new(64, 256));
        let mut encoder = Encoder::new(4);
        (0..4).for_each(|id| encoder.take_packet(source(id, &pool)));
        let repair = encoder.generate_repair_packet(0, &pool).expect("repair");

        let mut decoder = LazyDecoder::new(4, Arc::clone(&pool));
        decoder.take_packet(source(0, &pool));
        decoder.take_packet(repair);
        decoder.take_packet(source(1, &pool));
        assert!(decoder.take_recovered().is_empty(), "two sources are still open");

        decoder.take_packet(source(3, &pool));
        let recovered = decoder.take_recovered();
        assert_eq!(recovered.len(), 1);
        assert_eq!((recovered[0].id, recovered[0].payload_slice()), (2, Some(&[3u8; 24][..])));
    }
}
