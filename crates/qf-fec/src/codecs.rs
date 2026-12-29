//! FEC packets, modes and the sliding-window encoder.

use crate::gf_tables;
use crate::wire;
use aligned_box::AlignedBox;
use qf_memory_pool::{MemoryPool, PooledBlock};
use std::collections::VecDeque;
use std::sync::Arc;

#[derive(Clone)]
pub struct SharedFecBuffer {
    inner: Arc<SharedFecBufferInner>,
}

struct SharedFecBufferInner {
    buf: Option<AlignedBox<[u8]>>,
    pool: Arc<MemoryPool>,
}

impl Drop for SharedFecBufferInner {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take() {
            self.pool.free(buf);
        }
    }
}

impl SharedFecBuffer {
    fn new(buf: AlignedBox<[u8]>, pool: Arc<MemoryPool>) -> Self {
        Self { inner: Arc::new(SharedFecBufferInner { buf: Some(buf), pool }) }
    }

    /// Adopt the checked-out block of a `PooledBlock` as shared storage.
    ///
    /// Lets non-FEC owners (e.g. queued TUN downlink frames) retain the pool
    /// block behind an `Arc` instead of copying it out. The guard's pool handle
    /// is cloned once; the block is returned to that pool when the last
    /// `SharedFecBuffer` clone drops. A guard whose block was already taken
    /// yields an empty buffer (unreachable for blocks that were never taken).
    #[doc(hidden)]
    pub fn from_pooled_block(mut block: PooledBlock) -> Self {
        let buf = block.take_block();
        Self { inner: Arc::new(SharedFecBufferInner { buf, pool: block.pool() }) }
    }

    #[doc(hidden)]
    pub fn bytes(&self, len: usize) -> &[u8] {
        self.inner.buf.as_deref().map_or(&[], |buf| &buf[..len.min(buf.len())])
    }

    #[cfg(any(test, feature = "rust-tests"))]
    #[doc(hidden)]
    pub fn strong_count(&self) -> usize {
        std::sync::Arc::strong_count(&self.inner)
    }
}

/// Unified FEC packet carrying source or repair data with pool-managed buffers.
pub struct FecPacket {
    /// Unique packet identifier (source ID or repair window anchor).
    pub id: u64,
    /// Aligned payload buffer, recycled to the memory pool when the last handle drops.
    pub data: Option<SharedFecBuffer>,
    /// Actual byte count of valid payload within `data`.
    pub data_len: usize,
    /// True for original source packets, false for repair/coded packets.
    pub is_systematic: bool,
    /// GF coefficient vector for repair packets (None for source packets).
    pub coefficients: Option<AlignedBox<[u8]>>,
    /// Number of valid bytes in the coefficients buffer.
    pub coeff_len: usize,
    /// Shared memory pool for buffer allocation and recycling.
    pub mem_pool: Arc<MemoryPool>,
    /// Transport-level sequence number for ordering and gap detection.
    pub seq: u64,
    /// Creation timestamp for latency tracking.
    pub timestamp: std::time::Instant,
}

impl Drop for FecPacket {
    fn drop(&mut self) {
        // Payload buffers recycle when the last SharedFecBuffer handle drops.
        if let Some(coeffs) = self.coefficients.take() {
            self.mem_pool.free(coeffs);
        }
    }
}

impl FecPacket {
    /// Crate-internal compatibility constructor from raw aligned buffers.
    ///
    /// Production paths should use [`Self::from_pooled_blocks`]; checked public input validation is
    /// available through [`Self::try_new`]. This constructor bounds declared lengths to their
    /// backing buffers, normalizes systematic packets by discarding any coefficient metadata, and
    /// panics if the bounded `data_len` or `coeff_len` exceeds the memory-pool block size. It is
    /// This compatibility constructor is hidden from the public documentation because callers
    /// that accept untrusted input must use the checked constructors.
    #[doc(hidden)]
    pub fn new(
        id: u64,
        data: Option<AlignedBox<[u8]>>,
        data_len: usize,
        is_systematic: bool,
        coefficients: Option<AlignedBox<[u8]>>,
        coeff_len: usize,
        mem_pool: Arc<MemoryPool>,
    ) -> Self {
        let (data, data_len) = match data {
            Some(data) => {
                let bounded_len = data_len.min(data.len());
                (Some(data), bounded_len)
            }
            None => (None, 0),
        };
        let (coefficients, coeff_len) = if is_systematic {
            if let Some(coefficients) = coefficients {
                mem_pool.free(coefficients);
            }
            (None, 0)
        } else {
            match coefficients {
                Some(coefficients) => {
                    let bounded_len = coeff_len.min(coefficients.len());
                    (Some(coefficients), bounded_len)
                }
                None => (None, 0),
            }
        };

        assert!(
            data_len <= mem_pool.block_size(),
            "FecPacket::new: data_len ({data_len}) exceeds memory-pool block size ({block_size}); use try_new for checked construction",
            block_size = mem_pool.block_size()
        );
        assert!(
            coeff_len <= mem_pool.block_size(),
            "FecPacket::new: coeff_len ({coeff_len}) exceeds memory-pool block size ({block_size}); use try_new for checked construction",
            block_size = mem_pool.block_size()
        );

        let data = data.map(|buf| SharedFecBuffer::new(buf, Arc::clone(&mem_pool)));

        Self {
            id,
            data,
            data_len,
            is_systematic,
            coefficients,
            coeff_len,
            mem_pool,
            seq: id, // Default: seq = id
            timestamp: std::time::Instant::now(),
        }
    }

    /// Unchecked constructor for test fixtures that need to deliberately create invalid
    /// oversized packets (e.g. to verify that encoders reject them or that `Clone` bounds
    /// coefficient length). It does not bound `data_len`/`coeff_len`, nor does it enforce the
    /// systematic/repair coefficient contract.
    #[cfg(any(test, feature = "rust-tests"))]
    #[doc(hidden)]
    pub fn new_unchecked(
        id: u64,
        data: Option<AlignedBox<[u8]>>,
        data_len: usize,
        is_systematic: bool,
        coefficients: Option<AlignedBox<[u8]>>,
        coeff_len: usize,
        mem_pool: Arc<MemoryPool>,
    ) -> Self {
        let data = data.map(|buf| SharedFecBuffer::new(buf, Arc::clone(&mem_pool)));
        Self {
            id,
            data,
            data_len,
            is_systematic,
            coefficients,
            coeff_len,
            mem_pool,
            seq: id,
            timestamp: std::time::Instant::now(),
        }
    }

    /// Construct a compatibility packet while rejecting inconsistent metadata.
    pub fn try_new(
        id: u64,
        data: Option<AlignedBox<[u8]>>,
        data_len: usize,
        is_systematic: bool,
        coefficients: Option<AlignedBox<[u8]>>,
        coeff_len: usize,
        mem_pool: Arc<MemoryPool>,
    ) -> Result<Self, String> {
        if data_len > mem_pool.block_size() {
            return Err("data length exceeds memory-pool block size".into());
        }
        if coeff_len > mem_pool.block_size() {
            return Err("coefficient length exceeds memory-pool block size".into());
        }
        if data_len > data.as_ref().map_or(0, |buffer| buffer.len()) {
            return Err("data length exceeds backing buffer".into());
        }
        if coeff_len > coefficients.as_ref().map_or(0, |buffer| buffer.len()) {
            return Err("coefficient length exceeds backing buffer".into());
        }
        if is_systematic && (coeff_len != 0 || coefficients.is_some()) {
            return Err("systematic packet cannot carry coefficients".into());
        }
        Ok(Self::new(id, data, data_len, is_systematic, coefficients, coeff_len, mem_pool))
    }

    /// Construct a packet by transferring live pool guards after all lengths are validated.
    ///
    /// The guards must originate from `mem_pool`. Any rejected guard remains owned by its
    /// original pool and is returned automatically, so data and coefficients cannot leak when
    /// packet construction is rejected.
    #[doc(hidden)]
    pub fn from_pooled_blocks(
        id: u64,
        data: Option<PooledBlock>,
        data_len: usize,
        is_systematic: bool,
        coefficients: Option<PooledBlock>,
        coeff_len: usize,
        mem_pool: Arc<MemoryPool>,
    ) -> Result<Self, String> {
        if let Some(block) = data.as_ref() {
            if !Arc::ptr_eq(block.pool_ref(), &mem_pool) {
                return Err("FEC data block belongs to a different memory pool".into());
            }
            if !block.is_live() || data_len > block.len() {
                return Err("FEC data block cannot contain its declared length".into());
            }
        } else if data_len != 0 {
            return Err("FEC data length is nonzero without a data block".into());
        }
        if let Some(block) = coefficients.as_ref() {
            if !Arc::ptr_eq(block.pool_ref(), &mem_pool) {
                return Err("FEC coefficient block belongs to a different memory pool".into());
            }
            if !block.is_live() || coeff_len > block.len() {
                return Err("FEC coefficient block cannot contain its declared length".into());
            }
        } else if coeff_len != 0 {
            return Err("FEC coefficient length is nonzero without a coefficient block".into());
        }
        if is_systematic && (coeff_len != 0 || coefficients.is_some()) {
            return Err("systematic packet cannot carry coefficients".into());
        }

        let mut data_raw = match data {
            Some(mut block) => match block.take_block() {
                Some(raw) => Some(raw),
                None => return Err("FEC data guard was already transferred".into()),
            },
            None => None,
        };
        let coefficients_raw = match coefficients {
            Some(mut block) => match block.take_block() {
                Some(raw) => Some(raw),
                None => {
                    if let Some(raw) = data_raw.take() {
                        mem_pool.free(raw);
                    }
                    return Err("FEC coefficient guard was already transferred".into());
                }
            },
            None => None,
        };

        Ok(Self::new(id, data_raw, data_len, is_systematic, coefficients_raw, coeff_len, mem_pool))
    }

    /// Payload bytes for this packet (up to `data_len`).
    #[inline]
    pub fn payload_slice(&self) -> Option<&[u8]> {
        self.data.as_ref().map(|shared| shared.bytes(self.data_len))
    }

    /// Mutable payload view when this packet is the sole owner of the shared buffer.
    #[inline]
    #[doc(hidden)]
    pub fn payload_mut_unique(&mut self) -> Option<&mut [u8]> {
        let shared = self.data.as_mut()?;
        let inner = Arc::get_mut(&mut shared.inner)?;
        let buf = inner.buf.as_mut()?;
        let end = self.data_len.min(buf.len());
        Some(&mut buf[..end])
    }

    /// Create a systematic FEC packet from a raw byte block, copying into a pool buffer.
    ///
    /// This is a convenience wrapper around [`Self::try_from_block`] for callers that already
    /// know the input fits a pool block. If the block is oversized, construction fails.
    pub fn from_block(id: u64, block: &[u8], mem_pool: Arc<MemoryPool>) -> Result<Self, String> {
        Self::try_from_block(id, block, Arc::clone(&mem_pool))
            .map_err(|error| format!("from_block failed: {error}"))
    }

    /// Create a systematic packet or reject a symbol that cannot fit one pool block.
    pub fn try_from_block(
        id: u64,
        block: &[u8],
        mem_pool: Arc<MemoryPool>,
    ) -> Result<Self, String> {
        if block.len() > mem_pool.block_size() {
            return Err("data block exceeds memory-pool block size".into());
        }
        let mut dst = PooledBlock::new(Arc::clone(&mem_pool));
        let n = block.len();
        dst[..n].copy_from_slice(block);
        Self::from_pooled_blocks(id, Some(dst), n, true, None, 0, mem_pool)
            .map_err(|error| format!("data block rejected: {error}"))
    }

    /// Copy only the payload into `buf`. [`wire::write_packet`] adds the framing.
    pub fn to_raw(&self, buf: &mut [u8]) -> Result<usize, String> {
        let Some(data) = self.payload_slice() else {
            return Err("No data available".to_string());
        };
        // Fail closed on an undersized buffer. Clamping to `buf.len()` copied a prefix and
        // reported success, so the caller emitted a truncated FEC packet as if it were whole.
        if buf.len() < data.len() {
            return Err(format!(
                "raw FEC payload needs {} bytes but the output buffer holds {}",
                data.len(),
                buf.len()
            ));
        }
        buf[..data.len()].copy_from_slice(data);
        Ok(data.len())
    }

    pub fn len(&self) -> usize {
        self.data_len
    }
    /// Returns true if the packet carries no payload data.
    pub fn is_empty(&self) -> bool {
        self.data_len == 0
    }
}

impl Clone for FecPacket {
    fn clone(&self) -> Self {
        let data_len =
            self.data.as_ref().map(|shared| shared.bytes(self.data_len).len()).unwrap_or(0);
        let data_clone = self.data.clone();

        let (coeffs_clone, coeff_len) = if let Some(ref coeffs) = self.coefficients {
            let mut buf = self.mem_pool.alloc();
            let copy_len = self.coeff_len.min(buf.len()).min(coeffs.len());
            buf[..copy_len].copy_from_slice(&coeffs[..copy_len]);
            (Some(buf), copy_len)
        } else {
            (None, 0)
        };

        Self {
            id: self.id,
            data: data_clone,
            data_len,
            is_systematic: self.is_systematic,
            coefficients: coeffs_clone,
            coeff_len,
            mem_pool: Arc::clone(&self.mem_pool),
            seq: self.seq,
            timestamp: self.timestamp,
        }
    }
}

/// What the encoder currently does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FecMode {
    /// No repairs. Packets pass untouched.
    Zero,
    /// Repairs over the sliding window.
    Streaming,
}

impl FecMode {
    /// Stable public numeric telemetry ID.
    pub const fn telemetry_id(self) -> u8 {
        self as u8
    }

    /// Stable public telemetry label.
    pub const fn telemetry_name(self) -> &'static str {
        match self {
            Self::Zero => "zero",
            Self::Streaming => "streaming",
        }
    }
}

/// Operator-owned FEC control policy, independent from the active mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FecControlPolicy {
    /// Keep the connection in raw Zero mode for its full lifetime.
    Off,
    /// Send repairs while the link loses packets.
    #[default]
    Auto,
}

/// Codes repairs over the newest sources. The window slides with every source, so
/// a repair can be sent after any packet and always covers a full window.
#[doc(hidden)]
pub struct Encoder {
    capacity: usize,
    window: VecDeque<FecPacket>,
}

impl Encoder {
    /// Create an encoder over `capacity` sources, at most [`wire::MAX_SOURCE_COUNT`].
    pub fn new(capacity: usize) -> Self {
        gf_tables::init_tables();
        Self {
            capacity: capacity.min(usize::from(wire::MAX_SOURCE_COUNT)),
            window: VecDeque::new(),
        }
    }

    pub fn take_packet(&mut self, packet: FecPacket) {
        if self.window.len() >= self.capacity {
            self.window.pop_front();
        }
        self.window.push_back(packet);
    }

    pub fn clear_window(&mut self) {
        self.window.clear();
    }

    pub fn packets_in_window(&self) -> usize {
        self.window.len()
    }

    /// Code repair equation `ordinal` over the window. Its ID is the newest source
    /// and its sequence number is the ordinal.
    pub fn generate_repair_packet(
        &self,
        ordinal: u16,
        pool: &Arc<MemoryPool>,
    ) -> Option<FecPacket> {
        let anchor = self.window.back()?.id;
        let len = self.window.iter().map(|source| source.data_len).max().filter(|&len| len > 0)?;
        if len.max(self.capacity) > pool.block_size() {
            return None;
        }
        let mut coefficients = PooledBlock::new(Arc::clone(pool));
        wire::write_repair_coefficients(&mut coefficients[..self.capacity], ordinal);
        // The newest source has the last position. A window that is not full yet
        // leaves the positions before its first source empty.
        let first = self.capacity - self.window.len();
        coefficients[..first].fill(0);

        let mut symbol = PooledBlock::new(Arc::clone(pool));
        symbol[..len].fill(0);
        for (source, &coefficient) in self.window.iter().zip(&coefficients[first..]) {
            let payload = source.payload_slice().unwrap_or_default();
            gf_tables::gf_mul_scalar_slice(coefficient, payload, &mut symbol[..payload.len()]);
        }
        let mut repair = FecPacket::from_pooled_blocks(
            anchor,
            Some(symbol),
            len,
            false,
            Some(coefficients),
            self.capacity,
            Arc::clone(pool),
        )
        .ok()?;
        repair.seq = u64::from(ordinal);
        Some(repair)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoder::Decoder;

    fn source(id: u64, pool: &Arc<MemoryPool>) -> FecPacket {
        let payload: Vec<u8> = (0..20 + id * 7).map(|index| (id * 31 + index) as u8).collect();
        FecPacket::from_block(id, &payload, Arc::clone(pool)).expect("source")
    }

    #[test]
    fn a_repair_is_the_weighted_sum_of_the_newest_sources() {
        let pool = Arc::new(MemoryPool::new(64, 512));
        let mut encoder = Encoder::new(4);
        assert!(encoder.generate_repair_packet(0, &pool).is_none(), "no sources yet");
        (0..6).for_each(|id| encoder.take_packet(source(id, &pool)));

        let repair = encoder.generate_repair_packet(3, &pool).expect("repair");
        assert_eq!((repair.id, repair.seq, repair.coeff_len), (5, 3, 4));
        let coefficients = &repair.coefficients.as_ref().expect("coefficients")[..4];
        let mut expected = vec![0u8; repair.data_len];
        for (id, &coefficient) in (2..6).zip(coefficients) {
            let source = source(id, &pool);
            for (sum, &byte) in expected.iter_mut().zip(source.payload_slice().expect("data")) {
                *sum ^= gf_tables::gf_mul_table(coefficient, byte);
            }
        }
        assert_eq!(repair.payload_slice(), Some(expected.as_slice()));
    }

    #[test]
    fn a_window_that_is_not_full_yet_already_protects_its_sources() {
        let pool = Arc::new(MemoryPool::new(64, 512));
        let mut encoder = Encoder::new(8);
        (0..3).for_each(|id| encoder.take_packet(source(id, &pool)));
        let mut decoder = Decoder::new(8, Arc::clone(&pool));
        decoder.take_packet(source(0, &pool));
        for ordinal in 0..2 {
            decoder.take_packet(encoder.generate_repair_packet(ordinal, &pool).expect("repair"));
        }
        let mut recovered = decoder.take_recovered();
        recovered.make_contiguous().sort_by_key(|packet| packet.id);
        assert_eq!(recovered.iter().map(|packet| packet.id).collect::<Vec<_>>(), [1, 2]);
        for packet in &recovered {
            // A shorter source comes back zero-padded to the repair length.
            let original = source(packet.id, &pool);
            let original = original.payload_slice().expect("data");
            let payload = packet.payload_slice().expect("data");
            assert_eq!(&payload[..original.len()], original);
            assert!(payload[original.len()..].iter().all(|&byte| byte == 0));
        }
    }

    #[test]
    fn sources_that_do_not_fit_a_pool_block_produce_no_repair() {
        let small = Arc::new(MemoryPool::new(4, 64));
        let mut encoder = Encoder::new(4);
        let len = small.block_size() + 1;
        let big = Arc::new(MemoryPool::new(4, 2 * len));
        encoder.take_packet(FecPacket::from_block(0, &vec![1; len], big).expect("source"));
        assert!(encoder.generate_repair_packet(0, &small).is_none());
    }
}
