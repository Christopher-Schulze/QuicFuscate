//! Root-independent FEC wire metadata and symbol framing.
//!
//! The root package keeps the pool-backed receiver, while this module owns the
//! authenticated wire contract shared by encoders, decoders, and adapters.

use std::fmt;

pub const MAGIC: [u8; 2] = [0xF1, 0xEC];
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 32;
/// Wrapper header without `MAGIC`.
const SYMBOL_HEADER_LEN: usize = HEADER_LEN - 2;
pub const SOURCE_LENGTH_LEN: usize = 2;
pub const MAX_DATAGRAM_OVERHEAD: usize = HEADER_LEN + (2 * SOURCE_LENGTH_LEN);
pub const SYSTEMATIC_REPAIR_INDEX: u16 = u16::MAX;
pub const MAX_SOURCE_COUNT: u16 = 2048;
pub const MAX_TOTAL_COUNT: u16 = super::MAX_FOUNTAIN_SOURCE_SYMBOLS as u16;
pub const MAX_GF8_BLOCK_SOURCE_COUNT: usize = u8::MAX as usize;

/// In-QUIC source tag, big-endian: coding (u8), epoch (u32), source count
/// (u16), total count (u16), sequence (u32). Coding holds the codec in bits
/// 0-2, the interleave depth minus one in bits 3-5 and the sliding flag in
/// bit 6.
pub const SOURCE_TAG_LEN: usize = qf_transport_types::FEC_SOURCE_TAG_LEN;
/// In-QUIC repair header: a source tag for the equation anchor, then the
/// repair ordinal (u16).
pub const REPAIR_HEADER_LEN: usize = SOURCE_TAG_LEN + 2;
/// How much longer a repair packet is than the longest packet it protects:
/// first byte, packet number, AEAD tag, frame type and length, repair header
/// and both source lengths. The connection ID is not coded, so it cancels out.
pub const REPAIR_PACKET_GROWTH: usize =
    1 + 4 + 16 + 2 + 2 + REPAIR_HEADER_LEN + 2 * SOURCE_LENGTH_LEN;
/// Path capacity that a protected packet leaves for its tag frame and for the
/// growth of its repair packet.
pub const SOURCE_PACKET_OVERHEAD: usize = REPAIR_PACKET_GROWTH + 2 + SOURCE_TAG_LEN;
const _: () = assert!(SOURCE_TAG_LEN == 1 + 4 + 2 + 2 + 4);

const CODING_CODEC_MASK: u8 = 0b111;
const CODING_DEPTH_SHIFT: u8 = 3;
const CODING_SLIDING: u8 = 1 << 6;

const FLAG_SYSTEMATIC: u8 = 1 << 0;
const FLAG_REPAIR_ACK: u8 = 1 << 1;
/// Sliding-window repair (TODO-1018): the equation is anchored at
/// `sequence` and covers the trailing coding window, which may reach
/// into the previous aligned window. Receivers without the flag strict
/// -reject via [`WireError::UnsupportedFlags`] instead of misdecoding.
const FLAG_SLIDING: u8 = 1 << 2;
const KNOWN_FLAGS: u8 = FLAG_SYSTEMATIC | FLAG_REPAIR_ACK | FLAG_SLIDING;

/// One recovered-source report entry inside a repair-ACK datagram
/// (TODO-1006, draft-zheng-quic-fec-extension style feedback).
///
/// `id` is the global wire sequence the receiver's FEC decoder
/// reconstructed; `payload_len` is the recovered source payload length so
/// the sender can feed congestion control the masked loss size - the wire
/// sequence does not map back to a QUIC packet number at this layer, so
/// the byte length is the only accounting signal carried.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RepairAckEntry {
    /// Global wire sequence of a decoder-recovered source datagram.
    pub id: u64,
    /// Recovered source payload length in bytes.
    pub payload_len: u16,
}

/// Serialized size of one [`RepairAckEntry`]: u64 id + u16 length.
pub const REPAIR_ACK_ENTRY_LEN: usize = 8 + 2;
/// Entries carried by one repair-ACK datagram: the 32-byte header, a
/// 2-byte count, and 64 * 10 bytes of entries total 674 bytes - well
/// inside any path MTU, so a report never fragments.
pub const MAX_REPAIR_ACK_ENTRIES: usize = 64;
const REPAIR_ACK_COUNT_LEN: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum WireMode {
    Zero,
    Light,
    Normal,
    Medium,
    Strong,
    Extreme,
    Ultra,
    Fountain,
    Streaming,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WireCodec {
    Gf4 = 1,
    Gf8 = 2,
    Gf16 = 3,
    Fountain = 4,
    StreamingGf8 = 5,
}

impl WireCodec {
    pub fn for_mode(mode: WireMode, block_source_count: usize) -> Result<Self, WireError> {
        if mode == WireMode::Zero {
            return Err(WireError::ZeroModeMustRemainRaw);
        }
        if block_source_count == 0 || block_source_count > MAX_SOURCE_COUNT as usize {
            return Err(WireError::InvalidSourceCount);
        }
        match mode {
            WireMode::Light if block_source_count <= 15 => Ok(Self::Gf4),
            WireMode::Light
            | WireMode::Normal
            | WireMode::Medium
            | WireMode::Strong
            | WireMode::Extreme
            | WireMode::Ultra
                if block_source_count <= MAX_GF8_BLOCK_SOURCE_COUNT =>
            {
                Ok(Self::Gf8)
            }
            WireMode::Light
            | WireMode::Normal
            | WireMode::Medium
            | WireMode::Strong
            | WireMode::Extreme
            | WireMode::Ultra => Ok(Self::Gf16),
            WireMode::Fountain => Ok(Self::Fountain),
            WireMode::Streaming => Ok(Self::StreamingGf8),
            WireMode::Zero => Err(WireError::ZeroModeMustRemainRaw),
        }
    }

    fn from_byte(value: u8) -> Result<Self, WireError> {
        match value {
            1 => Ok(Self::Gf4),
            2 => Ok(Self::Gf8),
            3 => Ok(Self::Gf16),
            4 => Ok(Self::Fountain),
            5 => Ok(Self::StreamingGf8),
            _ => Err(WireError::UnsupportedCodec(value)),
        }
    }

    pub fn coefficient_len(self, block_source_count: u16) -> Result<usize, WireError> {
        if block_source_count == 0 || block_source_count > MAX_SOURCE_COUNT {
            return Err(WireError::InvalidSourceCount);
        }
        match self {
            Self::Gf4 if block_source_count <= 15 => Ok(block_source_count as usize),
            Self::Gf8 | Self::StreamingGf8
                if block_source_count <= MAX_GF8_BLOCK_SOURCE_COUNT as u16 =>
            {
                Ok(block_source_count as usize)
            }
            Self::Gf16 => Ok(block_source_count as usize * 2),
            Self::Fountain => Err(WireError::CoefficientsNotApplicable),
            _ => Err(WireError::CodecSourceLimit),
        }
    }

    pub fn write_repair_coefficients(
        self,
        block_source_count: u16,
        repair_index: u16,
        output: &mut [u8],
    ) -> Result<usize, WireError> {
        if repair_index == SYSTEMATIC_REPAIR_INDEX {
            return Err(WireError::InvalidRepairMetadata);
        }
        if matches!(self, Self::Gf8 | Self::StreamingGf8) {
            crate::gf_tables::init_tables();
        }
        let coefficient_len = self.coefficient_len(block_source_count)?;
        if output.len() < coefficient_len {
            return Err(WireError::BufferTooShort);
        }
        match self {
            Self::Gf4 => {
                for (source_index, coefficient) in output[..coefficient_len].iter_mut().enumerate()
                {
                    let product = u32::from(repair_index)
                        .checked_add(1)
                        .and_then(|value| value.checked_mul(source_index as u32 + 1))
                        .ok_or(WireError::InvalidRepairMetadata)?;
                    *coefficient = (product % 15) as u8 + 1;
                }
            }
            Self::Gf8 | Self::StreamingGf8 => {
                let source_count = block_source_count as usize;
                for (source_index, coefficient) in output[..coefficient_len].iter_mut().enumerate()
                {
                    *coefficient = source_count
                        .checked_add(repair_index as usize)
                        .filter(|&y| y < 256)
                        .map_or_else(
                            || {
                                let product =
                                    (u32::from(repair_index) + 1) * (source_index as u32 + 1);
                                1 + (product % 255) as u8
                            },
                            |y| crate::gf_tables::gf_inv8((source_index as u8) ^ (y as u8)),
                        );
                }
            }
            Self::Gf16 => {
                let y = block_source_count
                    .checked_add(repair_index)
                    .ok_or(WireError::InvalidRepairMetadata)?;
                for source_index in 0..block_source_count as usize {
                    let coefficient = crate::gf_tables::gf16_inv((source_index as u16) ^ y);
                    let offset = source_index * 2;
                    output[offset..offset + 2].copy_from_slice(&coefficient.to_be_bytes());
                }
            }
            Self::Fountain => return Err(WireError::CoefficientsNotApplicable),
        }
        Ok(coefficient_len)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireProfile {
    pub epoch: u32,
    pub codec: WireCodec,
    pub source_count: u16,
    pub total_count: u16,
    pub interleave_depth: u8,
}

impl WireProfile {
    pub fn validate(self) -> Result<Self, WireError> {
        if self.source_count == 0 || self.source_count > MAX_SOURCE_COUNT {
            return Err(WireError::InvalidSourceCount);
        }
        if self.total_count <= self.source_count || self.total_count > MAX_TOTAL_COUNT {
            return Err(WireError::InvalidTotalCount);
        }
        if !(1..=8).contains(&self.interleave_depth) {
            return Err(WireError::InvalidInterleaveDepth);
        }
        if !self.source_count.is_multiple_of(self.interleave_depth as u16) {
            return Err(WireError::UnevenInterleave);
        }
        let block_source_count = self.try_block_source_count()?;
        match self.codec {
            WireCodec::Gf4 if block_source_count > 15 => Err(WireError::CodecSourceLimit),
            WireCodec::Gf8 | WireCodec::StreamingGf8
                if block_source_count > MAX_GF8_BLOCK_SOURCE_COUNT as u16 =>
            {
                Err(WireError::CodecSourceLimit)
            }
            WireCodec::Fountain if self.interleave_depth != 1 => {
                Err(WireError::InvalidInterleaveDepth)
            }
            _ => Ok(self),
        }
    }

    #[inline]
    pub fn block_source_count(self) -> u16 {
        self.try_block_source_count().unwrap_or(0)
    }

    pub fn try_block_source_count(self) -> Result<u16, WireError> {
        if self.source_count == 0 || self.source_count > MAX_SOURCE_COUNT {
            return Err(WireError::InvalidSourceCount);
        }
        if !(1..=8).contains(&self.interleave_depth) {
            return Err(WireError::InvalidInterleaveDepth);
        }
        let depth = u16::from(self.interleave_depth);
        if !self.source_count.is_multiple_of(depth) {
            return Err(WireError::UnevenInterleave);
        }
        let block_source_count = self.source_count / depth;
        if block_source_count == 0 {
            return Err(WireError::InvalidSourceCount);
        }
        Ok(block_source_count)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WirePacketMeta {
    pub profile: WireProfile,
    pub window: u32,
    pub sequence: u64,
    pub repair_index: u16,
    pub block_index: u8,
    pub systematic: bool,
    /// True on sliding-window repairs (TODO-1018): only legal for
    /// `WireCodec::StreamingGf8` non-systematic packets. The decoder then
    /// anchors the equation at `sequence` instead of the aligned block
    /// end, so the covered set may straddle a window boundary.
    pub sliding: bool,
}

impl WirePacketMeta {
    pub fn validate(self) -> Result<Self, WireError> {
        self.profile.validate()?;
        if self.block_index >= self.profile.interleave_depth {
            return Err(WireError::InvalidBlockIndex);
        }
        if self.sliding && (self.systematic || self.profile.codec != WireCodec::StreamingGf8) {
            return Err(WireError::InvalidRepairMetadata);
        }
        if self.systematic {
            if self.repair_index != SYSTEMATIC_REPAIR_INDEX
                || self.block_index != (self.sequence % self.profile.interleave_depth as u64) as u8
            {
                return Err(WireError::InvalidSystematicMetadata);
            }
            if self.sequence / self.profile.source_count as u64 != self.window as u64 {
                return Err(WireError::SourceOutsideWindow);
            }
        } else {
            let repair_ordinal = (self.repair_index as u32)
                .saturating_mul(self.profile.interleave_depth as u32)
                .saturating_add(self.block_index as u32);
            let repair_capacity = (self.profile.total_count - self.profile.source_count) as u32;
            if self.repair_index == SYSTEMATIC_REPAIR_INDEX || repair_ordinal >= repair_capacity {
                return Err(WireError::InvalidRepairMetadata);
            }
            if self.profile.codec != WireCodec::Fountain {
                if self.sequence / self.profile.source_count as u64 != self.window as u64 {
                    return Err(WireError::RepairOutsideWindow);
                }
                let window_start = self.window as u64 * self.profile.source_count as u64;
                if self.profile.codec == WireCodec::StreamingGf8
                    && self.sequence % self.profile.interleave_depth as u64
                        != self.block_index as u64
                {
                    return Err(WireError::InvalidRepairMetadata);
                }
                if self.profile.codec != WireCodec::StreamingGf8 {
                    let expected_anchor =
                        window_start.saturating_add(self.block_index as u64).saturating_add(
                            (self.profile.block_source_count() as u64)
                                .saturating_sub(1)
                                .saturating_mul(self.profile.interleave_depth as u64),
                        );
                    if self.sequence != expected_anchor {
                        return Err(WireError::RepairOutsideWindow);
                    }
                }
            }
        }
        Ok(self)
    }

    /// Earliest lane source covered by a sliding equation (TODO-1018).
    ///
    /// The equation anchored at `sequence` covers the trailing
    /// `min(block_source_count, lane_sources)` sources of its lane
    /// ending at the anchor - including sources from the previous
    /// aligned window. Only meaningful for `sliding` repairs.
    pub fn sliding_cover_start(self) -> u64 {
        let depth = u64::from(self.profile.interleave_depth.max(1));
        let lane_sources = self
            .sequence
            .saturating_sub(u64::from(self.block_index))
            .checked_div(depth)
            .unwrap_or(0)
            .saturating_add(1);
        let covered = lane_sources.min(u64::from(self.profile.block_source_count()));
        self.sequence.saturating_sub(covered.saturating_sub(1).saturating_mul(depth))
    }
}

/// Global id of a fountain repair: unique per window and ordinal, and derived by
/// both endpoints from the last source of the window.
pub fn fountain_symbol_id(window_anchor: u64, repair_index: u16) -> u64 {
    (window_anchor << 16) | u64::from(repair_index)
}

/// Identity of one QUIC packet that acts as an in-QUIC FEC source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceTag {
    pub profile: WireProfile,
    pub sequence: u32,
}

impl SourceTag {
    pub fn encode(self) -> [u8; SOURCE_TAG_LEN] {
        encode_tag(self.profile, self.sequence, false)
    }

    pub fn decode(bytes: &[u8; SOURCE_TAG_LEN]) -> Result<WirePacketMeta, WireError> {
        let (profile, sequence, sliding) = decode_tag(bytes)?;
        let depth = u32::from(profile.interleave_depth);
        WirePacketMeta {
            profile,
            window: sequence / u32::from(profile.source_count),
            sequence: u64::from(sequence),
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: (sequence % depth) as u8,
            systematic: true,
            sliding,
        }
        .validate()
    }
}

fn encode_tag(profile: WireProfile, sequence: u32, sliding: bool) -> [u8; SOURCE_TAG_LEN] {
    let mut tag = [0u8; SOURCE_TAG_LEN];
    tag[0] = profile.codec as u8
        | (profile.interleave_depth.saturating_sub(1) << CODING_DEPTH_SHIFT)
        | if sliding { CODING_SLIDING } else { 0 };
    tag[1..5].copy_from_slice(&profile.epoch.to_be_bytes());
    tag[5..7].copy_from_slice(&profile.source_count.to_be_bytes());
    tag[7..9].copy_from_slice(&profile.total_count.to_be_bytes());
    tag[9..].copy_from_slice(&sequence.to_be_bytes());
    tag
}

/// The returned profile is validated, so its counts are never zero.
fn decode_tag(bytes: &[u8; SOURCE_TAG_LEN]) -> Result<(WireProfile, u32, bool), WireError> {
    let [coding, e0, e1, e2, e3, k0, k1, n0, n1, s0, s1, s2, s3] = *bytes;
    if coding & 0x80 != 0 {
        return Err(WireError::UnsupportedFlags(coding));
    }
    let profile = WireProfile {
        epoch: u32::from_be_bytes([e0, e1, e2, e3]),
        codec: WireCodec::from_byte(coding & CODING_CODEC_MASK)?,
        source_count: u16::from_be_bytes([k0, k1]),
        total_count: u16::from_be_bytes([n0, n1]),
        interleave_depth: ((coding >> CODING_DEPTH_SHIFT) & 0b111) + 1,
    }
    .validate()?;
    Ok((profile, u32::from_be_bytes([s0, s1, s2, s3]), coding & CODING_SLIDING != 0))
}

/// Header of an in-QUIC repair symbol; the coded symbol follows it directly.
pub fn encode_repair_header(meta: WirePacketMeta) -> Result<[u8; REPAIR_HEADER_LEN], WireError> {
    let meta = meta.validate()?;
    if meta.systematic {
        return Err(WireError::InvalidRepairMetadata);
    }
    let anchor =
        if meta.profile.codec == WireCodec::Fountain { meta.sequence >> 16 } else { meta.sequence };
    let anchor = u32::try_from(anchor).map_err(|_| WireError::RepairOutsideWindow)?;
    let mut header = [0u8; REPAIR_HEADER_LEN];
    header[..SOURCE_TAG_LEN].copy_from_slice(&encode_tag(meta.profile, anchor, meta.sliding));
    header[SOURCE_TAG_LEN..].copy_from_slice(&meta.repair_index.to_be_bytes());
    Ok(header)
}

pub fn parse_repair(frame: &[u8]) -> Result<ParsedWirePacket<'_>, WireError> {
    let (header, payload) =
        frame.split_first_chunk::<REPAIR_HEADER_LEN>().ok_or(WireError::BufferTooShort)?;
    let (tag, ordinal) =
        header.split_first_chunk::<SOURCE_TAG_LEN>().ok_or(WireError::BufferTooShort)?;
    let (profile, anchor, sliding) = decode_tag(tag)?;
    let repair_index = u16::from_be_bytes([ordinal[0], ordinal[1]]);
    let meta = WirePacketMeta {
        profile,
        window: anchor / u32::from(profile.source_count),
        sequence: if profile.codec == WireCodec::Fountain {
            fountain_symbol_id(u64::from(anchor), repair_index)
        } else {
            u64::from(anchor)
        },
        repair_index,
        block_index: (anchor % u32::from(profile.interleave_depth)) as u8,
        systematic: false,
        sliding,
    }
    .validate()?;
    Ok(ParsedWirePacket { meta, payload })
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedWirePacket<'a> {
    pub meta: WirePacketMeta,
    pub payload: &'a [u8],
}

/// What the receiver did with a valid symbol. Invalid symbols and exhausted
/// resources are [`WireError`]s; neither changes receive state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WireAdmission {
    #[default]
    Accepted,
    Duplicate,
    /// The symbol belongs to a finished epoch or an expired window.
    Stale,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WireReceiveReport {
    pub admission: WireAdmission,
    pub systematic: bool,
    pub source_payload_bytes: usize,
    pub wire_bytes: usize,
    pub decoded_packets: usize,
    pub recovered_packets: usize,
    pub recovered_payload_bytes: usize,
}

impl WireReceiveReport {
    pub fn raw_source(payload_bytes: usize) -> Self {
        Self {
            systematic: true,
            source_payload_bytes: payload_bytes,
            wire_bytes: payload_bytes,
            decoded_packets: 1,
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    BufferTooShort,
    BadMagic,
    UnsupportedVersion(u8),
    UnsupportedFlags(u8),
    UnsupportedCodec(u8),
    ZeroModeMustRemainRaw,
    PayloadTooLarge,
    LengthMismatch,
    InvalidSourceCount,
    InvalidTotalCount,
    InvalidInterleaveDepth,
    UnevenInterleave,
    CodecSourceLimit,
    CoefficientsNotApplicable,
    InvalidBlockIndex,
    InvalidSystematicMetadata,
    InvalidRepairMetadata,
    InvalidSourceSymbolLength,
    InvalidSourceDatagramLength,
    SourceOutsideWindow,
    RepairOutsideWindow,
    EpochProfileMismatch,
    ResourceExhausted,
    /// Returned by `parse_packet` when the datagram is a repair-ACK report
    /// (never a coded packet), and by `parse_repair_ack` when it is not.
    RepairAckFrame,
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "invalid FEC wire packet: {self:?}")
    }
}

impl std::error::Error for WireError {}

#[inline]
pub fn is_framed(datagram: &[u8]) -> bool {
    datagram.starts_with(&MAGIC)
}

/// Fast repair-ACK discrimination for the framed-input path (TODO-1006).
/// A repair-ACK is feedback for the sender, not a coded packet: callers
/// must consume it before handing the datagram to the FEC decoder.
#[inline]
pub fn is_repair_ack(datagram: &[u8]) -> bool {
    datagram.len() >= HEADER_LEN
        && datagram.starts_with(&MAGIC)
        && datagram[3] & FLAG_REPAIR_ACK != 0
}

fn write_symbol(
    meta: WirePacketMeta,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, WireError> {
    meta.validate()?;
    let payload_len = u16::try_from(payload.len()).map_err(|_| WireError::PayloadTooLarge)?;
    let wire_len =
        SYMBOL_HEADER_LEN.checked_add(payload.len()).ok_or(WireError::PayloadTooLarge)?;
    if output.len() < wire_len {
        return Err(WireError::BufferTooShort);
    }
    output[..SYMBOL_HEADER_LEN].fill(0);
    output[0] = VERSION;
    output[1] = if meta.systematic { FLAG_SYSTEMATIC } else { 0 }
        | if meta.sliding { FLAG_SLIDING } else { 0 };
    output[2] = meta.profile.codec as u8;
    output[3] = meta.profile.interleave_depth;
    output[4] = meta.block_index;
    output[6..10].copy_from_slice(&meta.profile.epoch.to_be_bytes());
    output[10..14].copy_from_slice(&meta.window.to_be_bytes());
    output[14..22].copy_from_slice(&meta.sequence.to_be_bytes());
    output[22..24].copy_from_slice(&meta.profile.source_count.to_be_bytes());
    output[24..26].copy_from_slice(&meta.profile.total_count.to_be_bytes());
    output[26..28].copy_from_slice(&meta.repair_index.to_be_bytes());
    output[28..30].copy_from_slice(&payload_len.to_be_bytes());
    output[SYMBOL_HEADER_LEN..wire_len].copy_from_slice(payload);
    Ok(wire_len)
}

pub fn write_packet(
    meta: WirePacketMeta,
    payload: &[u8],
    output: &mut [u8],
) -> Result<usize, WireError> {
    if output.len() < MAGIC.len() {
        return Err(WireError::BufferTooShort);
    }
    let symbol_len = write_symbol(meta, payload, &mut output[MAGIC.len()..])?;
    output[..MAGIC.len()].copy_from_slice(&MAGIC);
    Ok(MAGIC.len() + symbol_len)
}

fn parse_symbol(datagram: &[u8]) -> Result<ParsedWirePacket<'_>, WireError> {
    if datagram.len() < SYMBOL_HEADER_LEN {
        return Err(WireError::BufferTooShort);
    }
    if datagram[0] != VERSION {
        return Err(WireError::UnsupportedVersion(datagram[0]));
    }
    if datagram[1] & !KNOWN_FLAGS != 0 {
        return Err(WireError::UnsupportedFlags(datagram[1]));
    }
    if datagram[5] != 0 {
        return Err(WireError::UnsupportedFlags(datagram[5]));
    }
    if datagram[1] & FLAG_REPAIR_ACK != 0 {
        return Err(WireError::RepairAckFrame);
    }
    let systematic = datagram[1] & FLAG_SYSTEMATIC != 0;
    let payload_len = u16::from_be_bytes([datagram[28], datagram[29]]) as usize;
    if datagram.len() != SYMBOL_HEADER_LEN + payload_len {
        return Err(WireError::LengthMismatch);
    }
    let profile = WireProfile {
        epoch: u32::from_be_bytes(
            datagram[6..10].try_into().map_err(|_| WireError::BufferTooShort)?,
        ),
        codec: WireCodec::from_byte(datagram[2])?,
        source_count: u16::from_be_bytes([datagram[22], datagram[23]]),
        total_count: u16::from_be_bytes([datagram[24], datagram[25]]),
        interleave_depth: datagram[3],
    };
    let meta = WirePacketMeta {
        profile,
        window: u32::from_be_bytes(
            datagram[10..14].try_into().map_err(|_| WireError::BufferTooShort)?,
        ),
        sequence: u64::from_be_bytes(
            datagram[14..22].try_into().map_err(|_| WireError::BufferTooShort)?,
        ),
        repair_index: u16::from_be_bytes([datagram[26], datagram[27]]),
        block_index: datagram[4],
        systematic,
        sliding: datagram[1] & FLAG_SLIDING != 0,
    }
    .validate()?;
    Ok(ParsedWirePacket { meta, payload: &datagram[SYMBOL_HEADER_LEN..] })
}

pub fn parse_packet(datagram: &[u8]) -> Result<ParsedWirePacket<'_>, WireError> {
    if datagram.len() < HEADER_LEN {
        return Err(WireError::BufferTooShort);
    }
    if datagram[0..2] != MAGIC {
        return Err(WireError::BadMagic);
    }
    parse_symbol(&datagram[MAGIC.len()..])
}

/// A parsed repair-ACK datagram (TODO-1006). The payload is decoded
/// lazily through [`ParsedRepairAck::entries`] - no allocation.
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedRepairAck<'a> {
    /// Wire epoch the reporting receiver observed on the recovered
    /// sources - lets the sender drop reports that refer to a sequence
    /// space it already rotated away from.
    pub epoch: u32,
    entries: &'a [u8],
}

impl ParsedRepairAck<'_> {
    /// Number of reported recoveries.
    pub fn len(&self) -> usize {
        self.entries.len() / REPAIR_ACK_ENTRY_LEN
    }

    /// True when the report carries no entries (kept for completeness;
    /// the writer never emits an empty report).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates the reported `(id, payload_len)` pairs in wire order.
    pub fn entries(&self) -> impl Iterator<Item = RepairAckEntry> + '_ {
        self.entries.as_chunks::<REPAIR_ACK_ENTRY_LEN>().0.iter().map(|chunk| RepairAckEntry {
            id: u64::from_be_bytes(chunk[..8].try_into().expect("entry id")),
            payload_len: u16::from_be_bytes([chunk[8], chunk[9]]),
        })
    }
}

/// Serializes one repair-ACK report datagram (TODO-1006). Layout reuses
/// the standard 32-byte header (magic, version, `FLAG_REPAIR_ACK`, epoch)
/// followed by a u16 count and `count` 10-byte entries.
pub fn write_repair_ack(
    epoch: u32,
    entries: &[RepairAckEntry],
    output: &mut [u8],
) -> Result<usize, WireError> {
    if entries.is_empty() || entries.len() > MAX_REPAIR_ACK_ENTRIES {
        return Err(WireError::PayloadTooLarge);
    }
    let payload_len = REPAIR_ACK_COUNT_LEN
        .checked_add(
            entries.len().checked_mul(REPAIR_ACK_ENTRY_LEN).ok_or(WireError::PayloadTooLarge)?,
        )
        .ok_or(WireError::PayloadTooLarge)?;
    let wire_len = HEADER_LEN.checked_add(payload_len).ok_or(WireError::PayloadTooLarge)?;
    if output.len() < wire_len {
        return Err(WireError::BufferTooShort);
    }

    output[..HEADER_LEN].fill(0);
    output[0..2].copy_from_slice(&MAGIC);
    output[2] = VERSION;
    output[3] = FLAG_REPAIR_ACK;
    output[8..12].copy_from_slice(&epoch.to_be_bytes());
    output[30..32].copy_from_slice(&(payload_len as u16).to_be_bytes());
    output[HEADER_LEN..HEADER_LEN + REPAIR_ACK_COUNT_LEN]
        .copy_from_slice(&(entries.len() as u16).to_be_bytes());
    for (index, entry) in entries.iter().enumerate() {
        let offset = HEADER_LEN + REPAIR_ACK_COUNT_LEN + index * REPAIR_ACK_ENTRY_LEN;
        output[offset..offset + 8].copy_from_slice(&entry.id.to_be_bytes());
        output[offset + 8..offset + REPAIR_ACK_ENTRY_LEN]
            .copy_from_slice(&entry.payload_len.to_be_bytes());
    }
    Ok(wire_len)
}

/// Parses one repair-ACK report datagram (TODO-1006). Rejects anything
/// that is not exactly a well-formed report - unknown flags, trailing
/// bytes, or a count that does not match the payload length.
pub fn parse_repair_ack(datagram: &[u8]) -> Result<ParsedRepairAck<'_>, WireError> {
    if datagram.len() < HEADER_LEN {
        return Err(WireError::BufferTooShort);
    }
    if datagram[0..2] != MAGIC {
        return Err(WireError::BadMagic);
    }
    if datagram[2] != VERSION {
        return Err(WireError::UnsupportedVersion(datagram[2]));
    }
    if datagram[3] & FLAG_REPAIR_ACK == 0 {
        return Err(WireError::RepairAckFrame);
    }
    if datagram[3] & !KNOWN_FLAGS != 0 {
        return Err(WireError::UnsupportedFlags(datagram[3]));
    }
    if datagram[7] != 0 {
        return Err(WireError::UnsupportedFlags(datagram[7]));
    }
    let payload_len = u16::from_be_bytes([datagram[30], datagram[31]]) as usize;
    if datagram.len() != HEADER_LEN + payload_len {
        return Err(WireError::LengthMismatch);
    }
    let payload = &datagram[HEADER_LEN..];
    if payload.len() < REPAIR_ACK_COUNT_LEN {
        return Err(WireError::BufferTooShort);
    }
    let count = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if count == 0
        || count > MAX_REPAIR_ACK_ENTRIES
        || payload.len() != REPAIR_ACK_COUNT_LEN + count * REPAIR_ACK_ENTRY_LEN
    {
        return Err(WireError::LengthMismatch);
    }
    Ok(ParsedRepairAck {
        epoch: u32::from_be_bytes(
            datagram[8..12].try_into().map_err(|_| WireError::BufferTooShort)?,
        ),
        entries: &payload[REPAIR_ACK_COUNT_LEN..],
    })
}

pub fn write_source_symbol(payload: &[u8], output: &mut [u8]) -> Result<usize, WireError> {
    let payload_len = u16::try_from(payload.len()).map_err(|_| WireError::PayloadTooLarge)?;
    let symbol_len =
        SOURCE_LENGTH_LEN.checked_add(payload.len()).ok_or(WireError::PayloadTooLarge)?;
    if output.len() < symbol_len {
        return Err(WireError::BufferTooShort);
    }
    output[..SOURCE_LENGTH_LEN].copy_from_slice(&payload_len.to_be_bytes());
    output[SOURCE_LENGTH_LEN..symbol_len].copy_from_slice(payload);
    Ok(symbol_len)
}

pub fn source_symbol_payload(symbol: &[u8]) -> Result<&[u8], WireError> {
    if symbol.len() < SOURCE_LENGTH_LEN {
        return Err(WireError::InvalidSourceSymbolLength);
    }
    let payload_len = u16::from_be_bytes([symbol[0], symbol[1]]) as usize;
    let end =
        SOURCE_LENGTH_LEN.checked_add(payload_len).ok_or(WireError::InvalidSourceSymbolLength)?;
    if end > symbol.len() {
        return Err(WireError::InvalidSourceSymbolLength);
    }
    Ok(&symbol[SOURCE_LENGTH_LEN..end])
}

pub fn source_datagram_payload(source: &[u8]) -> Result<&[u8], WireError> {
    if source.len() < SOURCE_LENGTH_LEN {
        return Err(WireError::InvalidSourceDatagramLength);
    }
    let payload_len = u16::from_be_bytes([source[0], source[1]]) as usize;
    let end =
        SOURCE_LENGTH_LEN.checked_add(payload_len).ok_or(WireError::InvalidSourceDatagramLength)?;
    if end != source.len() {
        return Err(WireError::InvalidSourceDatagramLength);
    }
    Ok(&source[SOURCE_LENGTH_LEN..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(codec: WireCodec) -> WireProfile {
        WireProfile { epoch: 7, codec, source_count: 64, total_count: 80, interleave_depth: 4 }
    }

    #[test]
    fn mode_selection_preserves_codec_boundaries() {
        assert_eq!(WireCodec::for_mode(WireMode::Light, 12), Ok(WireCodec::Gf4));
        assert_eq!(WireCodec::for_mode(WireMode::Light, 16), Ok(WireCodec::Gf8));
        assert_eq!(WireCodec::for_mode(WireMode::Ultra, 256), Ok(WireCodec::Gf16));
        assert_eq!(WireCodec::for_mode(WireMode::Zero, 0), Err(WireError::ZeroModeMustRemainRaw));
    }

    #[test]
    fn packet_round_trip_preserves_metadata_and_payload() {
        let meta = WirePacketMeta {
            profile: profile(WireCodec::Gf8),
            window: 0,
            sequence: 3,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 3,
            systematic: true,
            sliding: false,
        };
        let mut output = [0u8; HEADER_LEN + 3];
        let written = write_packet(meta, &[1, 2, 3], &mut output).expect("wire packet");
        let parsed = parse_packet(&output[..written]).expect("parse packet");
        assert_eq!(parsed.meta, meta);
        assert_eq!(parsed.payload, &[1, 2, 3]);
    }

    #[test]
    fn repair_ack_round_trip_and_frame_isolation() {
        let entries = [
            RepairAckEntry { id: 42, payload_len: 1200 },
            RepairAckEntry { id: u64::MAX, payload_len: 0 },
        ];
        let mut output = [0u8; HEADER_LEN + REPAIR_ACK_COUNT_LEN + 2 * REPAIR_ACK_ENTRY_LEN];
        let written = write_repair_ack(9, &entries, &mut output).expect("repair ack");
        assert_eq!(written, output.len());
        assert!(is_framed(&output[..written]));
        assert!(is_repair_ack(&output[..written]));

        let parsed = parse_repair_ack(&output[..written]).expect("parse repair ack");
        assert_eq!(parsed.epoch, 9);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.entries().collect::<Vec<_>>(), entries);

        // A repair-ACK must never enter the coded-packet path, and a
        // coded packet must never parse as a repair-ACK.
        assert_eq!(parse_packet(&output[..written]), Err(WireError::RepairAckFrame));
        let meta = WirePacketMeta {
            profile: profile(WireCodec::Gf8),
            window: 0,
            sequence: 3,
            repair_index: SYSTEMATIC_REPAIR_INDEX,
            block_index: 3,
            systematic: true,
            sliding: false,
        };
        let mut coded = [0u8; HEADER_LEN + 3];
        let coded_len = write_packet(meta, &[1, 2, 3], &mut coded).expect("coded packet");
        assert!(!is_repair_ack(&coded[..coded_len]));
        assert_eq!(parse_repair_ack(&coded[..coded_len]), Err(WireError::RepairAckFrame));
    }

    #[test]
    fn repair_ack_rejects_bad_shape() {
        let mut output = [0u8; HEADER_LEN + REPAIR_ACK_COUNT_LEN + REPAIR_ACK_ENTRY_LEN];
        let entries = [RepairAckEntry { id: 1, payload_len: 1 }];
        assert_eq!(write_repair_ack(1, &[], &mut output), Err(WireError::PayloadTooLarge));
        let written = write_repair_ack(1, &entries, &mut output).expect("repair ack");
        assert_eq!(parse_repair_ack(&output[..written - 1]), Err(WireError::LengthMismatch));
        // Count field disagreeing with payload length.
        let mut corrupt = output;
        corrupt[HEADER_LEN] = 0;
        corrupt[HEADER_LEN + 1] = 2;
        assert_eq!(parse_repair_ack(&corrupt[..written]), Err(WireError::LengthMismatch));
        // Unknown flag bits are still rejected on the report path.
        let mut bad_flags = output;
        bad_flags[3] |= 0x80;
        assert_eq!(parse_repair_ack(&bad_flags[..written]), Err(WireError::UnsupportedFlags(0x82)));
    }

    #[test]
    fn source_symbol_round_trip_rejects_trailing_bytes() {
        let mut symbol = [0u8; SOURCE_LENGTH_LEN + 3];
        let written = write_source_symbol(&[4, 5, 6], &mut symbol).expect("source symbol");
        assert_eq!(source_symbol_payload(&symbol[..written]).expect("payload"), &[4, 5, 6]);
        let mut trailing = [0u8; SOURCE_LENGTH_LEN + 4];
        trailing[..written].copy_from_slice(&symbol[..written]);
        assert_eq!(source_datagram_payload(&trailing), Err(WireError::InvalidSourceDatagramLength));
    }

    #[test]
    fn source_tag_round_trip_rebuilds_the_systematic_metadata() {
        let tag = SourceTag { profile: profile(WireCodec::Gf8), sequence: 64 * 9 + 7 };
        assert_eq!(
            SourceTag::decode(&tag.encode()),
            Ok(WirePacketMeta {
                profile: tag.profile,
                window: 9,
                sequence: u64::from(tag.sequence),
                repair_index: SYSTEMATIC_REPAIR_INDEX,
                block_index: 3,
                systematic: true,
                sliding: false,
            })
        );

        let mut zero_sources = tag.encode();
        zero_sources[5..7].fill(0);
        assert_eq!(SourceTag::decode(&zero_sources), Err(WireError::InvalidSourceCount));
        let mut reserved_bit = tag.encode();
        reserved_bit[0] |= 0x80;
        assert_eq!(
            SourceTag::decode(&reserved_bit),
            Err(WireError::UnsupportedFlags(reserved_bit[0]))
        );
    }

    #[test]
    fn repair_header_round_trip_covers_block_sliding_and_fountain() {
        let block = WirePacketMeta {
            profile: profile(WireCodec::Gf8),
            window: 2,
            sequence: 128 + 62,
            repair_index: 3,
            block_index: 2,
            systematic: false,
            sliding: false,
        };
        let sliding = WirePacketMeta {
            profile: profile(WireCodec::StreamingGf8),
            sequence: 128 + 5,
            block_index: 1,
            sliding: true,
            ..block
        };
        let fountain = WirePacketMeta {
            profile: WireProfile { interleave_depth: 1, ..profile(WireCodec::Fountain) },
            sequence: fountain_symbol_id(191, 3),
            block_index: 0,
            ..block
        };
        for meta in [block, sliding, fountain] {
            let mut frame = encode_repair_header(meta).expect("repair header").to_vec();
            frame.extend_from_slice(&[7, 8, 9]);
            assert_eq!(parse_repair(&frame), Ok(ParsedWirePacket { meta, payload: &[7, 8, 9] }));
            assert_eq!(
                parse_repair(&frame[..REPAIR_HEADER_LEN - 1]),
                Err(WireError::BufferTooShort)
            );
        }
    }
}
