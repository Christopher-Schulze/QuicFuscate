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
/// Most sources that one window can have: GF(2^8) has 255 nonzero elements.
pub const MAX_SOURCE_COUNT: u16 = u8::MAX as u16;
/// Highest total count. It bounds what a receiver remembers per epoch.
pub const MAX_TOTAL_COUNT: u16 = 12_288;

/// In-QUIC source tag, big-endian: coding (u8), epoch (u32), source count
/// (u16), total count (u16), sequence (u32). Coding holds the codec in bits
/// 0-2, zero in bits 3-5 and the repair flag in bit 6.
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

/// The sliding code over GF(2^8). Other values belonged to codes that no longer
/// exist. A peer that announces one still delivers its data, only its repairs are
/// ignored.
const CODEC: u8 = 5;
const CODING_CODEC_MASK: u8 = 0b111;
const CODING_REPAIR: u8 = 1 << 6;

const FLAG_SYSTEMATIC: u8 = 1 << 0;
const FLAG_REPAIR_ACK: u8 = 1 << 1;
/// Repair whose equation ends at `sequence` and covers the window before it.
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

/// Coefficients of repair equation `ordinal` over `row.len()` sources. The wire
/// carries only the ordinal, both ends derive the row from it.
pub(crate) fn write_repair_coefficients(row: &mut [u8], ordinal: u16) {
    let sources = row.len();
    for (position, coefficient) in row.iter_mut().enumerate() {
        let column = sources + usize::from(ordinal);
        *coefficient = if column < 256 {
            // Cauchy matrix: any square part of it can be inverted.
            crate::gf_tables::gf_inv8(position as u8 ^ column as u8)
        } else {
            ((usize::from(ordinal) + 1) * (position + 1) % 255) as u8 + 1
        };
    }
}

/// Shape that all symbols of one sender epoch share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireProfile {
    pub epoch: u32,
    /// Sources per window.
    pub source_count: u16,
    /// Sources and different repair equations per window.
    pub total_count: u16,
}

impl WireProfile {
    pub fn validate(self) -> Result<Self, WireError> {
        if self.source_count == 0 || self.source_count > MAX_SOURCE_COUNT {
            return Err(WireError::InvalidSourceCount);
        }
        if self.total_count <= self.source_count || self.total_count > MAX_TOTAL_COUNT {
            return Err(WireError::InvalidTotalCount);
        }
        Ok(self)
    }
}

/// Identity of one coded symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WirePacketMeta {
    pub profile: WireProfile,
    /// Position of a source, or the newest source that a repair covers.
    pub sequence: u64,
    /// Equation of a repair, `None` for a source.
    pub repair: Option<u16>,
}

impl WirePacketMeta {
    pub fn validate(self) -> Result<Self, WireError> {
        self.profile.validate()?;
        self.window()?;
        let repairs = self.profile.total_count - self.profile.source_count;
        if self.repair.is_some_and(|ordinal| ordinal >= repairs) {
            return Err(WireError::InvalidRepairMetadata);
        }
        Ok(self)
    }

    pub fn is_source(self) -> bool {
        self.repair.is_none()
    }

    /// Aligned window of `sequence`. Receivers expire old state by it.
    pub fn window(self) -> Result<u32, WireError> {
        u32::try_from(self.sequence / u64::from(self.profile.source_count.max(1)))
            .map_err(|_| WireError::SequenceOutsideWindow)
    }

    /// Oldest source that a repair covers.
    pub fn cover_start(self) -> u64 {
        (self.sequence + 1).saturating_sub(u64::from(self.profile.source_count))
    }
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
        let (profile, sequence, is_repair) = decode_tag(bytes)?;
        if is_repair {
            return Err(WireError::UnsupportedFlags(bytes[0]));
        }
        WirePacketMeta { profile, sequence: u64::from(sequence), repair: None }.validate()
    }
}

fn encode_tag(profile: WireProfile, sequence: u32, is_repair: bool) -> [u8; SOURCE_TAG_LEN] {
    let mut tag = [0u8; SOURCE_TAG_LEN];
    tag[0] = CODEC | if is_repair { CODING_REPAIR } else { 0 };
    tag[1..5].copy_from_slice(&profile.epoch.to_be_bytes());
    tag[5..7].copy_from_slice(&profile.source_count.to_be_bytes());
    tag[7..9].copy_from_slice(&profile.total_count.to_be_bytes());
    tag[9..].copy_from_slice(&sequence.to_be_bytes());
    tag
}

fn decode_tag(bytes: &[u8; SOURCE_TAG_LEN]) -> Result<(WireProfile, u32, bool), WireError> {
    let [coding, e0, e1, e2, e3, k0, k1, n0, n1, s0, s1, s2, s3] = *bytes;
    if coding & CODING_CODEC_MASK != CODEC {
        return Err(WireError::UnsupportedCodec(coding & CODING_CODEC_MASK));
    }
    if coding & !(CODING_CODEC_MASK | CODING_REPAIR) != 0 {
        return Err(WireError::UnsupportedFlags(coding));
    }
    let profile = WireProfile {
        epoch: u32::from_be_bytes([e0, e1, e2, e3]),
        source_count: u16::from_be_bytes([k0, k1]),
        total_count: u16::from_be_bytes([n0, n1]),
    }
    .validate()?;
    Ok((profile, u32::from_be_bytes([s0, s1, s2, s3]), coding & CODING_REPAIR != 0))
}

/// Header of an in-QUIC repair symbol; the coded symbol follows it directly.
pub fn encode_repair_header(meta: WirePacketMeta) -> Result<[u8; REPAIR_HEADER_LEN], WireError> {
    let meta = meta.validate()?;
    let ordinal = meta.repair.ok_or(WireError::InvalidRepairMetadata)?;
    let anchor = u32::try_from(meta.sequence).map_err(|_| WireError::SequenceOutsideWindow)?;
    let mut header = [0u8; REPAIR_HEADER_LEN];
    header[..SOURCE_TAG_LEN].copy_from_slice(&encode_tag(meta.profile, anchor, true));
    header[SOURCE_TAG_LEN..].copy_from_slice(&ordinal.to_be_bytes());
    Ok(header)
}

pub fn parse_repair(frame: &[u8]) -> Result<ParsedWirePacket<'_>, WireError> {
    let (header, payload) =
        frame.split_first_chunk::<REPAIR_HEADER_LEN>().ok_or(WireError::BufferTooShort)?;
    let (tag, ordinal) =
        header.split_first_chunk::<SOURCE_TAG_LEN>().ok_or(WireError::BufferTooShort)?;
    let (profile, anchor, is_repair) = decode_tag(tag)?;
    if !is_repair {
        return Err(WireError::UnsupportedFlags(tag[0]));
    }
    let meta = WirePacketMeta {
        profile,
        sequence: u64::from(anchor),
        repair: Some(u16::from_be_bytes([ordinal[0], ordinal[1]])),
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
    InvalidRepairMetadata,
    InvalidSourceSymbolLength,
    InvalidSourceDatagramLength,
    SequenceOutsideWindow,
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
    let window = meta.validate()?.window()?;
    let payload_len = u16::try_from(payload.len()).map_err(|_| WireError::PayloadTooLarge)?;
    let wire_len =
        SYMBOL_HEADER_LEN.checked_add(payload.len()).ok_or(WireError::PayloadTooLarge)?;
    if output.len() < wire_len {
        return Err(WireError::BufferTooShort);
    }
    output[..SYMBOL_HEADER_LEN].fill(0);
    output[0] = VERSION;
    output[1] = if meta.is_source() { FLAG_SYSTEMATIC } else { FLAG_SLIDING };
    output[2] = CODEC;
    output[3] = 1;
    output[6..10].copy_from_slice(&meta.profile.epoch.to_be_bytes());
    output[10..14].copy_from_slice(&window.to_be_bytes());
    output[14..22].copy_from_slice(&meta.sequence.to_be_bytes());
    output[22..24].copy_from_slice(&meta.profile.source_count.to_be_bytes());
    output[24..26].copy_from_slice(&meta.profile.total_count.to_be_bytes());
    output[26..28].copy_from_slice(&meta.repair.unwrap_or(SYSTEMATIC_REPAIR_INDEX).to_be_bytes());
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
    if datagram[1] & FLAG_REPAIR_ACK != 0 {
        return Err(WireError::RepairAckFrame);
    }
    if datagram[2] != CODEC {
        return Err(WireError::UnsupportedCodec(datagram[2]));
    }
    if datagram[3..6] != [1, 0, 0] {
        return Err(WireError::UnsupportedFlags(datagram[3]));
    }
    let payload_len = u16::from_be_bytes([datagram[28], datagram[29]]) as usize;
    if datagram.len() != SYMBOL_HEADER_LEN + payload_len {
        return Err(WireError::LengthMismatch);
    }
    let ordinal = u16::from_be_bytes([datagram[26], datagram[27]]);
    let repair = match datagram[1] {
        FLAG_SYSTEMATIC if ordinal == SYSTEMATIC_REPAIR_INDEX => None,
        FLAG_SLIDING => Some(ordinal),
        _ => return Err(WireError::InvalidRepairMetadata),
    };
    let meta = WirePacketMeta {
        profile: WireProfile {
            epoch: u32::from_be_bytes(
                datagram[6..10].try_into().map_err(|_| WireError::BufferTooShort)?,
            ),
            source_count: u16::from_be_bytes([datagram[22], datagram[23]]),
            total_count: u16::from_be_bytes([datagram[24], datagram[25]]),
        },
        sequence: u64::from_be_bytes(
            datagram[14..22].try_into().map_err(|_| WireError::BufferTooShort)?,
        ),
        repair,
    }
    .validate()?;
    if datagram[10..14] != meta.window()?.to_be_bytes() {
        return Err(WireError::SequenceOutsideWindow);
    }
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

    const PROFILE: WireProfile = WireProfile { epoch: 7, source_count: 32, total_count: 71 };

    fn source(sequence: u64) -> WirePacketMeta {
        WirePacketMeta { profile: PROFILE, sequence, repair: None }
    }

    fn repair(sequence: u64, ordinal: u16) -> WirePacketMeta {
        WirePacketMeta { repair: Some(ordinal), ..source(sequence) }
    }

    #[test]
    fn framed_symbols_round_trip_and_reject_every_foreign_value() {
        for meta in [source(77), repair(77, 0), repair(5, 38)] {
            let mut output = [0u8; HEADER_LEN + 3];
            let written = write_packet(meta, &[1, 2, 3], &mut output).expect("wire packet");
            let parsed = parse_packet(&output[..written]).expect("parse packet");
            assert_eq!((parsed.meta, parsed.payload), (meta, &[1u8, 2, 3][..]));

            // Magic, version, flags, codec, depth, lane, padding, window and length.
            for index in [0, 1, 2, 3, 4, 5, 6, 7, 15, 31] {
                let mut changed = output;
                changed[index] ^= 0x08;
                assert!(parse_packet(&changed).is_err(), "byte {index} of {meta:?}");
            }
            assert_eq!(parse_packet(&output[..written - 1]), Err(WireError::LengthMismatch));
            assert_eq!(parse_packet(&output[..HEADER_LEN - 1]), Err(WireError::BufferTooShort));
        }
    }

    #[test]
    fn shapes_outside_the_field_are_rejected() {
        let valid = repair(40, 38);
        assert_eq!(valid.validate(), Ok(valid));
        let shape = |source_count, total_count| {
            WireProfile { epoch: 1, source_count, total_count }.validate().map(|_| ())
        };
        assert_eq!(shape(0, 10), Err(WireError::InvalidSourceCount));
        assert_eq!(shape(256, 300), Err(WireError::InvalidSourceCount));
        assert_eq!(shape(32, 32), Err(WireError::InvalidTotalCount));
        assert_eq!(shape(32, MAX_TOTAL_COUNT + 1), Err(WireError::InvalidTotalCount));
        assert_eq!(shape(255, MAX_TOTAL_COUNT), Ok(()));
        assert_eq!(repair(40, 39).validate(), Err(WireError::InvalidRepairMetadata));
        assert_eq!(source(u64::MAX).validate(), Err(WireError::SequenceOutsideWindow));
        assert_eq!(encode_repair_header(source(1)), Err(WireError::InvalidRepairMetadata));
    }

    #[test]
    fn a_repair_covers_one_window_up_to_its_anchor() {
        assert_eq!(repair(5, 0).cover_start(), 0);
        assert_eq!(repair(31, 0).cover_start(), 0);
        assert_eq!(repair(40, 0).cover_start(), 9);
    }

    #[test]
    fn every_equation_has_only_nonzero_coefficients() {
        for (sources, ordinals) in [(32, 0..39), (255, 0..300)] {
            for ordinal in ordinals {
                let mut row = vec![0; sources];
                write_repair_coefficients(&mut row, ordinal);
                assert!(row.iter().all(|&coefficient| coefficient != 0), "{sources} {ordinal}");
            }
        }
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
        let mut coded = [0u8; HEADER_LEN + 3];
        let coded_len = write_packet(source(3), &[1, 2, 3], &mut coded).expect("coded packet");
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
    fn in_quic_headers_round_trip_and_reject_every_foreign_value() {
        let tag = SourceTag { profile: PROFILE, sequence: 32 * 9 + 7 }.encode();
        assert_eq!(SourceTag::decode(&tag), Ok(source(32 * 9 + 7)));
        for (index, value, error) in [
            (0, 2, WireError::UnsupportedCodec(2)),
            (0, tag[0] | 0x80, WireError::UnsupportedFlags(tag[0] | 0x80)),
            (0, tag[0] | 0x08, WireError::UnsupportedFlags(tag[0] | 0x08)),
            (0, tag[0] | CODING_REPAIR, WireError::UnsupportedFlags(tag[0] | CODING_REPAIR)),
            (6, 0, WireError::InvalidSourceCount),
        ] {
            let mut changed = tag;
            changed[index] = value;
            assert_eq!(SourceTag::decode(&changed), Err(error));
        }

        let mut frame = encode_repair_header(repair(133, 3)).expect("repair header").to_vec();
        frame.extend_from_slice(&[7, 8, 9]);
        let parsed = ParsedWirePacket { meta: repair(133, 3), payload: &[7, 8, 9] };
        assert_eq!(parse_repair(&frame), Ok(parsed));
        assert_eq!(parse_repair(&frame[..REPAIR_HEADER_LEN - 1]), Err(WireError::BufferTooShort));
        frame[0] &= !CODING_REPAIR;
        assert_eq!(parse_repair(&frame), Err(WireError::UnsupportedFlags(frame[0])));
    }
}
