//! Format of FEC data inside QUIC packets.
//!
//! A protected packet carries a source tag in a private frame and is otherwise a
//! normal QUIC packet. Repairs and reports travel in a second private frame. All of
//! it is encrypted and authenticated with the packet.

use std::fmt;

/// Length of the packet in front of every coded symbol. Packets differ in length,
/// and the symbol of a repair is as long as its longest source.
pub const SOURCE_LENGTH_LEN: usize = 2;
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
/// and the source length. The connection ID is not coded, so it cancels out.
pub const REPAIR_PACKET_GROWTH: usize = 1 + 4 + 16 + 2 + 2 + REPAIR_HEADER_LEN + SOURCE_LENGTH_LEN;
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

/// Recovery report, big-endian: [`REPORT`] (u8), epoch (u32), then one entry of
/// sequence (u32) and packet length (u16) per recovered source.
const REPORT: u8 = 6;
const REPORT_HEADER_LEN: usize = 1 + 4;
const REPORT_ENTRY_LEN: usize = 4 + 2;
/// Most entries of one report. It fits into every packet.
pub const MAX_REPORT_ENTRIES: usize = 64;
pub const MAX_REPORT_LEN: usize = REPORT_HEADER_LEN + MAX_REPORT_ENTRIES * REPORT_ENTRY_LEN;

/// One source that the receiver recovered. The sender counts it as lost, because
/// recovery would otherwise hide real loss from congestion control.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveredSource {
    pub sequence: u32,
    pub packet_len: u16,
}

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

pub fn parse_repair(frame: &[u8]) -> Result<ParsedRepair<'_>, WireError> {
    let (header, symbol) =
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
    Ok(ParsedRepair { meta, symbol })
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedRepair<'a> {
    pub meta: WirePacketMeta,
    pub symbol: &'a [u8],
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
    UnsupportedFlags(u8),
    UnsupportedCodec(u8),
    ZeroModeMustRemainRaw,
    InvalidSourceCount,
    InvalidTotalCount,
    InvalidRepairMetadata,
    InvalidSourceSymbolLength,
    SequenceOutsideWindow,
    EpochProfileMismatch,
    ResourceExhausted,
}

impl fmt::Display for WireError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "invalid FEC data: {self:?}")
    }
}

impl std::error::Error for WireError {}

pub fn is_report(frame: &[u8]) -> bool {
    frame.first() == Some(&REPORT)
}

/// Write a report of 1 to [`MAX_REPORT_ENTRIES`] sources and return its length.
pub fn write_report(
    epoch: u32,
    entries: &[RecoveredSource],
    output: &mut [u8],
) -> Result<usize, WireError> {
    if entries.is_empty() || entries.len() > MAX_REPORT_ENTRIES {
        return Err(WireError::InvalidSourceCount);
    }
    let len = REPORT_HEADER_LEN + entries.len() * REPORT_ENTRY_LEN;
    let report = output.get_mut(..len).ok_or(WireError::BufferTooShort)?;
    report[0] = REPORT;
    report[1..REPORT_HEADER_LEN].copy_from_slice(&epoch.to_be_bytes());
    let (slots, _) = report[REPORT_HEADER_LEN..].as_chunks_mut::<REPORT_ENTRY_LEN>();
    for (slot, entry) in slots.iter_mut().zip(entries) {
        slot[..4].copy_from_slice(&entry.sequence.to_be_bytes());
        slot[4..].copy_from_slice(&entry.packet_len.to_be_bytes());
    }
    Ok(len)
}

/// Epoch and entries of a report.
pub fn parse_report(
    frame: &[u8],
) -> Result<(u32, impl ExactSizeIterator<Item = RecoveredSource> + '_), WireError> {
    let ([kind, e0, e1, e2, e3], entries) =
        frame.split_first_chunk::<REPORT_HEADER_LEN>().ok_or(WireError::BufferTooShort)?;
    if *kind != REPORT {
        return Err(WireError::UnsupportedCodec(*kind));
    }
    let (entries, rest) = entries.as_chunks::<REPORT_ENTRY_LEN>();
    if !rest.is_empty() || entries.is_empty() || entries.len() > MAX_REPORT_ENTRIES {
        return Err(WireError::InvalidSourceCount);
    }
    let entries = entries.iter().map(|&[s0, s1, s2, s3, l0, l1]| RecoveredSource {
        sequence: u32::from_be_bytes([s0, s1, s2, s3]),
        packet_len: u16::from_be_bytes([l0, l1]),
    });
    Ok((u32::from_be_bytes([*e0, *e1, *e2, *e3]), entries))
}

/// The packet inside a coded symbol. Everything behind it is padding.
pub fn source_symbol_payload(symbol: &[u8]) -> Result<&[u8], WireError> {
    let (len, rest) = symbol.split_first_chunk().ok_or(WireError::InvalidSourceSymbolLength)?;
    rest.get(..usize::from(u16::from_be_bytes(*len)))
        .filter(|packet| !packet.is_empty())
        .ok_or(WireError::InvalidSourceSymbolLength)
}

/// Where the QUIC packet is inside a datagram.
///
/// Releases up to 0.6.1 put packets of the modes `off` and `performance` into a
/// clear FEC envelope while they saw loss. Its source packets are complete QUIC
/// packets. `None` means that the envelope holds nothing for QUIC: a repair for a
/// code that no longer exists, or a report.
pub fn strip_old_envelope(datagram: &[u8]) -> Option<std::ops::Range<usize>> {
    const HEADER_LEN: usize = 32;
    const SOURCE: u8 = 1;
    let Some([0xF1, 0xEC, 1, flags, .., l0, l1]) = datagram.first_chunk::<HEADER_LEN>() else {
        return if datagram.starts_with(&[0xF1, 0xEC]) { None } else { Some(0..datagram.len()) };
    };
    // The length in the header covers the packet and one more length in front of it.
    let end = HEADER_LEN + usize::from(u16::from_be_bytes([*l0, *l1]));
    let start = HEADER_LEN + SOURCE_LENGTH_LEN;
    (*flags == SOURCE && end == datagram.len() && start < end).then_some(start..end)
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
    fn reports_round_trip_and_reject_every_other_shape() {
        let entries = [
            RecoveredSource { sequence: 42, packet_len: 1200 },
            RecoveredSource { sequence: u32::MAX, packet_len: 0 },
        ];
        let mut output = [0u8; 64];
        let len = write_report(9, &entries, &mut output).expect("report");
        let frame = &output[..len];
        assert!(is_report(frame) && parse_repair(frame).is_err());
        let (epoch, parsed) = parse_report(frame).expect("parse report");
        assert_eq!((epoch, parsed.collect::<Vec<_>>()), (9, entries.to_vec()));

        for broken in [&frame[..len - 1], &frame[..REPORT_HEADER_LEN], &[][..]] {
            assert!(parse_report(broken).is_err());
        }
        let tag = SourceTag { profile: PROFILE, sequence: 1 }.encode();
        assert!(!is_report(&tag) && parse_report(&tag).is_err());
        assert_eq!(write_report(1, &[], &mut output), Err(WireError::InvalidSourceCount));
        let many = [entries[0]; MAX_REPORT_ENTRIES + 1];
        assert_eq!(write_report(1, &many, &mut [0; 512]), Err(WireError::InvalidSourceCount));
        assert_eq!(write_report(1, &many[1..], &mut [0; 100]), Err(WireError::BufferTooShort));
    }

    #[test]
    fn a_symbol_gives_back_its_packet_without_the_padding() {
        assert_eq!(source_symbol_payload(&[0, 3, 7, 8, 9, 0, 0]), Ok(&[7, 8, 9][..]));
        for broken in [&[][..], &[0], &[0, 0, 7], &[0, 4, 7, 8, 9]] {
            assert_eq!(source_symbol_payload(broken), Err(WireError::InvalidSourceSymbolLength));
        }
    }

    /// Bytes as version 0.6.1 wrote them: codec 2, 4 lanes, window 1, source 77.
    #[test]
    fn packets_in_the_envelope_of_old_releases_still_arrive() {
        let packet = [0x40, 0x11, 0x22, 0x33];
        let mut old = vec![0xF1, 0xEC, 1, 1, 2, 4, 1, 0, 0, 0, 0, 7, 0, 0, 0, 1];
        old.extend_from_slice(&77u64.to_be_bytes());
        old.extend_from_slice(&[0, 64, 0, 80, 0xFF, 0xFF, 0, 6, 0, 4]);
        old.extend_from_slice(&packet);
        assert_eq!(strip_old_envelope(&old).map(|range| &old[range]), Some(&packet[..]));
        assert_eq!(strip_old_envelope(&packet), Some(0..4), "a normal packet is not touched");

        let mut repair = old.clone();
        repair[3] = 0;
        let mut report = old.clone();
        report[3] = 2;
        for nothing in [&repair[..], &report, &old[..old.len() - 1], &old[..34], &old[..2]] {
            assert_eq!(strip_old_envelope(nothing), None);
        }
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
        let parsed = ParsedRepair { meta: repair(133, 3), symbol: &[7, 8, 9] };
        assert_eq!(parse_repair(&frame), Ok(parsed));
        assert_eq!(parse_repair(&frame[..REPAIR_HEADER_LEN - 1]), Err(WireError::BufferTooShort));
        frame[0] &= !CODING_REPAIR;
        assert_eq!(parse_repair(&frame), Err(WireError::UnsupportedFlags(frame[0])));
    }
}
