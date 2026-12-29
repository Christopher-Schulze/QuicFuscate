//! Compatibility projection for the FEC wire framing and receiver.

#[cfg(test)]
pub(crate) use qf_fec::receiver::codec_for_mode;
pub use qf_fec::receiver::{WireDelivery, WireFecReceiver};
pub use qf_fec::wire::{
    encode_repair_header, is_framed, is_repair_ack, parse_packet, parse_repair_ack,
    source_symbol_payload, write_packet, write_repair_ack, write_source_symbol, ParsedRepairAck,
    ParsedWirePacket, RepairAckEntry, SourceTag, WireAdmission, WireCodec, WireError,
    WirePacketMeta, WireProfile, WireReceiveReport, HEADER_LEN, MAGIC, MAX_DATAGRAM_OVERHEAD,
    MAX_GF8_BLOCK_SOURCE_COUNT, MAX_REPAIR_ACK_ENTRIES, MAX_SOURCE_COUNT, MAX_TOTAL_COUNT,
    REPAIR_ACK_ENTRY_LEN, REPAIR_PACKET_GROWTH, SOURCE_LENGTH_LEN, SOURCE_PACKET_OVERHEAD,
    SOURCE_TAG_LEN, SYSTEMATIC_REPAIR_INDEX, VERSION,
};
