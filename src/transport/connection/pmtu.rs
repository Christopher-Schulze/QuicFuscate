use super::*;

/// Upper bound for peer-advertised MAX_DATA to prevent resource exhaustion (1 GiB).
/// A malicious peer sending MAX_DATA(u64::MAX) would effectively disable flow control.
pub(super) const MAX_PEER_MAX_DATA: u64 = 1_073_741_824;

pub(super) fn trace_send_packet(
    is_server: bool,
    pkt_ty: PacketType,
    space_idx: usize,
    pn: u64,
    pn_len: usize,
    header_len: usize,
    total_len: usize,
) {
    log::trace!(
        "[send] role={} ty={:?} space={} pn={} pn_len={} hdr_len={} total={}",
        if is_server { "server" } else { "client" },
        pkt_ty,
        space_idx,
        pn,
        pn_len,
        header_len,
        total_len
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathValidationOrigin {
    LocalMigration,
    PeerPath,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FecCallbackFeedback {
    pub(crate) sent_packets: u64,
    pub(crate) acked_packets: u64,
    pub(crate) lost_packets: u64,
}

#[derive(Debug, Clone)]
pub(super) struct PendingPathFrame {
    pub(super) local_addr: SocketAddr,
    pub(super) peer_addr: SocketAddr,
    pub(super) frame: Frame<'static>,
}

#[derive(Debug, Clone)]
pub(super) struct PendingPathValidation {
    pub(super) path_id: u64,
    pub(super) old_local_addr: SocketAddr,
    pub(super) old_peer_addr: SocketAddr,
    pub(super) local_addr: SocketAddr,
    pub(super) peer_addr: SocketAddr,
    pub(super) challenge: [u8; 8],
    pub(super) issued_at: Instant,
    pub(super) received_bytes: usize,
    pub(super) sent_bytes: usize,
    pub(super) origin: PathValidationOrigin,
}

#[derive(Debug)]
pub(super) struct StreamTransmission {
    pub(super) stream_id: u64,
    pub(super) offset: u64,
    pub(super) data: Arc<[u8]>,
    pub(super) fin: bool,
    pub(super) early_data: bool,
    pub(super) queued: bool,
    pub(super) active_packet: Option<u64>,
    pub(super) lost_packets: VecDeque<u64>,
}

impl PendingPathValidation {
    pub(super) fn matches_path(&self, local_addr: SocketAddr, peer_addr: SocketAddr) -> bool {
        self.local_addr == local_addr && self.peer_addr == peer_addr
    }
}
