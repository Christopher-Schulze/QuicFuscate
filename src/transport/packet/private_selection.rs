use super::*;

/// Deterministic selection result for the authenticated private 1-RTT payload owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrivatePacketProtectionSelection {
    /// Use the currently committed standard QUIC payload opener/sealer.
    Standard,
    /// Use the negotiated private payload opener/sealer.
    Advanced,
}

/// Select the 1-RTT payload owner from a decoded packet number and a committed boundary.
///
/// Header protection must already have been removed before this function is called. A missing
/// boundary or a disabled direction is always standard, so configuration alone can never switch
/// a packet onto the private owner.
#[inline(always)]
pub(crate) fn select_private_packet_protection(
    packet_number: u64,
    boundary: Option<u64>,
    enabled: bool,
) -> PrivatePacketProtectionSelection {
    if enabled && boundary.is_some_and(|boundary| boundary != 0 && packet_number >= boundary) {
        PrivatePacketProtectionSelection::Advanced
    } else {
        PrivatePacketProtectionSelection::Standard
    }
}

#[inline(always)]
pub(crate) fn select_private_seal<'a>(
    standard: Option<&'a Arc<crate::crypto::PacketAeadSeal>>,
    private: Option<&'a Arc<crate::crypto::PacketAeadSeal>>,
    packet_number: u64,
    boundary: Option<u64>,
) -> Result<&'a dyn tls_aead::AeadSeal, ConnectionError> {
    match select_private_packet_protection(packet_number, boundary, private.is_some()) {
        PrivatePacketProtectionSelection::Standard => standard
            .map(|seal| seal.as_ref() as &dyn tls_aead::AeadSeal)
            .ok_or(ConnectionError::Done),
        PrivatePacketProtectionSelection::Advanced => private
            .map(|seal| seal.as_ref() as &dyn tls_aead::AeadSeal)
            .ok_or(ConnectionError::Done),
    }
}

/// Read keys of one 1-RTT payload cipher (RFC 9001 section 6).
///
/// The key phase bit of a packet selects its key, so every packet costs one
/// decryption at most. The next key waits here until a packet opens with it: a
/// forged packet cannot move the connection to another key.
#[derive(Clone)]
pub(crate) struct ReadKeys {
    pub(crate) current: Arc<crate::crypto::PacketAeadOpen>,
    pub(crate) next: Option<Arc<crate::crypto::PacketAeadOpen>>,
    /// Opens late packets that were sent before the last update.
    previous: Option<Arc<crate::crypto::PacketAeadOpen>>,
    key_phase: bool,
    /// Lowest packet number seen with the current key.
    start: u64,
}

impl ReadKeys {
    pub(crate) fn new(
        current: Arc<crate::crypto::PacketAeadOpen>,
        key_phase: bool,
        start: u64,
    ) -> Self {
        Self { current, next: None, previous: None, key_phase, start }
    }

    #[inline(always)]
    fn select(
        &self,
        packet_number: u64,
        key_phase: bool,
    ) -> Option<&Arc<crate::crypto::PacketAeadOpen>> {
        if key_phase == self.key_phase {
            Some(&self.current)
        } else if packet_number < self.start {
            self.previous.as_ref()
        } else {
            self.next.as_ref()
        }
    }

    /// Follow the peer after a packet opened. Returns whether the key changed.
    pub(crate) fn follow(&mut self, packet_number: u64, key_phase: bool) -> bool {
        if key_phase == self.key_phase || packet_number < self.start {
            return false;
        }
        let Some(next) = self.next.take() else { return false };
        self.previous = Some(std::mem::replace(&mut self.current, next));
        self.key_phase = key_phase;
        self.start = packet_number;
        true
    }

    pub(crate) fn key_phase(&self) -> bool {
        self.key_phase
    }
}

/// The only key that can open this 1-RTT packet.
#[inline(always)]
pub(crate) fn select_open<'a>(
    standard: Option<&'a ReadKeys>,
    private: Option<&'a ReadKeys>,
    private_boundary: Option<u64>,
    packet_number: u64,
    key_phase: bool,
) -> Result<&'a dyn tls_aead::AeadOpen, ConnectionError> {
    let keys = match select_private_packet_protection(
        packet_number,
        private_boundary,
        private.is_some(),
    ) {
        PrivatePacketProtectionSelection::Standard => standard,
        PrivatePacketProtectionSelection::Advanced => private,
    };
    keys.ok_or(ConnectionError::Done)?
        .select(packet_number, key_phase)
        .map(|open| open.as_ref() as &dyn tls_aead::AeadOpen)
        .ok_or_else(|| ConnectionError::CryptoError("no key for this key phase".into()))
}
