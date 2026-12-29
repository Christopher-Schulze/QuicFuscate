//! Core owner for the authenticated private packet-protection control exchange.
//!
//! The transport owns packet keys. This module owns only bounded control state and the
//! authenticated message queue that bridges H3/MASQUE events to that transport owner.

use super::*;
use crate::qftls::{
    PrivateNegotiationKind, PrivateNegotiationMachine, PrivateNegotiationMessage,
    PrivateNegotiationRole, PrivateNegotiationState, PrivateProtocolError,
};
use qf_crypto::PacketProtectionMode;
use std::collections::VecDeque;
use std::sync::Arc;

impl QuicFuscateConnection {
    fn private_packet_protection_role(&self) -> crate::qftls::PrivateNegotiationRole {
        if self.conn.is_server() {
            crate::qftls::PrivateNegotiationRole::Server
        } else {
            crate::qftls::PrivateNegotiationRole::Client
        }
    }

    pub(super) fn ensure_private_packet_protection_runtime(
        &mut self,
    ) -> Result<bool, crate::error::ConnectionError> {
        if self.private_packet_protection_runtime.is_some()
            || self.private_packet_protection_mode == PacketProtectionMode::Standard
        {
            return Ok(self.private_packet_protection_runtime.is_some());
        }
        let control_available = if self.conn.is_server() {
            self.peer_private_packet_protection_control_available()
        } else {
            self.local_private_packet_protection_control_available()
        };
        if !self.conn.tls_handshake_complete() {
            return Ok(false);
        }
        // A required policy without a selected family is a local contract
        // violation: fail closed immediately instead of idling until the
        // pending-prerequisite deadline fires.
        if self.private_packet_protection_mode == PacketProtectionMode::AdvancedRequired
            && self.private_packet_protection_family.is_none()
        {
            return Err(crate::error::ConnectionError::CryptoError(
                "advanced-required private packet protection has no selected family".to_string(),
            ));
        }
        if self.authenticated_qkey_transcript_hash.is_none() || !control_available {
            return Ok(false);
        }
        let Some(family) = self.private_packet_protection_family else {
            return Ok(false);
        };
        let Some((original_dcid, current_dcid)) =
            self.conn.private_protocol_canonical_connection_ids()
        else {
            return Ok(false);
        };
        let generation_value = if self.conn.is_server() {
            self.masque_peer_generation().or(self.client_connection_generation)
        } else {
            self.client_connection_generation
        };
        let generation = u32::try_from(generation_value.unwrap_or(0))
            .map_err(|_| crate::error::ConnectionError::InvalidState)?;
        if generation == 0 {
            return Ok(false);
        }
        let qkey_hash = self
            .authenticated_qkey_transcript_hash
            .ok_or(crate::error::ConnectionError::InvalidState)?;
        let role = self.private_packet_protection_role();
        let mut context = Vec::with_capacity(128);
        context.extend_from_slice(crate::qftls::PRIVATE_EXPORTER_CONTEXT_DOMAIN);
        context.extend_from_slice(&generation.to_be_bytes());
        context.extend_from_slice(&self.conn.config_version().to_be_bytes());
        context.extend_from_slice(&qkey_hash);
        context.push(2);
        context.extend_from_slice(b"h3");
        context.push(u8::try_from(original_dcid.len()).unwrap_or(0));
        context.extend_from_slice(&original_dcid);
        context.push(u8::try_from(current_dcid.len()).unwrap_or(0));
        context.extend_from_slice(&current_dcid);
        let exporter_root = self.conn.export_keying_material(
            crate::qftls::PRIVATE_EXPORTER_LABEL,
            &context,
            crate::qftls::PRIVATE_HASH_LEN,
        )?;
        let mut nonce = [0u8; crate::qftls::PRIVATE_NONCE_LEN];
        crate::rng::fill_secure(&mut nonce).map_err(|_| {
            crate::error::ConnectionError::CryptoError(
                "private packet-protection nonce entropy unavailable".to_string(),
            )
        })?;
        let machine = crate::qftls::PrivateNegotiationMachine::new(
            self.private_packet_protection_mode,
            role,
            Some(family),
            generation,
            self.conn.config_version(),
            b"h3".to_vec(),
            original_dcid,
            current_dcid,
            qkey_hash,
            nonce,
        )
        .map_err(|error| crate::error::ConnectionError::CryptoError(error.to_string()))?
        .with_shape(self.private_protocol_shape);
        let mut runtime = PrivatePacketProtectionRuntime::new(
            self.private_packet_protection_mode,
            role,
            machine,
            self.protocol_clock().now(),
        );
        runtime
            .machine_mut()
            .install_exporter_root(exporter_root.as_slice())
            .map_err(|error| crate::error::ConnectionError::CryptoError(error.to_string()))?;
        runtime
            .machine_mut()
            .mark_authenticated()
            .map_err(|error| crate::error::ConnectionError::CryptoError(error.to_string()))?;
        if role == crate::qftls::PrivateNegotiationRole::Client {
            runtime.start_client_proposal();
        }
        self.private_packet_protection_runtime = Some(Arc::new(std::sync::Mutex::new(runtime)));
        let callback_runtime = self
            .private_packet_protection_runtime
            .as_ref()
            .cloned()
            .ok_or(crate::error::ConnectionError::InvalidState)?;
        self.set_private_packet_protection_cb(Arc::new(std::sync::Mutex::new(Box::new(
            move |payload: &[u8]| {
                let mut runtime =
                    callback_runtime.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                runtime.receive(payload);
            },
        ))));
        Ok(true)
    }

    /// Commit the authenticated QKey transcript binding and immediately drive the private
    /// packet-protection control plane after the server's authenticated assignment has been
    /// accepted. Shared by every client assignment path so they cannot drift apart.
    pub fn finalize_authenticated_assignment(
        &mut self,
    ) -> Result<(), crate::error::ConnectionError> {
        self.mark_qkey_authenticated_from_token();
        self.private_packet_protection_control_tick()
    }

    /// Drive the authenticated private packet-protection negotiation forward: lazily create the
    /// runtime once TLS, QKey binding, and the control flow are present, emit any pending
    /// authenticated control capsules, and apply a scheduled owner switch at its packet-number
    /// boundary. Safe to call repeatedly; a no-op while prerequisites are missing.
    ///
    /// An error of an advanced-required connection that no retry can cure is also
    /// kept in [`Self::private_protection_failure`]; its owner must end the connection.
    pub fn private_packet_protection_control_tick(
        &mut self,
    ) -> Result<(), crate::error::ConnectionError> {
        if let Err(error) = self.ensure_private_packet_protection_runtime() {
            return Err(self.fail_required_private_protection(error));
        }
        let Some(runtime) = self.private_packet_protection_runtime.as_ref().cloned() else {
            return self.require_private_pending_within_deadline();
        };
        let boundary = self.conn.next_application_send_packet_number()?.saturating_add(1);
        let now = self.protocol_clock().now();
        let mut activation_pending = false;
        let mut messages = Vec::new();
        {
            let mut runtime = runtime.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(error) = runtime.take_error() {
                if !private_protocol_error_is_fallback(&error)
                    || runtime.mode() == PacketProtectionMode::AdvancedRequired
                {
                    return Err(self.fail_required_private_protection(
                        crate::error::ConnectionError::CryptoError(error.to_string()),
                    ));
                }
            }
            if runtime.negotiation_expired(now) {
                if runtime.mode() == PacketProtectionMode::AdvancedRequired {
                    runtime.machine_mut().force_terminal();
                    return Err(self.fail_required_private_protection(
                        crate::error::ConnectionError::CryptoError(
                            PrivateProtocolError::NegotiationTimeout.to_string(),
                        ),
                    ));
                }
                runtime.machine_mut().force_standard_fallback();
            }
            runtime.ensure_local_confirmation(boundary);
            while let Some(payload) = runtime.take_outbound() {
                messages.push(payload);
            }
            if runtime.machine().state() == PrivateNegotiationState::SwitchScheduled
                && !runtime.owner_activation_attempted()
            {
                activation_pending = true;
            }
        }
        for (index, payload) in messages.iter().enumerate() {
            let result = if self.conn.is_server() {
                self.send_peer_private_packet_protection_capsule(payload)
            } else {
                self.send_private_packet_protection_capsule(payload)
            };
            if let Err(error) = result {
                let mut runtime = runtime.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                for pending in messages[index..].iter().rev() {
                    runtime.requeue_front(pending.clone());
                }
                return Err(error);
            }
        }
        if activation_pending {
            let mut runtime = runtime.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Err(error) = runtime.machine_mut().activate() {
                return Err(self.fail_required_private_protection(
                    crate::error::ConnectionError::CryptoError(error.to_string()),
                ));
            }
            if let Err(error) = self.conn.activate_private_packet_protection(runtime.machine(), 1) {
                runtime.machine_mut().terminate();
                return Err(self.fail_required_private_protection(error));
            }
            runtime.mark_owner_activation_attempted();
        }
        Ok(())
    }

    /// Bound the pre-runtime wait of an advanced-required connection. Once the
    /// TLS handshake completes, the same negotiation deadline that bounds an
    /// active exchange also bounds the wait for the QKey transcript binding and
    /// the authenticated MASQUE control flow; an unsupported or silent peer
    /// must fail closed instead of idling on standard protection forever. Auto
    /// keeps its standard-fallback semantics and is intentionally unbounded.
    fn require_private_pending_within_deadline(
        &mut self,
    ) -> Result<(), crate::error::ConnectionError> {
        if self.private_packet_protection_mode != PacketProtectionMode::AdvancedRequired
            || !self.conn.tls_handshake_complete()
        {
            return Ok(());
        }
        let now = self.protocol_clock().now();
        let pending_since = *self.private_required_pending_since.get_or_insert(now);
        if now.saturating_duration_since(pending_since) >= PRIVATE_NEGOTIATION_DEADLINE {
            return Err(self.fail_required_private_protection(
                crate::error::ConnectionError::CryptoError(
                    PrivateProtocolError::NegotiationTimeout.to_string(),
                ),
            ));
        }
        Ok(())
    }

    /// Keep the first terminal error of an advanced-required connection. `auto`
    /// falls back to standard protection and has no terminal errors.
    fn fail_required_private_protection(
        &mut self,
        error: crate::error::ConnectionError,
    ) -> crate::error::ConnectionError {
        if self.private_packet_protection_mode == PacketProtectionMode::AdvancedRequired {
            self.private_protection_failure.get_or_insert_with(|| error.to_string());
        }
        error
    }

    /// Why this advanced-required connection can never carry payload. Its owner
    /// must end the connection and report the reason.
    pub fn private_protection_failure(&self) -> Option<&str> {
        self.private_protection_failure.as_deref()
    }

    /// True while an `advanced-required` policy still waits for its negotiated
    /// private owner. Application payload (MASQUE DATAGRAM data, TUN packets)
    /// must not leave on standard packet protection during this window —
    /// callers treat the result as backpressure and retry. Handshake,
    /// MASQUE setup, and control capsules stay on the standard path by design;
    /// the gate opens permanently once the private owner is installed.
    pub fn private_required_payload_gate_closed(&self) -> bool {
        if self.private_packet_protection_mode != PacketProtectionMode::AdvancedRequired {
            return false;
        }
        let Some(runtime) = self.private_packet_protection_runtime.as_ref() else {
            return true;
        };
        let runtime = runtime.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        !runtime.owner_activation_attempted()
    }

    /// Low-cardinality telemetry latch (TODO-885): returns `true` exactly once
    /// per connection when the negotiated private owner has become the effective
    /// 1-RTT packet AEAD. Exposes only the activation fact - never keys,
    /// transcripts, family internals, or peer-identifying values.
    pub(crate) fn take_private_upgrade_activated(&mut self) -> bool {
        if self.private_upgrade_observed {
            return false;
        }
        let Some(runtime) = self.private_packet_protection_runtime.as_ref() else {
            return false;
        };
        let active = {
            let runtime = runtime.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            runtime.machine().state() == PrivateNegotiationState::AdvancedActive
                && runtime.owner_activation_attempted()
        };
        if active {
            self.private_upgrade_observed = true;
        }
        active
    }
}

const MAX_OUTBOUND_MESSAGES: usize = 4;

/// Authenticated private negotiation must reach an active private owner within this window.
/// The exchange completes in a few round-trips; a silent or stalled peer must not park the
/// state machine forever. `auto` falls back to standards-only protection, `advanced-required`
/// fails closed.
const PRIVATE_NEGOTIATION_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

pub(crate) struct PrivatePacketProtectionRuntime {
    mode: PacketProtectionMode,
    role: PrivateNegotiationRole,
    machine: PrivateNegotiationMachine,
    outbound: VecDeque<Vec<u8>>,
    last_error: Option<PrivateProtocolError>,
    owner_activation_attempted: bool,
    local_confirmation_queued: bool,
    created_at: std::time::Instant,
}

impl PrivatePacketProtectionRuntime {
    pub(crate) fn new(
        mode: PacketProtectionMode,
        role: PrivateNegotiationRole,
        machine: PrivateNegotiationMachine,
        created_at: std::time::Instant,
    ) -> Self {
        Self {
            mode,
            role,
            machine,
            outbound: VecDeque::with_capacity(MAX_OUTBOUND_MESSAGES),
            last_error: None,
            owner_activation_attempted: false,
            local_confirmation_queued: false,
            created_at,
        }
    }

    /// True while the negotiation is still pending past its deadline. Terminal and active
    /// states never expire.
    pub(crate) fn negotiation_expired(&self, now: std::time::Instant) -> bool {
        if self.mode == PacketProtectionMode::Standard {
            return false;
        }
        match self.machine.state() {
            PrivateNegotiationState::AdvancedActive
            | PrivateNegotiationState::AdvancedUpdating
            | PrivateNegotiationState::StandardFallback
            | PrivateNegotiationState::Terminal => false,
            _ => now.duration_since(self.created_at) >= PRIVATE_NEGOTIATION_DEADLINE,
        }
    }

    pub(crate) fn machine(&self) -> &PrivateNegotiationMachine {
        &self.machine
    }

    pub(crate) fn machine_mut(&mut self) -> &mut PrivateNegotiationMachine {
        &mut self.machine
    }

    pub(crate) fn mode(&self) -> PacketProtectionMode {
        self.mode
    }

    pub(crate) fn owner_activation_attempted(&self) -> bool {
        self.owner_activation_attempted
    }

    pub(crate) fn mark_owner_activation_attempted(&mut self) {
        self.owner_activation_attempted = true;
    }

    /// Emergency standards-only rollback (TODO-885): an operator policy flip to
    /// `standard` retires a still-pending negotiation - the deadline can no
    /// longer fire, queued control capsules are dropped, and a latched
    /// negotiation error cannot surface after the rollback. Callers must only
    /// invoke this before owner activation; an installed private owner requires
    /// a fresh connection by design.
    pub(crate) fn rollback_to_standard(&mut self) {
        self.mode = PacketProtectionMode::Standard;
        self.machine.force_standard_fallback();
        self.outbound.clear();
        self.last_error = None;
    }

    pub(crate) fn take_error(&mut self) -> Option<PrivateProtocolError> {
        self.last_error.take()
    }

    pub(crate) fn take_outbound(&mut self) -> Option<Vec<u8>> {
        self.outbound.pop_front()
    }

    pub(crate) fn requeue_front(&mut self, payload: Vec<u8>) {
        if self.outbound.len() < MAX_OUTBOUND_MESSAGES {
            self.outbound.push_front(payload);
        } else {
            self.last_error = Some(PrivateProtocolError::PayloadTooLarge);
        }
    }

    pub(crate) fn start_client_proposal(&mut self) {
        if self.role != PrivateNegotiationRole::Client
            || self.machine.state() != PrivateNegotiationState::StandardAuthenticated
        {
            return;
        }
        match self.machine.build_proposal() {
            Ok(proposal) => {
                if let Err(error) = self.queue_message(&proposal) {
                    self.last_error = Some(error);
                }
            }
            Err(error) if !private_protocol_error_is_fallback(&error) => {
                self.last_error = Some(error);
            }
            Err(_) => {}
        }
    }

    pub(crate) fn ensure_local_confirmation(&mut self, boundary: u64) {
        if self.local_confirmation_queued
            || self.machine.state() != PrivateNegotiationState::SelectionConfirmed
        {
            return;
        }
        match self.machine.build_confirmation(boundary) {
            Ok(confirmation) => match self.queue_message(&confirmation) {
                Ok(()) => self.local_confirmation_queued = true,
                Err(error) => self.last_error = Some(error),
            },
            Err(error) => self.last_error = Some(error),
        }
    }

    pub(crate) fn queue_message(
        &mut self,
        message: &PrivateNegotiationMessage,
    ) -> Result<(), PrivateProtocolError> {
        if self.outbound.len() >= MAX_OUTBOUND_MESSAGES {
            return Err(PrivateProtocolError::PayloadTooLarge);
        }
        let encoded = self.machine.encode_message(message)?;
        self.outbound.push_back(encoded);
        Ok(())
    }

    /// Process one authenticated control payload. Boundary-bearing confirmations are completed by
    /// the Core owner after the callback returns, because only Core can read the transport PN.
    pub(crate) fn receive(&mut self, payload: &[u8]) {
        let result = (|| {
            let message =
                PrivateNegotiationMessage::decode_with_shape(payload, self.machine.shape())?;
            match (self.role, message.kind) {
                (PrivateNegotiationRole::Server, PrivateNegotiationKind::Proposal) => {
                    self.machine.receive_proposal(&message)?;
                    let selection = self.machine.build_selection()?;
                    self.queue_message(&selection)?;
                }
                (PrivateNegotiationRole::Client, PrivateNegotiationKind::Selection) => {
                    self.machine.receive_selection(&message)?;
                }
                (_, PrivateNegotiationKind::Confirmation) => {
                    self.machine.receive_confirmation(&message)?;
                }
                _ => return Err(PrivateProtocolError::InvalidState),
            }
            Ok::<(), PrivateProtocolError>(())
        })();
        if let Err(error) = result {
            self.last_error = Some(error);
        }
    }
}

pub(crate) fn private_protocol_error_is_fallback(error: &PrivateProtocolError) -> bool {
    matches!(error, PrivateProtocolError::StandardFallback)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qftls::{PRIVATE_HASH_LEN, PRIVATE_NONCE_LEN};
    use qf_crypto::PrivateAeadFamily;

    fn machine(role: PrivateNegotiationRole) -> PrivateNegotiationMachine {
        PrivateNegotiationMachine::new(
            PacketProtectionMode::Auto,
            role,
            Some(PrivateAeadFamily::Aegis128L),
            7,
            1,
            b"h3".to_vec(),
            vec![1, 2, 3],
            vec![4, 5, 6],
            [0x44; PRIVATE_HASH_LEN],
            if role == PrivateNegotiationRole::Client {
                [0x11; PRIVATE_NONCE_LEN]
            } else {
                [0x22; PRIVATE_NONCE_LEN]
            },
        )
        .expect("machine")
    }

    fn runtime(role: PrivateNegotiationRole) -> PrivatePacketProtectionRuntime {
        let mut machine = machine(role);
        machine.install_exporter_root(&[0x77; PRIVATE_HASH_LEN]).expect("exporter root");
        machine.mark_authenticated().expect("authenticated state");
        PrivatePacketProtectionRuntime::new(
            PacketProtectionMode::Auto,
            role,
            machine,
            std::time::Instant::now(),
        )
    }

    #[test]
    fn runtime_routes_proposal_selection_and_confirmations() {
        let mut client = runtime(PrivateNegotiationRole::Client);
        let mut server = runtime(PrivateNegotiationRole::Server);

        client.start_client_proposal();
        let proposal = client.take_outbound().expect("client proposal");
        server.receive(&proposal);
        assert!(server.take_error().is_none());
        let selection = server.take_outbound().expect("server selection");

        client.receive(&selection);
        assert!(client.take_error().is_none());
        client.ensure_local_confirmation(100);
        server.ensure_local_confirmation(200);
        let client_confirmation = client.take_outbound().expect("client confirmation");
        let server_confirmation = server.take_outbound().expect("server confirmation");

        server.receive(&client_confirmation);
        client.receive(&server_confirmation);
        assert!(server.take_error().is_none());
        assert!(client.take_error().is_none());
        assert_eq!(client.machine().state(), PrivateNegotiationState::SwitchScheduled);
        assert_eq!(server.machine().state(), PrivateNegotiationState::SwitchScheduled);
    }

    #[test]
    fn negotiation_deadline_expires_pending_states_only() {
        let now = std::time::Instant::now();
        let past = now - PRIVATE_NEGOTIATION_DEADLINE - std::time::Duration::from_secs(1);

        // A pending negotiation expires.
        let mut pending = runtime(PrivateNegotiationRole::Client);
        pending.start_client_proposal();
        pending.created_at = past;
        assert!(pending.negotiation_expired(now));

        // A fresh pending runtime has not reached the deadline.
        let fresh = runtime(PrivateNegotiationRole::Client);
        assert!(!fresh.negotiation_expired(now));

        // Standard mode never negotiates and never expires.
        let mut standard_machine = machine(PrivateNegotiationRole::Client);
        standard_machine.install_exporter_root(&[0x77; PRIVATE_HASH_LEN]).expect("exporter root");
        standard_machine.mark_authenticated().expect("authenticated state");
        let standard = PrivatePacketProtectionRuntime::new(
            PacketProtectionMode::Standard,
            PrivateNegotiationRole::Client,
            standard_machine,
            past,
        );
        assert!(!standard.negotiation_expired(now));

        // Terminal and active states never expire.
        pending.machine_mut().force_standard_fallback();
        assert!(!pending.negotiation_expired(now));

        let mut active = runtime(PrivateNegotiationRole::Server);
        active.created_at = past;
        active.machine_mut().force_terminal();
        assert!(!active.negotiation_expired(now));
    }

    #[test]
    fn rollback_to_standard_retires_pending_negotiation() {
        let now = std::time::Instant::now();
        let past = now - PRIVATE_NEGOTIATION_DEADLINE - std::time::Duration::from_secs(1);

        let mut pending = runtime(PrivateNegotiationRole::Client);
        pending.start_client_proposal();
        pending.created_at = past;
        pending.last_error = Some(PrivateProtocolError::NegotiationTimeout);
        assert!(pending.negotiation_expired(now));
        assert!(!pending.outbound.is_empty());

        pending.rollback_to_standard();

        assert!(!pending.negotiation_expired(now));
        assert_eq!(pending.mode(), PacketProtectionMode::Standard);
        assert_eq!(pending.machine().state(), PrivateNegotiationState::StandardFallback);
        assert!(pending.take_outbound().is_none());
        assert!(pending.take_error().is_none());
    }

    #[test]
    fn rollback_to_standard_keeps_active_owner_state() {
        // After owner activation the rollback path must not rewrite the
        // machine: rolling back across activation requires a fresh
        // connection, never a quiet owner swap.
        let mut active = runtime(PrivateNegotiationRole::Client);
        active.mark_owner_activation_attempted();
        active.machine_mut().force_terminal();
        active.rollback_to_standard();
        assert_eq!(active.machine().state(), PrivateNegotiationState::Terminal);
    }
}
