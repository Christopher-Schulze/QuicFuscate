use super::sharding::{DownlinkKind, ShardMessage, ShardRouter, COORDINATOR_SHARD_ID};
use super::*;

mod domain;
mod qkey_auth;
#[path = "live_state/runtime_support.rs"]
mod runtime_support;
pub(super) use runtime_support::*;
pub struct LiveServerState {
    pub(crate) clock: crate::time_source::ProtocolClock,
    pub(super) clients: std::collections::HashMap<SocketAddr, QuicFuscateConnection>,
    path_candidates: std::collections::HashMap<SocketAddr, SocketAddr>,
    /// Bounded downlink packets that could not be enqueued because a client's
    /// QUIC DATAGRAM queue was full. Retried before new TUN packets are read.
    pub(super) pending_tun_downlinks: PendingTunDownlinks,
    pub(super) fanout_queue: ClientFanoutQueue,
    /// Wakes the event loop that owns these clients when a background task
    /// queued a packet for one of them. One permit covers a whole burst.
    pub(super) egress_wake: Arc<tokio::sync::Notify>,
    pub(super) qkey_auth: std::collections::HashMap<crate::transport::ConnectionId, QKeyAuthState>,
    pub(super) domain: Arc<LiveServerDomain>,
    pub(super) auth_rate_limiter:
        Arc<std::sync::Mutex<crate::implementations::server::limits::AuthRateLimiter>>,
    #[cfg(feature = "rate_limiter")]
    pub(super) retry_token_manager:
        Option<Arc<crate::implementations::server::ddos::RetryTokenManager>>,
    pub(super) revocation_manager:
        Arc<crate::implementations::server::revocation::RevocationManager>,
    pub(super) qkey_tracker: Arc<crate::implementations::server::revocation::QKeyConnectionTracker>,
    /// Downlink scheduler config retained so `shard_clone` can fork an
    /// identically-shaped `PendingTunDownlinks` per dataplane shard.
    downlink_scheduler_rate_bytes_per_second: u64,
    downlink_scheduler_burst_bytes: u64,
    /// Dataplane shard index; `0` is the coordinator/legacy single-loop
    /// identity, `1..=N` are worker shards under `SO_REUSEPORT` fanout.
    pub(super) shard_id: usize,
    /// Present only when the runtime fans RX across N>1 shards.
    pub(super) shard_router: Option<Arc<ShardRouter>>,
    next_stats_log: Instant,
    probe_relay: super::probe_relay::ProbeRelay,
    /// Reused snapshot of client addresses for the per-tick flush loop;
    /// taken with `mem::take` so iteration can call `&mut self` methods.
    key_addrs_scratch: Vec<SocketAddr>,
    /// Owned external blacklist synchronizer task and atomic due/in-flight claim.
    #[cfg(feature = "rate_limiter")]
    blacklist_sync: BlacklistSyncOwner,
    /// Optional runtime-owned blocking executor for outbound io_uring sends.
    pub(super) uring_worker: Option<Arc<LiveUringWorker>>,
    /// Reusable flat staging for `flush_tun_downlink_queue`: `connection.send`
    /// writes datagrams straight into `downlink_tx_flat` and `downlink_tx_staging`
    /// records `(target, offset, len)` per packet - the burst then goes out via
    /// sendmmsg/GSO instead of one sendto per packet.
    #[cfg(target_os = "linux")]
    pub(super) downlink_tx_flat: Vec<u8>,
    #[cfg(target_os = "linux")]
    pub(super) downlink_tx_staging: Vec<(SocketAddr, usize, usize)>,
    /// Packets of the clients for the TUN device. The event loop flushes it before it waits.
    pub(super) tun_batch: Arc<crate::interface::TunWriteBatch>,
}

pub struct LiveClientInit {
    pub connection: QuicFuscateConnection,
    pub pending_qkey_auth: Option<QKeyAuthState>,
    /// Runtime policy generation used for this immutable connection snapshot.
    pub runtime_generation: u64,
}

pub(crate) struct LiveClientBuildRequest<'a> {
    pub packet: &'a [u8],
    pub local_addr: SocketAddr,
    pub remote_addr: SocketAddr,
    pub qkey_registry: &'a std::sync::Mutex<QKeyRegistry>,
    pub revocation_manager: &'a crate::implementations::server::revocation::RevocationManager,
    pub metrics: &'a Metrics,
    pub stealth_config: &'a Arc<std::sync::Mutex<StealthConfig>>,
    pub stealth_settings: &'a Arc<std::sync::Mutex<qf_engine_types::StealthSettings>>,
    pub fec_cfg_shared: &'a Arc<std::sync::Mutex<FecConfig>>,
    pub optimization_manager: &'a Arc<OptimizationManager>,
    pub transport_config: &'a crate::transport::Config,
    pub runtime_policy_generation: &'a RuntimePolicyGeneration,
    pub stealth_runtime: Option<Arc<StealthRuntimeOwner>>,
    pub auth_rate_limiter:
        Arc<std::sync::Mutex<crate::implementations::server::limits::AuthRateLimiter>>,
    pub retry_token_manager: Option<Arc<crate::implementations::server::ddos::RetryTokenManager>>,
    pub clock: crate::time_source::ProtocolClock,
    pub crypto_config: &'a qf_crypto::CryptoConfig,
}

fn complete_auth_attempt(
    limiter: &Arc<std::sync::Mutex<crate::implementations::server::limits::AuthRateLimiter>>,
    metrics: &Metrics,
    attempt: crate::implementations::server::limits::AuthAttempt,
    terminal: crate::implementations::server::limits::AuthTerminal,
) -> crate::implementations::server::limits::AuthCompletion {
    use crate::implementations::server::limits::{AuthCompletion, AuthTerminal};

    let mut limiter = limiter.lock().unwrap_or_else(|error| error.into_inner());
    let completion = limiter.complete(attempt, terminal);
    metrics.set_auth_state_tracked_ips(limiter.tracked_ips());
    drop(limiter);
    if completion == AuthCompletion::Duplicate {
        return completion;
    }
    match terminal {
        AuthTerminal::Succeeded => metrics.record_auth_success(),
        AuthTerminal::Failed => metrics.record_auth_failure(),
        AuthTerminal::Abandoned => metrics.record_auth_abandoned(),
    }
    completion
}

fn complete_qkey_auth_state(
    limiter: &Arc<std::sync::Mutex<crate::implementations::server::limits::AuthRateLimiter>>,
    metrics: &Metrics,
    state: &mut QKeyAuthState,
    terminal: crate::implementations::server::limits::AuthTerminal,
) -> crate::implementations::server::limits::AuthCompletion {
    let Some(attempt) = state.auth_attempt.take() else {
        return crate::implementations::server::limits::AuthCompletion::Duplicate;
    };
    complete_auth_attempt(limiter, metrics, attempt, terminal)
}

fn audit_qkey_auth_denial(ip: IpAddr, reason: &'static str, message: &'static str) {
    let source_ip = ip.to_string();
    crate::audit::audit_typed(
        crate::audit::AuditEventType::AuthFailed,
        crate::audit::AuditSeverity::Warning,
        Some(&source_ip),
        None,
        crate::audit::AuditContext {
            actor: crate::audit::AuditActor::Client,
            target: crate::audit::AuditTarget::Qkey,
            outcome: crate::audit::AuditOutcome::Denied,
            reason: Some(reason),
        },
        message,
    );
}

pub(crate) fn build_live_server_client_init(
    request: LiveClientBuildRequest<'_>,
) -> Option<LiveClientInit> {
    use crate::implementations::server::limits::{AuthAdmission, AuthTerminal};

    let ip = request.remote_addr.ip();
    let admission = {
        let mut limiter =
            request.auth_rate_limiter.lock().unwrap_or_else(|error| error.into_inner());
        let admission = limiter.begin(ip);
        request.metrics.set_auth_state_tracked_ips(limiter.tracked_ips());
        admission
    };
    request.metrics.record_auth_attempt();
    let auth_attempt = match admission {
        AuthAdmission::Allowed(attempt) => attempt,
        AuthAdmission::Backoff { retry_after } => {
            log::warn!(
                "QKey authentication temporarily rate limited for {}; retry_after_ms={}",
                ip,
                retry_after.as_millis()
            );
            request.metrics.record_connection_rejected();
            request.metrics.record_auth_backoff_rejection();
            audit_qkey_auth_denial(
                ip,
                "qkey_auth_backoff",
                "QKey authentication attempt rejected by backoff policy",
            );
            return None;
        }
        AuthAdmission::Blocked { retry_after } => {
            log::warn!(
                "QKey authentication blocked for {}; retry_after_ms={}",
                ip,
                retry_after.as_millis()
            );
            request.metrics.record_connection_rejected();
            request.metrics.record_auth_blocked_rejection();
            audit_qkey_auth_denial(
                ip,
                "qkey_auth_blocked",
                "QKey authentication attempt rejected by block policy",
            );
            return None;
        }
        AuthAdmission::StateCapacity | AuthAdmission::PendingCapacity => {
            log::warn!("QKey authentication state capacity reached for {}", ip);
            request.metrics.record_connection_rejected();
            request.metrics.record_auth_capacity_rejection();
            audit_qkey_auth_denial(
                ip,
                "qkey_auth_state_capacity",
                "QKey authentication attempt rejected by bounded state capacity",
            );
            return None;
        }
    };

    let mut initial_ctx = match parse_live_server_initial_auth(
        request.packet,
        ip,
        request.retry_token_manager.as_deref(),
        request.qkey_registry,
        request.revocation_manager,
        auth_attempt,
    ) {
        Ok(ctx) => ctx,
        Err(error) => {
            request.metrics.record_connection_rejected();
            let terminal = if error.is_auth_failure() {
                AuthTerminal::Failed
            } else {
                AuthTerminal::Abandoned
            };
            complete_auth_attempt(
                &request.auth_rate_limiter,
                request.metrics,
                auth_attempt,
                terminal,
            );
            if error.is_auth_failure() {
                audit_qkey_auth_denial(
                    ip,
                    "qkey_initial_auth_denied",
                    "QKey initial authentication denied",
                );
            }
            return None;
        }
    };
    let runtime_policy = RuntimePolicySnapshot::capture(
        request.runtime_policy_generation,
        request.transport_config,
        request.fec_cfg_shared,
        request.stealth_config,
        request.stealth_settings,
        request.crypto_config,
    );
    let runtime_generation = runtime_policy.generation;
    if let Some(state) = initial_ctx.pending_qkey_auth.as_mut() {
        let ceiling = runtime_policy.transport.qkey_traffic_analysis_ceiling();
        state.traffic_analysis_policy =
            state.traffic_analysis_policy.map(|requested| requested.bounded_by(ceiling));
    }

    log::info!("New client connected: {}", request.remote_addr);

    let mut conn_stealth_cfg = runtime_policy.stealth;
    let mut conn_fec_cfg = runtime_policy.fec;
    if let Some(ref record) = initial_ctx.qkey_record {
        apply_qkey_policy_overrides(
            record,
            &runtime_policy.stealth_settings,
            &mut conn_stealth_cfg,
            &mut conn_fec_cfg,
        );
    }
    let use_aegis = crate::engine::runtime_mode_uses_libaegis(
        conn_stealth_cfg.mode,
        runtime_policy.crypto.private_family().is_some(),
    );
    let mut selected_transport = runtime_policy.transport;
    if let Err(error) = selected_transport.select_version(initial_ctx.version) {
        log::warn!("refusing unsupported QUIC version {:#010x}: {}", initial_ctx.version, error);
        request.metrics.record_connection_rejected();
        complete_auth_attempt(
            &request.auth_rate_limiter,
            request.metrics,
            auth_attempt,
            AuthTerminal::Abandoned,
        );
        return None;
    }
    match create_live_server_connection_with_runtime_and_clock_and_original(
        request.local_addr,
        request.remote_addr,
        &mut selected_transport,
        conn_stealth_cfg,
        conn_fec_cfg,
        Arc::clone(request.optimization_manager),
        &initial_ctx.initial_key_dcid,
        Some(&initial_ctx.original_dcid),
        initial_ctx.retry_source_cid.as_ref(),
        request.stealth_runtime.clone(),
        request.clock,
    ) {
        Ok(mut connection) => {
            let (mode, family) = crate::engine::effective_packet_protection_policy(
                &runtime_policy.crypto,
                use_aegis,
            );
            connection.set_private_packet_protection_policy(mode, family);
            if let Some(seed) = runtime_policy.crypto.private_shape_seed_bytes() {
                connection.set_private_protocol_shape(
                    crate::qftls::PrivateProtocolShape::from_seed(&seed),
                );
            }
            Some(LiveClientInit {
                connection,
                pending_qkey_auth: initial_ctx.pending_qkey_auth,
                runtime_generation,
            })
        }
        Err(error) => {
            log::error!("failed to create server connection: {}", error);
            complete_auth_attempt(
                &request.auth_rate_limiter,
                request.metrics,
                auth_attempt,
                AuthTerminal::Abandoned,
            );
            None
        }
    }
}

pub struct LiveClientRuntime<'a> {
    pub connection: &'a mut QuicFuscateConnection,
    pub client_count: usize,
    pub migration_from: Option<SocketAddr>,
    pub conn_id: crate::transport::ConnectionId,
    pub qkey_auth: Option<&'a QKeyAuthState>,
    pub session_id: Option<SessionId>,
    pub session_stats: Option<Arc<SessionStats>>,
    pub assigned_ips: Option<AssignedClientIps>,
    pub forwarding_policy: &'a Arc<ClientIsolationManager>,
    pub sessions: &'a Arc<RwLock<SessionManager>>,
    pub(super) fanout_queue: &'a ClientFanoutQueue,
    pub(super) egress_wake: &'a Arc<tokio::sync::Notify>,
    pub(super) tun_batch: &'a Arc<crate::interface::TunWriteBatch>,
}

#[allow(
    clippy::large_enum_variant,
    reason = "boxing LiveClientRuntime would allocate on every server packet acquisition"
)]
pub enum LiveClientAcquire<'a> {
    Ready(LiveClientRuntime<'a>),
    Backpressure,
    Rejected,
}

/// Probe one bounded io_uring outbound worker; `None` when unavailable,
/// disabled via env, or built without the Linux feature.
#[cfg(all(target_os = "linux", feature = "io_uring"))]
fn new_live_uring_worker() -> Option<Arc<LiveUringWorker>> {
    if crate::optimize::uring_batch::env_disabled() {
        return None;
    }
    let worker = LiveUringWorker::with_defaults().map(Arc::new);
    if worker.is_some() {
        log::info!("server io_uring batch worker initialised");
    }
    worker
}

pub(super) struct LiveServerDomain {
    pub(super) shared: SharedServerDomain,
    client_snapshots: Arc<std::sync::Mutex<std::collections::HashMap<SocketAddr, ClientSnapshot>>>,
    dns_admission: Arc<crate::dns::DnsAdmission>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn accept_session_in_domain(
    sessions: &mut SessionManager,
    ip_pool: &mut IpPool,
    mut ipv6_pool: Option<&mut Ipv6Pool>,
    connection_limiter: &mut ConnectionLimiter,
    remote_addr: SocketAddr,
    max_clients: usize,
    clock: &crate::time_source::ProtocolClock,
) -> Result<(SessionId, Arc<SessionStats>, AssignedClientIps), AcceptError> {
    if !connection_limiter.check(remote_addr.ip()) {
        return Err(AcceptError::TooManyConnectionsPerIp);
    }
    if sessions.len() >= max_clients {
        return Err(AcceptError::MaxClientsReached);
    }
    let client_ip = ip_pool.allocate().ok_or(AcceptError::IpPoolExhausted)?;

    // Allocate IPv6 address if dual-stack pool is available
    let client_ipv6 = if let Some(ref mut v6_pool) = ipv6_pool {
        match v6_pool.allocate() {
            Some(v6) => Some(v6),
            None => {
                // IPv6 pool exhausted - release IPv4 and fail
                ip_pool.release(client_ip);
                return Err(AcceptError::IpPoolExhausted);
            }
        }
    } else {
        None
    };

    let session = if let Some(v6) = client_ipv6 {
        Session::new_dual_stack_with_clock(remote_addr, client_ip, Some(v6), clock)
    } else {
        Session::new_with_clock(remote_addr, client_ip, clock)
    };
    let session_id = session.id();
    let stats = Arc::clone(session.stats());
    match sessions.add(session) {
        Ok(_) => {
            connection_limiter.add(remote_addr.ip());
            Ok((session_id, stats, AssignedClientIps { ipv4: client_ip, ipv6: client_ipv6 }))
        }
        Err(SessionError::MaxSessionsReached) => {
            ip_pool.release(client_ip);
            if let Some(v6) = client_ipv6 {
                if let Some(ref mut v6_pool) = ipv6_pool {
                    v6_pool.release(v6);
                }
            }
            Err(AcceptError::MaxClientsReached)
        }
        Err(
            SessionError::NotFound
            | SessionError::AlreadyExists
            | SessionError::SessionIdConflict(_)
            | SessionError::ClientIpConflict(_)
            | SessionError::ClientIpv6Conflict(_)
            | SessionError::RemoteAddrConflict(_)
            | SessionError::BandwidthPolicy(_),
        ) => {
            ip_pool.release(client_ip);
            if let Some(v6) = client_ipv6 {
                if let Some(ref mut v6_pool) = ipv6_pool {
                    v6_pool.release(v6);
                }
            }
            Err(AcceptError::SessionError("failed to add live session".to_string()))
        }
    }
}

pub(super) fn remove_session_from_domain(
    sessions: &mut SessionManager,
    ip_pool: &mut IpPool,
    ipv6_pool: Option<&mut Ipv6Pool>,
    connection_limiter: &mut ConnectionLimiter,
    session_id: SessionId,
) -> Option<Session> {
    let session = sessions.remove(session_id)?;
    ip_pool.release(session.client_ip());
    if let Some(v6) = session.client_ipv6() {
        if let Some(v6_pool) = ipv6_pool {
            v6_pool.release(v6);
        }
    }
    connection_limiter.remove(session.remote_addr().ip());
    Some(session)
}

/// Whether a background task left a DNS answer or a relay response for this client.
/// Clients of one receive burst that still have to send, with the number of their datagrams.
pub(super) type ReceivedClients = smallvec::SmallVec<[(SocketAddr, u32); 8]>;

pub(super) fn note_received(received: &mut ReceivedClients, addr: SocketAddr) {
    match received.iter_mut().find(|(known, _)| *known == addr) {
        Some((_, datagrams)) => *datagrams += 1,
        None => received.push((addr, 1)),
    }
}

pub(super) fn has_queued_egress(connection: &QuicFuscateConnection) -> bool {
    connection
        .masque_downlink_queue()
        .is_some_and(|queue| queue.lock().map_or(true, |queue| !queue.is_empty()))
        || connection
            .masque_relay_response_queue()
            .is_some_and(|queue| queue.lock().map_or(true, |queue| !queue.is_empty()))
}

impl LiveServerState {
    pub fn try_new(server_config: ServerConfig) -> Result<Self, String> {
        Self::try_new_with_clock(server_config, crate::time_source::ProtocolClock::default())
    }

    pub fn try_new_with_clock(
        server_config: ServerConfig,
        clock: crate::time_source::ProtocolClock,
    ) -> Result<Self, String> {
        server_config.validate_revocation_retention()?;
        let revocation_manager =
            Arc::new(crate::implementations::server::revocation::RevocationManager::new_with_retention_secs_and_clock(
                server_config.revocation_retention_secs,
                &clock,
            ));
        let qkey_tracker =
            Arc::new(crate::implementations::server::revocation::QKeyConnectionTracker::new());
        let domain = LiveServerDomain::try_new_with_clock(&server_config, &clock)?;
        #[cfg(feature = "rate_limiter")]
        let retry_token_manager = domain.shared.retry_token_manager.clone();
        Ok(Self {
            clock: clock.clone(),
            clients: std::collections::HashMap::new(),
            path_candidates: std::collections::HashMap::new(),
            pending_tun_downlinks: PendingTunDownlinks::new_with_clock(
                server_config.downlink_scheduler_rate_bytes_per_second,
                server_config.downlink_scheduler_burst_bytes,
                &clock,
            ),
            fanout_queue: new_client_fanout_queue(),
            egress_wake: Arc::new(tokio::sync::Notify::new()),
            qkey_auth: std::collections::HashMap::new(),
            domain: Arc::new(domain),
            downlink_scheduler_rate_bytes_per_second: server_config
                .downlink_scheduler_rate_bytes_per_second,
            downlink_scheduler_burst_bytes: server_config.downlink_scheduler_burst_bytes,
            shard_id: 0,
            shard_router: None,
            auth_rate_limiter: Arc::new(std::sync::Mutex::new(
                crate::implementations::server::limits::AuthRateLimiter::new_with_clock(
                    server_config.auth_policy.clone(),
                    &clock,
                ),
            )),
            #[cfg(feature = "rate_limiter")]
            retry_token_manager,
            revocation_manager,
            qkey_tracker,
            next_stats_log: clock.now(),
            probe_relay: Default::default(),
            key_addrs_scratch: Vec::new(),
            #[cfg(feature = "rate_limiter")]
            blacklist_sync: BlacklistSyncOwner::new_with_clock(&clock),
            uring_worker: None,
            #[cfg(target_os = "linux")]
            downlink_tx_flat: Vec::new(),
            #[cfg(target_os = "linux")]
            downlink_tx_staging: Vec::new(),
            tun_batch: Arc::default(),
        })
    }

    pub(super) fn dns_admission(&self) -> Arc<crate::dns::DnsAdmission> {
        self.domain.dns_admission()
    }

    /// Create the bounded outbound io_uring owner for a standalone runtime.
    pub(crate) fn enable_uring_worker(&mut self) {
        #[cfg(all(target_os = "linux", feature = "io_uring"))]
        {
            self.uring_worker = new_live_uring_worker();
        }
    }

    /// Fork a dataplane-local view for one SO_REUSEPORT shard.
    ///
    /// Mutable connection state (`clients`, `path_candidates`, `qkey_auth`,
    /// `pending_tun_downlinks`, TX staging) starts empty and stays
    /// shard-private. Shared registries (`domain`, fanout queue, auth/
    /// revocation/QKey trackers, blacklist owner) are Arc'd so every shard
    /// observes one global truth.
    pub(super) fn shard_clone(&self, shard_id: usize, router: Arc<ShardRouter>) -> Self {
        Self {
            clock: self.clock.clone(),
            clients: std::collections::HashMap::new(),
            path_candidates: std::collections::HashMap::new(),
            pending_tun_downlinks: PendingTunDownlinks::new_with_clock(
                self.downlink_scheduler_rate_bytes_per_second,
                self.downlink_scheduler_burst_bytes,
                &self.clock,
            ),
            fanout_queue: self.fanout_queue.clone(),
            egress_wake: Arc::new(tokio::sync::Notify::new()),
            qkey_auth: std::collections::HashMap::new(),
            domain: Arc::clone(&self.domain),
            auth_rate_limiter: Arc::clone(&self.auth_rate_limiter),
            #[cfg(feature = "rate_limiter")]
            retry_token_manager: self.retry_token_manager.clone(),
            revocation_manager: Arc::clone(&self.revocation_manager),
            qkey_tracker: Arc::clone(&self.qkey_tracker),
            downlink_scheduler_rate_bytes_per_second: self.downlink_scheduler_rate_bytes_per_second,
            downlink_scheduler_burst_bytes: self.downlink_scheduler_burst_bytes,
            shard_id,
            shard_router: Some(router),
            next_stats_log: self.clock.now(),
            probe_relay: Default::default(),
            key_addrs_scratch: Vec::new(),
            #[cfg(feature = "rate_limiter")]
            blacklist_sync: BlacklistSyncOwner {
                state: Arc::clone(&self.blacklist_sync.state),
                clock: self.clock.clone(),
            },
            #[cfg(all(target_os = "linux", feature = "io_uring"))]
            uring_worker: new_live_uring_worker(),
            #[cfg(not(all(target_os = "linux", feature = "io_uring")))]
            uring_worker: None,
            #[cfg(target_os = "linux")]
            downlink_tx_flat: Vec::new(),
            #[cfg(target_os = "linux")]
            downlink_tx_staging: Vec::new(),
            tun_batch: Arc::default(),
        }
    }

    /// Request and join the outbound io_uring owner during runtime teardown.
    pub(crate) fn stop_uring_worker(&mut self) -> Option<String> {
        self.uring_worker.take().and_then(|worker| {
            #[cfg(all(target_os = "linux", feature = "io_uring"))]
            {
                worker.request_shutdown();
                worker.join().err()
            }
            #[cfg(not(all(target_os = "linux", feature = "io_uring")))]
            {
                let _ = worker;
                None
            }
        })
    }

    pub fn client_snapshots(
        &self,
    ) -> &Arc<std::sync::Mutex<std::collections::HashMap<SocketAddr, ClientSnapshot>>> {
        self.domain.client_snapshots()
    }

    #[cfg(feature = "rate_limiter")]
    pub(crate) fn admit_incoming_datagram(
        &self,
        from: SocketAddr,
        packet: &[u8],
        owner: crate::implementations::server::ddos::DatagramOwner,
        retry_eligible: bool,
        metrics: &Metrics,
    ) -> crate::implementations::server::ddos::IncomingDatagramAdmission {
        self.domain.admit_incoming_datagram(from, packet, owner, retry_eligible, metrics)
    }

    #[cfg(feature = "rate_limiter")]
    pub(crate) fn geoip_status(&self) -> crate::implementations::server::limits::GeoIpStatus {
        self.domain.geoip_status()
    }

    /// Pass a sender that belongs to no client and names no valid QKey to the cover
    /// host. Returns whether the packet is done.
    pub(super) fn relay_probe(
        &self,
        socket: &Arc<tokio::net::UdpSocket>,
        from: SocketAddr,
        packet: &[u8],
        qkeys: &std::sync::Mutex<QKeyRegistry>,
        settings: &std::sync::Mutex<qf_engine_types::StealthSettings>,
    ) -> bool {
        if !require_qkey_for_new_clients()
            || self.clients.contains_key(&from)
            || find_live_client_by_dcid(&self.clients, from, packet).is_some()
        {
            return false;
        }
        let settings = settings.lock().unwrap_or_else(|error| error.into_inner());
        let Some(cover) = super::probe_relay::cover_host(&settings) else {
            return false;
        };
        drop(settings);
        if self.names_valid_qkey(from.ip(), packet, qkeys) {
            return false;
        }
        self.probe_relay.forward(socket, &cover, from, packet);
        true
    }

    /// Whether an Initial names a QKey of this server, directly or in the token of
    /// a Retry.
    fn names_valid_qkey(
        &self,
        ip: IpAddr,
        packet: &[u8],
        qkeys: &std::sync::Mutex<QKeyRegistry>,
    ) -> bool {
        let Ok((header, _)) = crate::transport::packet::parse_header(packet, 0) else {
            return false;
        };
        if header.ty != crate::transport::PacketType::Initial {
            return false;
        }
        let Some(token) = header.token else {
            return false;
        };
        #[cfg(feature = "rate_limiter")]
        if crate::implementations::server::ddos::RetryTokenManager::is_retry_token(&token) {
            return self
                .retry_token_manager
                .as_ref()
                .is_some_and(|manager| manager.validate(&token, ip, &header.dcid).is_ok());
        }
        #[cfg(not(feature = "rate_limiter"))]
        let _ = ip;
        let mut qkeys = qkeys.lock().unwrap_or_else(|error| error.into_inner());
        qkeys
            .lookup_initial_id_token(&token)
            .is_some_and(|record| !self.revocation_manager.is_revoked(&record.id))
    }

    #[cfg(feature = "rate_limiter")]
    pub fn is_established_datagram(&self, from: SocketAddr, packet: &[u8]) -> bool {
        self.datagram_owner(from, packet)
            == crate::implementations::server::ddos::DatagramOwner::Established
    }

    pub(crate) fn datagram_owner(
        &self,
        from: SocketAddr,
        packet: &[u8],
    ) -> crate::implementations::server::ddos::DatagramOwner {
        use crate::implementations::server::ddos::DatagramOwner;
        let owner = self.clients.get(&from).or_else(|| {
            let address = find_live_client_by_dcid(&self.clients, from, packet)?;
            self.clients.get(&address)
        });
        match owner {
            Some(client) if client.conn.is_established() => DatagramOwner::Established,
            Some(client) if !client.conn.is_closed() => DatagramOwner::Connecting,
            _ => DatagramOwner::Nobody,
        }
    }

    #[cfg(feature = "rate_limiter")]
    pub fn prune_rate_limits_if_due(&self, metrics: &Metrics) {
        self.domain.prune_rate_limits_if_due(metrics);
    }

    /// Periodically synchronize the external blacklist feed under an owned,
    /// atomic due/in-flight claim. Fetching and cache publication remain
    /// outside the housekeeping future; completion is observed here so the
    /// runtime can publish success, failure, and cancellation telemetry.
    #[cfg(feature = "rate_limiter")]
    async fn maybe_sync_blacklist(&mut self, metrics: &Metrics) {
        self.blacklist_sync.observe_finished(metrics).await;
        let blacklist = self.domain.blacklist();
        if !blacklist.has_sync_url() {
            return;
        }
        let interval = blacklist.sync_interval();
        match self.blacklist_sync.claim_and_spawn(blacklist, interval) {
            BlacklistSyncClaim::Claimed => {
                metrics.record_blacklist_sync_event(
                    crate::implementations::server::metrics::BlacklistSyncEvent::Started,
                );
                log::debug!("Blacklist: dispatching owned background sync from external feed");
            }
            BlacklistSyncClaim::InFlight => {
                metrics.record_blacklist_sync_event(
                    crate::implementations::server::metrics::BlacklistSyncEvent::SkippedInFlight,
                );
            }
            BlacklistSyncClaim::NotDue | BlacklistSyncClaim::Closed => {}
        }
    }

    #[cfg(feature = "rate_limiter")]
    pub(super) fn close_blacklist_sync(&self) {
        self.blacklist_sync.close();
    }

    #[cfg(feature = "rate_limiter")]
    pub(crate) async fn shutdown_blacklist_sync(&self, metrics: &Metrics) {
        self.blacklist_sync.shutdown(metrics).await;
    }

    #[cfg(feature = "rate_limiter")]
    pub(crate) fn abandon_blacklist_sync(&self, metrics: &Metrics) {
        self.blacklist_sync.abandon(metrics);
    }

    #[cfg(feature = "rate_limiter")]
    pub(crate) fn blacklist_sync_has_task(&self) -> bool {
        self.blacklist_sync.has_task_for_cleanup()
    }

    fn values_mut(&mut self) -> impl Iterator<Item = &mut QuicFuscateConnection> {
        self.clients.values_mut()
    }

    pub fn accept_or_get_client_with<F>(
        &mut self,
        addr: SocketAddr,
        accept_loop: &AcceptLoop,
        accept_max_clients: usize,
        metrics: &Metrics,
        build: F,
    ) -> LiveClientAcquire<'_>
    where
        F: FnOnce() -> Option<LiveClientInit>,
    {
        use std::collections::hash_map::Entry;

        let count_before = self.clients.len();
        let forwarding_policy = &self.domain.shared.forwarding_policy;
        let sessions = &self.domain.shared.sessions;
        let fanout_queue = &self.fanout_queue;
        let egress_wake = &self.egress_wake;
        match self.clients.entry(addr) {
            Entry::Occupied(entry) => {
                let connection = entry.into_mut();
                let conn_id = *connection.conn.source_id();
                let qkey_auth = self.qkey_auth.get(&conn_id);
                let (session_id, session_stats, assigned_ips) =
                    self.domain.session_view_by_remote(addr);
                LiveClientAcquire::Ready(LiveClientRuntime {
                    connection,
                    client_count: count_before,
                    migration_from: None,
                    conn_id,
                    qkey_auth,
                    session_id,
                    session_stats,
                    assigned_ips,
                    forwarding_policy,
                    sessions,
                    fanout_queue,
                    egress_wake,
                    tun_batch: &self.tun_batch,
                })
            }
            Entry::Vacant(entry) => {
                match accept_loop.should_accept(addr, count_before, accept_max_clients) {
                    AcceptDecision::Accept => {}
                    AcceptDecision::Backpressure => {
                        metrics.connections_rejected.fetch_add(1, Ordering::Relaxed);
                        return LiveClientAcquire::Backpressure;
                    }
                    AcceptDecision::Reject(_) => {
                        metrics.connections_rejected.fetch_add(1, Ordering::Relaxed);
                        return LiveClientAcquire::Rejected;
                    }
                }

                let mut init = match build() {
                    Some(value) => value,
                    None => {
                        return LiveClientAcquire::Rejected;
                    }
                };
                let (session_id, session_stats, assigned_ips) = match self.domain.accept(addr) {
                    Ok(value) => value,
                    Err(_) => {
                        if let Some(state) = init.pending_qkey_auth.take() {
                            if let Some(attempt) = state.auth_attempt {
                                complete_auth_attempt(
                                    &self.auth_rate_limiter,
                                    metrics,
                                    attempt,
                                    crate::implementations::server::limits::AuthTerminal::Abandoned,
                                );
                            }
                        }
                        metrics.connections_rejected.fetch_add(1, Ordering::Relaxed);
                        return LiveClientAcquire::Rejected;
                    }
                };
                if init.pending_qkey_auth.is_none() {
                    let activation =
                        self.domain.shared.sessions.write().activate_bandwidth(session_id, None);
                    if let Err(error) = activation {
                        log::error!(
                            "Default authenticated bandwidth policy failed for {}: {}",
                            session_id,
                            error
                        );
                        self.domain.remove_remote(addr);
                        metrics.connections_rejected.fetch_add(1, Ordering::Relaxed);
                        return LiveClientAcquire::Rejected;
                    }
                }
                if let Some(state) = init.pending_qkey_auth.take() {
                    let conn_id = *init.connection.conn.source_id();
                    self.qkey_auth.insert(conn_id, state);
                }
                let connection = entry.insert(init.connection);
                let conn_id = *connection.conn.source_id();
                if let Some(router) = &self.shard_router {
                    router.register(
                        addr,
                        conn_id,
                        self.shard_id,
                        connection.tunnel_ingress_profile(),
                    );
                }
                let qkey_auth = self.qkey_auth.get(&conn_id);
                metrics.record_connection_accepted();
                accept_loop.record_accepted(addr);
                LiveClientAcquire::Ready(LiveClientRuntime {
                    connection,
                    client_count: count_before + 1,
                    migration_from: None,
                    conn_id,
                    qkey_auth,
                    session_id: Some(session_id),
                    session_stats: Some(session_stats),
                    assigned_ips: Some(assigned_ips),
                    forwarding_policy,
                    sessions,
                    fanout_queue,
                    egress_wake,
                    tun_batch: &self.tun_batch,
                })
            }
        }
    }

    pub fn acquire_runtime_client_with<F>(
        &mut self,
        addr: SocketAddr,
        packet: &[u8],
        accept_loop: &AcceptLoop,
        accept_max_clients: usize,
        metrics: &Metrics,
        build: F,
    ) -> LiveClientAcquire<'_>
    where
        F: FnOnce() -> Option<LiveClientInit>,
    {
        let migration_from = self.handle_incoming_path_update(addr, packet);
        let lookup_addr = migration_from.unwrap_or(addr);
        if let Some(old_addr) = migration_from {
            log::debug!("Client path candidate observed: {} -> {}", old_addr, addr);
        }

        // Read the global count before `acquired` borrows `self` mutably.
        let sharded_active = self.shard_router.as_ref().map(|router| router.len());
        let mut acquired = self.accept_or_get_client_with(
            lookup_addr,
            accept_loop,
            accept_max_clients,
            metrics,
            build,
        );
        if let LiveClientAcquire::Ready(client) = &mut acquired {
            client.migration_from = migration_from;
            metrics
                .clients_active
                .store(sharded_active.unwrap_or(client.client_count) as u64, Ordering::Relaxed);
        }
        acquired
    }

    fn get_mut(&mut self, addr: &SocketAddr) -> Option<&mut QuicFuscateConnection> {
        self.clients.get_mut(addr)
    }

    /// Local half of one fanout target: qkey-auth gate, MTU check, weight
    /// resolution and scheduled enqueue. Shared by the unsharded drain and
    /// the `ShardMessage::Downlink{Fanout}` handler on the owning shard.
    pub(super) fn deliver_fanout_target(
        &mut self,
        target: SocketAddr,
        session_id: SessionId,
        packet: PendingTunPacket,
        metrics: &Metrics,
    ) -> bool {
        let Some(connection) = self.clients.get_mut(&target) else {
            return false;
        };
        let conn_id = connection.conn.source_id().as_ref();
        if self.qkey_auth.get(conn_id).is_some_and(|state| !state.authed) {
            return false;
        }
        if packet.len() > connection.effective_tunnel_mtu() {
            log::debug!("Client fan-out packet exceeds tunnel MTU for {}", target);
            return false;
        }
        let Some(weight) = self
            .domain
            .shared
            .sessions
            .read()
            .bandwidth_stats(session_id)
            .map(|stats| stats.policy.weight)
        else {
            return false;
        };
        enqueue_scheduled_tun_downlink(
            &mut self.pending_tun_downlinks,
            target,
            session_id,
            weight,
            packet,
            self.clock.now(),
            metrics,
        )
        .is_ok()
    }

    pub(super) fn drain_client_fanout(&mut self, metrics: &Metrics) {
        for _ in 0..MAX_CLIENT_FANOUT_DRAIN_BATCH {
            let fanout = match self.fanout_queue.lock() {
                Ok(mut queue) => queue.pop_front(),
                Err(poisoned) => poisoned.into_inner().pop_front(),
            };
            let Some(fanout) = fanout else {
                break;
            };
            // Candidate addrs come from the router's global keyset when
            // sharded (ownership check below), else this state's own map.
            let candidates: Vec<SocketAddr> = match &self.shard_router {
                Some(router) => router.addr_keyset().into_iter().collect(),
                None => self.clients.keys().copied().collect(),
            };
            let targets = {
                let sessions = self.domain.shared.sessions.read();
                candidates
                    .iter()
                    .filter_map(|address| {
                        if *address == fanout.source {
                            return None;
                        }
                        let session = sessions.get_by_remote_addr(*address)?;
                        if fanout.destination.is_ipv6() && session.client_ipv6().is_none() {
                            return None;
                        }
                        Some((*address, session.id()))
                    })
                    .collect::<smallvec::SmallVec<[(SocketAddr, SessionId); 4]>>()
            };

            let mut queued = false;
            for (target, session_id) in targets {
                let owner = self.shard_router.as_ref().and_then(|router| router.owner_of(&target));
                if let Some(owner) = owner {
                    if owner != self.shard_id {
                        let sent = self.shard_router.as_ref().is_some_and(|router| {
                            router
                                .send(
                                    owner,
                                    ShardMessage::Downlink {
                                        target,
                                        session_id,
                                        packet: PendingTunPacket::from_vec(fanout.packet.clone()),
                                        kind: DownlinkKind::Fanout,
                                    },
                                )
                                .is_ok()
                        });
                        queued |= sent;
                        continue;
                    }
                }
                queued |= self.deliver_fanout_target(
                    target,
                    session_id,
                    PendingTunPacket::from_vec(fanout.packet.clone()),
                    metrics,
                );
            }
            if queued {
                metrics.record_routing_outcome(RoutingOutcome::Fanout);
            }
        }
    }

    /// Snapshot client addresses into the reusable scratch vector (returned
    /// via `mem::take` so the caller can mutate `self` while iterating).
    fn take_key_addrs(&mut self) -> Vec<SocketAddr> {
        let mut scratch = std::mem::take(&mut self.key_addrs_scratch);
        scratch.clear();
        scratch.extend(self.clients.keys().copied());
        scratch
    }

    /// Return the scratch vector so its capacity survives the next tick.
    fn restore_key_addrs(&mut self, scratch: Vec<SocketAddr>) {
        self.key_addrs_scratch = scratch;
    }

    /// Move everything queued for one client onto the socket.
    /// Returns the number of sent packets.
    async fn flush_client_egress(
        &mut self,
        addr: SocketAddr,
        socket: &tokio::net::UdpSocket,
        out: &mut [u8],
        metrics: &Metrics,
    ) -> Result<u64, qf_engine_types::DataPlaneFault> {
        let client_snapshots = Arc::clone(self.domain.client_snapshots());
        let session_stats = self.domain.session_stats_by_remote(addr);
        let session_id = self.domain.session_id_by_remote(addr);
        let uring_worker = self.uring_worker.clone();
        let Some(conn) = self.get_mut(&addr) else { return Ok(0) };
        drain_masque_downlink_responses(conn, addr, metrics);
        if let Err(error) = conn.flush_masque_relay_responses() {
            log::warn!("MASQUE relay response flush failed for {}: {:?}", addr, error);
        }
        let (_, packets) = flush_live_server_outgoing(
            socket,
            addr,
            conn,
            out,
            metrics,
            &client_snapshots,
            session_stats,
            session_id,
            uring_worker.as_deref(),
        )
        .await?;
        Ok(packets)
    }

    /// Deliver what a receive burst brought and send the answers, once per client in it.
    pub(super) async fn flush_received_clients(
        &mut self,
        received: &mut ReceivedClients,
        socket: &tokio::net::UdpSocket,
        out: &mut [u8],
        metrics: &Metrics,
    ) -> Result<(), qf_engine_types::DataPlaneFault> {
        for (addr, _) in received.iter() {
            if let Some(conn) = self.get_mut(addr) {
                conn.deliver_masque_datagrams();
                self.drain_client_fanout(metrics);
            }
        }
        for (addr, datagrams) in received.drain(..) {
            // Each datagram may release a full send burst, as if it had been answered alone.
            for _ in 0..datagrams {
                let sent = self.flush_client_egress(addr, socket, out, metrics).await?;
                if sent < crate::transport::UDP_DATAGRAM_BURST_LIMIT as u64 {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Answer an egress wakeup: serve only clients with queued packets.
    pub(super) async fn flush_woken_clients(
        &mut self,
        socket: &tokio::net::UdpSocket,
        out: &mut [u8],
        metrics: &Metrics,
    ) -> Result<(), qf_engine_types::DataPlaneFault> {
        let addresses = self.take_key_addrs();
        for &addr in &addresses {
            if self.clients.get(&addr).is_some_and(has_queued_egress) {
                self.flush_client_egress(addr, socket, out, metrics).await?;
            }
        }
        self.restore_key_addrs(addresses);
        Ok(())
    }

    pub async fn run_housekeeping_tick(
        &mut self,
        socket: &tokio::net::UdpSocket,
        out: &mut [u8],
        metrics: &Metrics,
        accept_loop: &AcceptLoop,
    ) -> Result<(), qf_engine_types::DataPlaneFault> {
        let now = self.clock.now();
        let log_client_stats = now >= self.next_stats_log;
        if log_client_stats {
            self.next_stats_log = now.checked_add(SERVER_STATS_LOG_INTERVAL).unwrap_or(now);
        }
        // Global registries are pruned exactly once: by the coordinator
        // (COORDINATOR_SHARD_ID) or the legacy unsharded loop. Worker
        // shards skip; their local client loop below still runs.
        let global_housekeeping =
            self.shard_id == COORDINATOR_SHARD_ID || self.shard_router.is_none();
        if global_housekeeping {
            // Scoped so the std MutexGuard is provably dead before the
            // blacklist `await` below (the worker future must stay `Send`).
            let pruned = {
                let mut limiter =
                    self.auth_rate_limiter.lock().unwrap_or_else(|error| error.into_inner());
                let pruned = limiter.prune_if_due();
                metrics.set_auth_state_tracked_ips(limiter.tracked_ips());
                pruned
            };
            metrics.record_auth_state_pruned(pruned);
            let pruned_revocations = match self.revocation_manager.prune_expired_if_due() {
                Ok(pruned) => pruned,
                Err(error) => {
                    log::error!("QKey revocation pruning skipped: {error}");
                    0
                }
            };
            metrics.record_revocation_pruned(pruned_revocations);
            #[cfg(feature = "rate_limiter")]
            {
                self.prune_rate_limits_if_due(metrics);
                // Periodically dispatch and observe the owned blacklist worker.
                self.maybe_sync_blacklist(metrics).await;
            }
        }
        // Before the client loop, so that it still sends the close frames.
        self.close_sessions_with_expired_qkeys();
        self.drain_client_fanout(metrics);
        let addresses = self.take_key_addrs();
        for &addr in &addresses {
            self.flush_client_egress(addr, socket, out, metrics).await?;
            let established_conn_id = if let Some(conn) = self.get_mut(&addr) {
                conn.update_state();
                // TODO-885 telemetry: count the completed authenticated private
                // upgrade once per connection (activation fact only).
                if conn.take_private_upgrade_activated() {
                    metrics.record_private_upgrade_activated();
                }
                if log_client_stats {
                    log::info!(
                        "client {} stats: RTT {:.2} ms, Loss {:.2}%, {} of {} bytes in flight, {} datagrams queued",
                        addr,
                        conn.rtt_ms(),
                        conn.loss_rate() * 100.0,
                        conn.conn.bytes_in_flight(),
                        conn.conn.cwnd(),
                        conn.conn.dgram_send_queue_len()
                    );
                }
                // Only drive the idle timeout when the connection has actually been
                // idle; calling it every tick collapses cwnd and inflates loss.
                if conn.conn.idle_timeout_elapsed() {
                    conn.conn.on_timeout();
                }
                conn.conn.is_established().then(|| *conn.conn.source_id())
            } else {
                None
            };
            if let Some(conn_id) = established_conn_id {
                if let Some(state) = self.qkey_auth.get_mut(&conn_id) {
                    state.begin_post_handshake_timeout_at(now);
                }
            }
        }
        self.restore_key_addrs(addresses);
        self.enforce_qkey_auth_timeouts(metrics);
        self.reconcile(accept_loop, metrics);
        Ok(())
    }

    pub fn sync_active_metrics(&self, metrics: &Metrics) {
        metrics.clients_active.store(self.domain.active_session_count() as u64, Ordering::Relaxed);
    }

    fn qkey_auth_state_mut(&mut self, conn_id: &[u8]) -> Option<&mut QKeyAuthState> {
        self.qkey_auth.get_mut(conn_id)
    }

    fn remove_qkey_auth(&mut self, conn_id: &[u8]) -> Option<QKeyAuthState> {
        self.qkey_auth.remove(conn_id)
    }

    fn session_id_for_conn_id(&self, conn_id: &[u8]) -> Option<SessionId> {
        self.clients.iter().find_map(|(addr, conn)| {
            (conn.conn.source_id().as_ref() == conn_id)
                .then(|| self.domain.session_id_by_remote(*addr))
                .flatten()
        })
    }

    fn dissociate_qkey_for_session(&self, session_id: Option<SessionId>) {
        if let Some(session_id) = session_id {
            self.qkey_tracker.dissociate(session_id.as_u64());
        }
    }

    /// Close one local connection whose session was revoked. The closed
    /// connection stays in `clients` until the next runtime flush emits its
    /// queued CONNECTION_CLOSE frame.
    pub(super) fn close_revoked_remote(&mut self, addr: SocketAddr) {
        if let Some(conn) = self.clients.get_mut(&addr) {
            let conn_id = *conn.conn.source_id();
            if let Err(error) = conn.conn.close(true, 0x0, b"qkey_revoked") {
                log::warn!("Client close after QKey revocation failed for {}: {:?}", addr, error);
            }
            self.qkey_auth.remove(&conn_id);
        }
    }

    fn close_sessions_for_revoked_qkey(&mut self, key_id: &str) {
        let revoked_session_ids = self.qkey_tracker.drain_connections_for_key(key_id);
        if revoked_session_ids.is_empty() {
            return;
        }
        let revoked_session_ids: std::collections::HashSet<u64> =
            revoked_session_ids.into_iter().collect();
        let candidates: Vec<SocketAddr> = match &self.shard_router {
            Some(router) => router.addr_keyset().into_iter().collect(),
            None => self.clients.keys().copied().collect(),
        };
        let addrs: Vec<SocketAddr> = candidates
            .into_iter()
            .filter(|addr| {
                self.domain
                    .session_id_by_remote(*addr)
                    .map(|session_id| revoked_session_ids.contains(&session_id.as_u64()))
                    .unwrap_or(false)
            })
            .collect();
        let mut routed: std::collections::HashMap<usize, Vec<SocketAddr>> =
            std::collections::HashMap::new();
        for addr in addrs {
            let owner = self.shard_router.as_ref().and_then(|router| router.owner_of(&addr));
            if let Some(owner) = owner {
                if owner != self.shard_id {
                    routed.entry(owner).or_default().push(addr);
                    continue;
                }
            }
            self.close_revoked_remote(addr);
        }
        if let Some(router) = &self.shard_router {
            for (shard, addrs) in routed {
                if router.send(shard, ShardMessage::CloseSessions { addrs }).is_err() {
                    log::warn!(
                        "dropping CloseSessions for closed shard {} during QKey revocation",
                        shard
                    );
                }
            }
        }
    }

    pub fn revoke_qkey_now(
        &mut self,
        key_id: &str,
        reason: &str,
        _accept_loop: &AcceptLoop,
        _metrics: &Metrics,
    ) -> Result<(), crate::time_source::WallClockError> {
        self.revocation_manager.revoke(key_id, reason)?;
        self.close_sessions_for_revoked_qkey(key_id);
        Ok(())
    }

    pub fn handle_incoming_path_update(
        &mut self,
        from: SocketAddr,
        packet: &[u8],
    ) -> Option<SocketAddr> {
        if self.clients.contains_key(&from) {
            return None;
        }
        if let Some(old_addr) = self.path_candidates.get(&from).copied() {
            if self.clients.contains_key(&old_addr) {
                return Some(old_addr);
            }
            self.path_candidates.remove(&from);
        }
        let old_addr = find_live_client_by_dcid(&self.clients, from, packet)?;
        self.path_candidates.retain(|_, candidate_old| *candidate_old != old_addr);
        self.path_candidates.insert(from, old_addr);
        Some(old_addr)
    }

    pub fn commit_validated_path_update(
        &mut self,
        old_addr: SocketAddr,
        new_addr: SocketAddr,
        local_addr: SocketAddr,
        accept_loop: &AcceptLoop,
    ) -> bool {
        if old_addr == new_addr || self.clients.contains_key(&new_addr) {
            return false;
        }
        let validated = self.clients.get(&old_addr).is_some_and(|connection| {
            connection
                .conn
                .path_stats()
                .next()
                .is_some_and(|path| path.local_addr == local_addr && path.peer_addr == new_addr)
        });
        if !validated {
            return false;
        }

        let Some(connection) = self.clients.remove(&old_addr) else {
            return false;
        };
        if !self.domain.rebind_remote(old_addr, new_addr) {
            self.clients.insert(old_addr, connection);
            return false;
        }
        self.clients.insert(new_addr, connection);
        self.path_candidates.remove(&new_addr);
        self.pending_tun_downlinks.rebind_target(old_addr, new_addr);
        if let Some(router) = &self.shard_router {
            router.rebind(old_addr, new_addr, self.shard_id);
        }
        accept_loop.record_migration(old_addr, new_addr);
        crate::telemetry::QKEY_PATH_REBIND_TOTAL.inc();
        log::info!("Client path validated and committed: {} -> {}", old_addr, new_addr);
        true
    }

    pub fn reconcile_incoming_path_update(
        &mut self,
        old_addr: SocketAddr,
        new_addr: SocketAddr,
        local_addr: SocketAddr,
        accept_loop: &AcceptLoop,
    ) -> bool {
        if self.commit_validated_path_update(old_addr, new_addr, local_addr, accept_loop) {
            return true;
        }
        let validation_pending = self.clients.get(&old_addr).is_some_and(|connection| {
            connection.conn.is_path_validation_pending(local_addr, new_addr)
        });
        if !validation_pending {
            self.path_candidates.remove(&new_addr);
        }
        false
    }

    pub fn kick_client(
        &mut self,
        identity: &ClientIdentity,
        accept_loop: &AcceptLoop,
        metrics: &Metrics,
    ) -> bool {
        let Some(addr) = self.domain.remote_addr_for_identity(identity) else {
            return false;
        };
        if let Some(router) = &self.shard_router {
            match router.owner_of(&addr) {
                Some(owner) if owner != self.shard_id => {
                    return router.send(owner, ShardMessage::Kick { addr }).is_ok();
                }
                _ => {}
            }
        }
        self.kick_remote(addr, accept_loop, metrics);
        true
    }

    /// Local half of an admin kick: drops the connection, drains its queues,
    /// removes domain/session state. Invoked directly when unsharded or via
    /// `ShardMessage::Kick` on the owning shard.
    pub(super) fn kick_remote(
        &mut self,
        addr: SocketAddr,
        accept_loop: &AcceptLoop,
        metrics: &Metrics,
    ) {
        let session_id = self.domain.session_id_by_remote(addr);
        if let Some(mut conn) = self.clients.remove(&addr) {
            let conn_id = *conn.conn.source_id();
            if let Err(e) = conn.conn.close(true, 0x0, b"admin_kick") {
                log::warn!("Client close on admin kick failed for {}: {:?}", addr, e);
            }
            self.qkey_auth.remove(&conn_id);
            accept_loop.record_closed(addr);
            let (discarded_packets, discarded_bytes) = conn.discard_masque_downlink_packets();
            if discarded_packets > 0 {
                metrics.record_masque_downlink_response_terminal_drop(discarded_packets);
                log::warn!(
                    "dropping {} queued MASQUE responses ({} bytes) for administratively removed client {}",
                    discarded_packets,
                    discarded_bytes,
                    addr
                );
            }
        }
        let (discarded_packets, discarded_bytes) = self.pending_tun_downlinks.discard_target(addr);
        if discarded_packets > 0 {
            for _ in 0..discarded_packets {
                metrics.record_tun_downlink_backpressure_drop(
                    TunDownlinkBackpressureDrop::TerminalTransportError,
                );
            }
            metrics.set_tun_downlink_backpressure_pending(
                self.pending_tun_downlinks.len(),
                self.pending_tun_downlinks.bytes(),
            );
            metrics.set_bandwidth_scheduler_active_clients(
                self.pending_tun_downlinks.active_clients(),
            );
            log::warn!(
                "dropping {} pending TUN downlinks ({} bytes) for administratively removed client {}",
                discarded_packets,
                discarded_bytes,
                addr
            );
        }
        self.dissociate_qkey_for_session(session_id);
        self.domain.remove_remote(addr);
        if let Some(router) = &self.shard_router {
            router.unregister(addr, self.shard_id);
        }
        self.sync_active_metrics(metrics);
    }

    pub fn shutdown_all(&mut self, reason: &'static [u8], metrics: Option<&Metrics>) {
        for conn in self.clients.values_mut() {
            if let Err(e) = conn.conn.close(true, 0x0, reason) {
                log::warn!("Live client close failed for reason {}: {e:?}", reason.escape_ascii());
            }
            let (discarded_packets, discarded_bytes) = conn.discard_masque_downlink_packets();
            if discarded_packets > 0 {
                if let Some(metrics) = metrics {
                    metrics.record_masque_downlink_response_shutdown_drop(discarded_packets);
                }
                log::warn!(
                    "dropping {} queued MASQUE responses ({} bytes) during shutdown",
                    discarded_packets,
                    discarded_bytes
                );
            }
        }
        let (discarded_packets, discarded_bytes) = self.pending_tun_downlinks.discard_all();
        if discarded_packets > 0 {
            if let Some(metrics) = metrics {
                for _ in 0..discarded_packets {
                    metrics.record_tun_downlink_backpressure_drop(
                        TunDownlinkBackpressureDrop::Shutdown,
                    );
                }
                metrics.set_tun_downlink_backpressure_pending(0, 0);
                metrics.set_bandwidth_scheduler_active_clients(0);
            }
            log::warn!(
                "dropping {} pending TUN downlinks ({} bytes) during shutdown",
                discarded_packets,
                discarded_bytes
            );
        }
    }

    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    pub async fn force_close_and_flush(
        &mut self,
        socket: &tokio::net::UdpSocket,
        out: &mut [u8],
        metrics: &Metrics,
        accept_loop: &AcceptLoop,
        reason: &'static [u8],
    ) {
        self.shutdown_all(reason, Some(metrics));
        let client_snapshots = Arc::clone(self.domain.client_snapshots());
        let uring_worker = self.uring_worker.clone();
        let addresses = self.take_key_addrs();
        for &addr in &addresses {
            let session_stats = self.domain.session_stats_by_remote(addr);
            let session_id = self.domain.session_id_by_remote(addr);
            if let Some(conn) = self.get_mut(&addr) {
                if let Err(error) = flush_live_server_outgoing(
                    socket,
                    addr,
                    conn,
                    out,
                    metrics,
                    &client_snapshots,
                    session_stats,
                    session_id,
                    uring_worker.as_deref(),
                )
                .await
                {
                    log::warn!("Failed to flush shutdown frame to {}: {}", addr, error);
                }
            }
        }
        self.restore_key_addrs(addresses);
        self.reconcile(accept_loop, metrics);
    }

    pub fn reconcile(&mut self, accept_loop: &AcceptLoop, metrics: &Metrics) {
        self.path_candidates.retain(|new_addr, old_addr| {
            self.clients.get(old_addr).is_some_and(|connection| {
                connection.conn.path_stats().next().is_some_and(|active| {
                    connection.conn.is_path_validation_pending(active.local_addr, *new_addr)
                })
            })
        });
        let closed_pending: Vec<(crate::transport::ConnectionId, IpAddr, String)> = self
            .clients
            .iter()
            .filter(|(_, connection)| connection.conn.is_closed())
            .filter_map(|(addr, connection)| {
                let conn_id = *connection.conn.source_id();
                self.qkey_auth
                    .get(&conn_id)
                    .filter(|state| !state.authed)
                    .map(|state| (conn_id, addr.ip(), state.key_id.clone()))
            })
            .collect();
        for (conn_id, ip, key_id) in closed_pending {
            if let Some(mut state) = self.remove_qkey_auth(conn_id.as_ref()) {
                complete_qkey_auth_state(
                    &self.auth_rate_limiter,
                    metrics,
                    &mut state,
                    crate::implementations::server::limits::AuthTerminal::Failed,
                );
                let source_ip = ip.to_string();
                crate::audit::audit_typed(
                    crate::audit::AuditEventType::AuthFailed,
                    crate::audit::AuditSeverity::Warning,
                    Some(&source_ip),
                    Some(&key_id),
                    crate::audit::AuditContext {
                        actor: crate::audit::AuditActor::Client,
                        target: crate::audit::AuditTarget::Qkey,
                        outcome: crate::audit::AuditOutcome::Denied,
                        reason: Some("qkey_auth_connection_closed"),
                    },
                    "QKey authentication connection closed before completion",
                );
            }
        }
        let closed_addrs =
            reconcile_live_clients(&mut self.clients, &mut self.qkey_auth, accept_loop, metrics);
        for addr in closed_addrs {
            let session_id = self.domain.session_id_by_remote(addr);
            self.dissociate_qkey_for_session(session_id);
            self.domain.remove_remote(addr);
            if let Some(router) = &self.shard_router {
                router.unregister(addr, self.shard_id);
            }
        }
        if let Some(router) = self.shard_router.clone() {
            let active_ids: std::collections::HashSet<crate::transport::ConnectionId> =
                self.clients.values().map(|conn| *conn.conn.source_id()).collect();
            router.sync_conn_ids(self.shard_id, &active_ids);
            self.domain.retain_snapshots_for_addrs(&router.addr_keyset());
        } else {
            self.domain.retain_snapshots_for_clients(&self.clients);
        }
        self.sync_active_metrics(metrics);
    }
}

#[cfg(test)]
mod migration_commit_tests {
    use super::*;

    #[test]
    fn server_rebind_commits_only_after_transport_path_validation() {
        let mut live_state = LiveServerState::try_new(ServerConfig::default())
            .unwrap_or_else(|error| panic!("live server state construction failed: {error}"));
        let accept_loop = AcceptLoop::new(AcceptConfig::default());
        let local_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let old_addr: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let new_addr: SocketAddr = "127.0.0.1:54322".parse().unwrap();
        let (session_id, _, _) = live_state.domain.accept(old_addr).expect("session");
        let mut transport =
            crate::transport::Config::new_with_version(crate::transport::PROTOCOL_VERSION)
                .expect("transport config");
        let mut connection = create_live_server_connection(
            local_addr,
            old_addr,
            &mut transport,
            StealthConfig::default(),
            FecConfig::default(),
            Arc::new(OptimizationManager::from_cfg(OptimizeConfig::default())),
            &crate::transport::ConnectionId::from_ref(b"migration-commit"),
        )
        .expect("server connection");
        connection.conn.migrate(local_addr, new_addr).expect("migration candidate");
        let (_, _, _, challenge) =
            connection.conn.pending_path_validation_for_test().expect("pending validation");
        let source_id = *connection.conn.source_id();
        live_state.clients.insert(old_addr, connection);
        live_state
            .pending_tun_downlinks
            .enqueue(old_addr, session_id, 1, vec![1], Instant::now())
            .expect("pending downlink");
        let mut routed_packet = [0u8; 64];
        let header_len = crate::transport::packet::format_short_header(
            source_id.as_ref(),
            false,
            &mut routed_packet,
        )
        .expect("short header");
        routed_packet[header_len] = 0;

        assert_eq!(
            live_state.handle_incoming_path_update(
                new_addr,
                &routed_packet[..header_len.saturating_add(1)],
            ),
            Some(old_addr)
        );
        assert!(live_state.clients.contains_key(&old_addr));
        assert!(!live_state.clients.contains_key(&new_addr));

        assert!(!live_state.reconcile_incoming_path_update(
            old_addr,
            new_addr,
            local_addr,
            &accept_loop,
        ));
        assert_eq!(live_state.path_candidates.get(&new_addr), Some(&old_addr));
        assert!(live_state.clients.contains_key(&old_addr));
        assert!(!live_state.clients.contains_key(&new_addr));
        assert_eq!(live_state.domain.session_id_by_remote(old_addr), Some(session_id));
        assert_eq!(live_state.domain.session_id_by_remote(new_addr), None);

        live_state
            .clients
            .get_mut(&old_addr)
            .expect("old registry key")
            .conn
            .receive_path_response_for_test(local_addr, new_addr, challenge);

        assert!(live_state.reconcile_incoming_path_update(
            old_addr,
            new_addr,
            local_addr,
            &accept_loop,
        ));
        assert!(!live_state.clients.contains_key(&old_addr));
        assert!(live_state.clients.contains_key(&new_addr));
        assert_eq!(live_state.domain.session_id_by_remote(old_addr), None);
        assert_eq!(live_state.domain.session_id_by_remote(new_addr), Some(session_id));
        let downlink = live_state
            .pending_tun_downlinks
            .pop_next(&std::collections::HashSet::new())
            .expect("rebound downlink");
        assert_eq!(downlink.target, new_addr);
    }

    #[test]
    fn server_rebind_rejects_conflicting_session_remote_without_mutating_domain() {
        let live_state = LiveServerState::try_new(ServerConfig::default())
            .unwrap_or_else(|error| panic!("live server state construction failed: {error}"));
        let first_addr: SocketAddr = "127.0.0.1:54331".parse().unwrap();
        let second_addr: SocketAddr = "127.0.0.1:54332".parse().unwrap();
        let (first_id, _, _) = live_state.domain.accept(first_addr).expect("first session");
        let (second_id, _, _) = live_state.domain.accept(second_addr).expect("second session");

        assert!(!live_state.domain.rebind_remote(first_addr, second_addr));
        assert_eq!(live_state.domain.session_id_by_remote(first_addr), Some(first_id));
        assert_eq!(live_state.domain.session_id_by_remote(second_addr), Some(second_id));
    }
}
