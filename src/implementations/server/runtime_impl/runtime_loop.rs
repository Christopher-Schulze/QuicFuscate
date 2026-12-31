use super::*;

impl ServerRuntime {
    pub(in crate::implementations::server) async fn run_loop(
        &mut self,
        runtime_config: &mut PreparedStandaloneRuntimeConfig,
    ) -> std::io::Result<()> {
        let profiles = runtime_config.profiles.clone();
        let profile_interval_secs = runtime_config.profile_interval_secs;
        let standalone_runtime_metadata = runtime_config.standalone_runtime_metadata.clone();
        let tun_enable = runtime_config.tun_enable;
        let fingerprint_profile = runtime_config.transport.fingerprint_profile();
        let dns_upstream_resolvers = Arc::new(self.server_config.dns_servers.clone());
        let dns_intercept_admission = self.live().live_state.dns_admission();
        if self.state != ServerState::Stopped {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "server runtime already started",
            ));
        }

        self.start()
            .map_err(|error| std::io::Error::other(format!("server loop start failed: {error}")))?;

        self.ensure_standalone_runtime_metadata(&standalone_runtime_metadata);
        let runtime_owner = self.stealth_runtime.clone();

        let metrics = self.standalone_metrics();
        let socket = self.socket();
        let local_addr = self.local_addr();
        let blocked_ips = self.blocked_ips().clone();
        let qkey_registry = self.qkey_registry().clone();
        let dns_intercept_workers = Arc::new(DnsInterceptWorkerOwner::new(Arc::clone(&metrics)));
        self.dns_intercept_workers = Some(Arc::clone(&dns_intercept_workers));
        let Some(mut admin_actions_rx) = self.live_mut().admin_actions_rx.take() else {
            if let Err(stop_error) = self.stop() {
                return Err(std::io::Error::other(format!(
                    "server admin action receiver unavailable; cleanup failed: {stop_error}"
                )));
            }
            return Err(std::io::Error::other("server admin action receiver unavailable"));
        };
        // Take the TUN uplink ingress (if any) for forwarding TUN->client
        // datagrams: reactor-integrated fd on unix, reader channel waves on
        // fd-less backends. A `Channel` variant carries its own parked
        // remainder (`pending`); the `Fd` variant reads frames directly.
        let mut tun_ingress =
            std::mem::replace(&mut self.live_mut().tun_ingress, ServerTunIngress::Closed);
        let tun_notify = self.live().tun_notify.clone();
        let tun_fault = self.live().tun_fault.clone();
        let tun_ctx = {
            let live = self.live();
            ServerTunContext {
                server_tun: live.server_tun.clone(),
                server_ips: ServerTunIps {
                    ipv4: live.server_tun_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
                    ipv6: live.server_tun_ipv6,
                },
                tun_reader_shutdown: live.tun_reader_shutdown.clone(),
                tun_fault: Arc::clone(&tun_fault),
                fingerprint_profile,
            }
        };
        if tun_enable {
            metrics.set_tun_data_plane_ready(tun_ingress.is_live());
        }
        let mut runtime_fault: Option<DataPlaneFault> = None;
        // Ingress datagram slots are recycled through `ingress_pool` so the
        // receive burst costs zero heap allocations once the pool is warm
        // (TODO-913). `batch` is reused across wakeups as well.
        let mut ingress_pool: Vec<Vec<u8>> = Vec::new();
        let mut batch: Vec<(Vec<u8>, usize, std::net::SocketAddr)> = Vec::new();
        // Heap-boxed scratch: a 64 KiB array inside the async state would
        // inflate the spawned future (TODO-925).
        let mut out = Box::new([0u8; LIVE_UDP_DATAGRAM_BUFFER_SIZE]);
        let mut housekeeping = HousekeepingTimer::new();
        let egress_wake = Arc::clone(&self.live().live_state.egress_wake);

        // Create shared 0-RTT anti-replay strike register if early data is enabled.
        if runtime_config.transport.is_early_data_enabled()
            && runtime_config.strike_register.is_none()
        {
            use crate::transport::anti_replay::{AntiReplayConfig, StrikeRegister};
            let ar_section = &runtime_config.anti_replay_section;
            if ar_section.enabled {
                let ar_config = AntiReplayConfig {
                    max_ticket_age: std::time::Duration::from_secs(ar_section.max_ticket_age_secs),
                    max_entries: ar_section.max_entries,
                    max_early_data_size: ar_section.max_early_data_size,
                    ..AntiReplayConfig::default()
                };
                let register = Arc::new(StrikeRegister::new(ar_config));
                runtime_config.transport.set_strike_register(register.clone());
                runtime_config.strike_register = Some(register);
                log::info!(
                    "[server] 0-RTT anti-replay strike register created \
                     (max_entries={}, replay_window={}s, max_early_data={}B)",
                    ar_section.max_entries,
                    ar_section.max_ticket_age_secs,
                    ar_section.max_early_data_size,
                );
            } else {
                log::warn!(
                    "[server] early data remains disabled because anti_replay.enabled=false"
                );
            }
        }

        let mut server_signals = match ServerSignals::install() {
            Ok(signals) => signals,
            Err(error) => {
                drop(tun_ingress);
                let live = self.live_mut();
                live.admin_actions_rx = Some(admin_actions_rx);
                live.service_signals.shutdown_all();
                if let Err(stop_error) = self.stop() {
                    return Err(std::io::Error::other(format!(
                        "{error}; server cleanup after signal handler installation failure failed: {stop_error}"
                    )));
                }
                return Err(error);
            }
        };

        if let Err(error) = start_runtime_profile_rotation_with_generation(
            &runtime_owner,
            runtime_config.stealth_config.clone(),
            profiles,
            profile_interval_secs,
            runtime_config.runtime_policy_generation.clone(),
        ) {
            drop(tun_ingress);
            self.live_mut().admin_actions_rx = Some(admin_actions_rx);
            self.live_mut().service_signals.shutdown_all();
            let shutdown_error = self.shutdown_stealth_runtime().await.err();
            let stop_error = self.stop().err();
            let detail = match (shutdown_error, stop_error) {
                (Some(shutdown), Some(stop)) => {
                    format!("{error}; stealth shutdown failed: {shutdown}; server cleanup failed: {stop}")
                }
                (Some(shutdown), None) => format!("{error}; stealth shutdown failed: {shutdown}"),
                (None, Some(stop)) => format!("{error}; server cleanup failed: {stop}"),
                (None, None) => error,
            };
            return Err(std::io::Error::other(detail));
        }

        let masque_relay_owner = self
            .server_config
            .masque_relay
            .enabled
            .then(|| {
                crate::implementations::server::masque_relay::MasqueRelayOwner::start(
                    self.server_config.masque_relay.clone(),
                )
            })
            .transpose()
            .map_err(std::io::Error::other)?
            .map(Arc::new);

        // Sharded dataplane (TODO-901): workers own socket RX/TX per
        // SO_REUSEPORT sibling; this loop keeps admin, signals, housekeeping
        // and TUN reads. `sharded` gates the local RX select arm.
        let sharded = self.live().shard_router.is_some();
        let shard_fault = self.live().shard_fault.clone();
        let shard_router = self.live().shard_router.clone();
        let mut shard_workers = self.spawn_shard_workers(
            runtime_config,
            &metrics,
            &dns_intercept_workers,
            &dns_upstream_resolvers,
            &dns_intercept_admission,
            &tun_ctx,
            tun_enable,
            masque_relay_owner.clone(),
        );

        #[cfg(unix)]
        {
            record_systemd_notification("READY=1", self::systemd::notify::ready());
            record_systemd_notification(
                "STATUS=Accepting connections",
                self::systemd::notify::status("Accepting connections"),
            );
        }
        #[cfg(unix)]
        // systemd owns this watchdog deadline; it must remain live during
        // protocol-clock freezes and runtime teardown.
        let watchdog_interval = self::systemd::notify::watchdog_interval();
        #[cfg(unix)]
        let mut next_watchdog = watchdog_interval.map(|interval| Instant::now() + interval);

        loop {
            housekeeping.bring_forward(&self.live().live_state);
            if let Err(fault) =
                flush_tun_writes(&self.live().live_state, tun_ctx.server_tun.as_ref(), &metrics)
            {
                runtime_fault.get_or_insert(fault);
                break;
            }
            tokio::select! {
                Some(action) = admin_actions_rx.recv() => {
                    self.handle_admin_action_with_runtime_reload(
                        action,
                        &metrics,
                        runtime_config,
                    );
                }
                signal = server_signals.recv() => {
                    match signal {
                        ServerSignalEvent::Shutdown(reason) => {
                            self.initiate_drain(reason);
                        }
                        #[cfg(unix)]
                        ServerSignalEvent::Reload => {
                            self.reload_standalone_runtime(runtime_config, "SIGHUP");
                            match crate::logging::reopen() {
                                Ok(()) => {
                                    log::info!(
                                        "SIGHUP reopened the operational log sink after configuration reload"
                                    );
                                    crate::audit::audit_typed(
                                        crate::audit::AuditEventType::AdminAction,
                                        crate::audit::AuditSeverity::Info,
                                        None,
                                        None,
                                        crate::audit::AuditContext {
                                            actor: crate::audit::AuditActor::System,
                                            target: crate::audit::AuditTarget::System,
                                            outcome: crate::audit::AuditOutcome::Succeeded,
                                            reason: Some("sighup_log_reopen"),
                                        },
                                        "SIGHUP reopened the operational log sink",
                                    );
                                }
                                Err(error) => {
                                    log::error!("SIGHUP log sink reopen failed: {}", error);
                                    crate::audit::audit_typed(
                                        crate::audit::AuditEventType::AdminAction,
                                        crate::audit::AuditSeverity::Warning,
                                        None,
                                        None,
                                        crate::audit::AuditContext {
                                            actor: crate::audit::AuditActor::System,
                                            target: crate::audit::AuditTarget::System,
                                            outcome: crate::audit::AuditOutcome::Failed,
                                            reason: Some("sighup_log_reopen_failed"),
                                        },
                                        &format!("SIGHUP log sink reopen failed: {error}"),
                                    );
                                }
                            }
                        }
                    }
                }
                batch_res = recv_datagram_batch(&socket, 64, &mut ingress_pool, &mut batch), if !sharded => {
                    match batch_res {
                        Ok(()) => {
                            // Loop-invariant handles bind once per wakeup instead
                            // of per datagram (TODO-915). `live_parts` mutably
                            // borrows `self`, so every `self`-derived binding
                            // must be taken first; `runtime_config` is a `&mut`
                            // parameter and can be reborrowed freely.
                            #[cfg(feature = "rate_limiter")]
                            let retry_token_manager =
                                self.live().live_state.retry_token_manager.clone();
                            #[cfg(not(feature = "rate_limiter"))]
                            let retry_token_manager = None;
                            let runtime_clock = self.clock.clone();
                            let crypto_config = self.engine_config.crypto.clone();
                            let stealth_runtime = runtime_owner.clone();
                            let stealth_config = runtime_config.stealth_config.clone();
                            let stealth_settings = runtime_config.stealth_settings.clone();
                            let fec_cfg_shared = runtime_config.fec_cfg_shared.clone();
                            let optimization_manager = Arc::clone(&self.optimization_manager);
                            let transport = &runtime_config.transport;
                            let runtime_policy_generation =
                                runtime_config.runtime_policy_generation.clone();
                            let runtime_parts = self.live_parts();
                            let client_snapshots = runtime_parts.live_state.client_snapshots().clone();
                            let auth_rate_limiter = runtime_parts.live_state.auth_rate_limiter.clone();
                            let revocation_manager =
                                Arc::clone(&runtime_parts.live_state.revocation_manager);
                            let mut ingress_bytes = 0u64;
                            let mut ingress_pkts = 0u64;
                            let mut received = ReceivedClients::new();
                            'batch: for (mut datagram, len, from) in batch.drain(..) {
                                // Process each drained datagram through the same
                                // serial stateful path as before (TODO-901 step 1:
                                // one wakeup amortized across the burst; the
                                // syscall layer no longer caps pps). `break 'one`
                                // replaces `continue` so the slot recycles into
                                // `ingress_pool` below (TODO-913).
                                'one: {
                                ingress_bytes += len as u64;
                                ingress_pkts += 1;

                                if blocked_ips.read().contains(&from.ip()) {
                                    metrics.record_connection_rejected();
                                    break 'one;
                                }
                                let version_negotiation = stateless_version_negotiation_response(
                                    &datagram[..len],
                                    transport.supported_versions(),
                                )
                                .ok()
                                .flatten();
                                #[cfg(feature = "rate_limiter")]
                                {
                                    use crate::implementations::server::ddos::IncomingDatagramAdmission;
                                    let established = runtime_parts
                                        .live_state
                                        .is_established_datagram(from, &datagram[..len]);
                                    match runtime_parts.live_state.admit_incoming_datagram(
                                        from,
                                        &datagram[..len],
                                        established,
                                        version_negotiation.is_none(),
                                        &metrics,
                                    ) {
                                        IncomingDatagramAdmission::Allow => {}
                                        IncomingDatagramAdmission::RetryValidated => {
                                            metrics.record_ddos_retry_validated();
                                        }
                                        IncomingDatagramAdmission::Drop(reason) => {
                                            metrics.record_ddos_drop(reason);
                                            break 'one;
                                        }
                                        IncomingDatagramAdmission::Retry(response) => {
                                            metrics.record_ddos_retry_issued();
                                            match socket.send_to(&response, from).await {
                                                Ok(sent) => metrics.record_egress_datagram(sent),
                                                Err(error) => {
                                                    log::warn!(
                                                        "failed to send QUIC Retry to {}: {}",
                                                        from,
                                                        error
                                                    );
                                                }
                                            }
                                            break 'one;
                                        }
                                    }
                                }
                                if runtime_parts.live_state.relay_probe(
                                    &socket,
                                    from,
                                    &datagram[..len],
                                    &qkey_registry,
                                    &stealth_settings,
                                ) {
                                    break 'one;
                                }
                                if let Some(response) = version_negotiation {
                                    match socket.send_to(&response, from).await {
                                        Ok(sent) => metrics.record_egress_datagram(sent),
                                        Err(error) => {
                                            log::warn!(
                                                "failed to send version negotiation to {}: {}",
                                                from,
                                                error
                                            );
                                        }
                                    }
                                    break 'one;
                                }

                                let runtime_client = match runtime_parts.live_state.acquire_runtime_client_with(
                                    from,
                                    &datagram[..len],
                                    runtime_parts.accept_loop,
                                    runtime_parts.accept_max_clients,
                                    &metrics,
                                    || {
                                        build_live_server_client_init(
                                            LiveClientBuildRequest {
                                                packet: &datagram[..len],
                                            local_addr,
                                            remote_addr: from,
                                            qkey_registry: qkey_registry.as_ref(),
                                            revocation_manager: revocation_manager.as_ref(),
                                            metrics: &metrics,
                                            stealth_config: &stealth_config,
                                            stealth_settings: &stealth_settings,
                                            fec_cfg_shared: &fec_cfg_shared,
                                            optimization_manager: &optimization_manager,
                                            transport_config: transport,
                                            runtime_policy_generation: &runtime_policy_generation,
                                            stealth_runtime: Some(stealth_runtime.clone()),
                                            auth_rate_limiter: auth_rate_limiter.clone(),
                                            retry_token_manager: retry_token_manager.clone(),
                                            clock: runtime_clock.clone(),
                                            crypto_config: &crypto_config,
                                        },
                                )
                            },
                            ) {
                                LiveClientAcquire::Ready(v) => {
                                    v
                                },
                                LiveClientAcquire::Backpressure => {
                                    tokio::time::sleep(runtime_parts.accept_loop.backpressure_delay()).await;
                                    break 'one;
                                }
                                LiveClientAcquire::Rejected => {
                                    break 'one;
                                }
                            };
                            let migration_from = runtime_client.migration_from;

                            let datagram_result = match process_live_server_client_datagram(
                                &socket,
                                local_addr,
                                from,
                                runtime_client,
                                &mut datagram[..len],
                                &mut out[..],
                                &metrics,
                                &client_snapshots,
                                runtime_parts.server_tun,
                                runtime_parts.server_ips,
                                &runtime_parts.assignment_settings,
                                tun_enable,
                                &dns_upstream_resolvers,
                                &dns_intercept_admission,
                                &dns_intercept_workers,
                                &runtime_parts.tun_fault,
                                &runtime_parts.tun_notify,
                                &runtime_parts.shutdown,
                                masque_relay_owner.as_deref(),
                                runtime_parts.uring_worker.as_deref(),
                            ).await {
                                Ok(result) => result,
                                Err(fault) => {
                                    runtime_fault = Some(fault);
                                    break 'batch;
                                }
                            };
                            if datagram_result.flush_pending {
                                note_received(&mut received, from);
                            }
                            if let Some(old_addr) = migration_from {
                                runtime_parts.live_state.reconcile_incoming_path_update(
                                    old_addr,
                                    from,
                                    local_addr,
                                    runtime_parts.accept_loop,
                                );
                            }
                            runtime_parts.live_state.commit_qkey_auth_result(
                                datagram_result.remove_auth_conn_id,
                                datagram_result.auth_result,
                                runtime_parts.accept_loop,
                                &metrics,
                            );
                            runtime_parts.live_state.drain_client_fanout(&metrics);
                                } // 'one
                                ingress_pool.push(datagram);
                            } // 'batch
                            if let Err(fault) = runtime_parts
                                .live_state
                                .flush_received_clients(&mut received, &socket, &mut out[..], &metrics)
                                .await
                            {
                                runtime_fault.get_or_insert(fault);
                            }
                            // Flush the burst's ingress counters in one atomic
                            // update per counter instead of four per packet
                            // (TODO-921).
                            crate::telemetry!(crate::telemetry::BYTES_RECEIVED.inc_by(ingress_bytes));
                            metrics.record_ingress_batch(ingress_bytes, ingress_pkts);
                        }
                        Err(e) => {
                            log::error!("Failed to read from socket: {}", e);
                        }
                    }
                }
                _ = housekeeping.tick() => {
                    dns_intercept_workers.observe_finished().await;
                    if let Some(fault) = tun_fault
                        .lock()
                        .clone()
                        .or_else(|| shard_fault.lock().clone())
                    {
                        runtime_fault = Some(fault);
                        break;
                    }
                    let runtime_parts = self.live_parts();
                    if let Err(fault) = runtime_parts.live_state
                        .run_housekeeping_tick(
                            &socket,
                            &mut out[..],
                            &metrics,
                            runtime_parts.accept_loop,
                        )
                        .await
                    {
                        runtime_fault = Some(fault);
                        break;
                    }
                    // Retry any downlinks that were deferred because a client's QUIC
                    // DATAGRAM queue was full, before reading new TUN frames.
                    if let Err(fault) = drain_pending_tun_downlinks(
                        &mut self.live_mut().live_state,
                        &mut out[..],
                        &socket,
                        &metrics,
                    ) {
                        runtime_fault = Some(fault);
                        break;
                    }

                    // Forward TUN->client: drain any packets from the TUN reader thread
                    // and route them to the correct client based on the destination IP
                    // in the IP packet header. Each client has a unique TUN IP from the
                    // server's IP pool, and we look up the session by client_ip to find
                    // the corresponding SocketAddr.
                    let more_tun = match drain_server_tun_packets(
                        &mut self.live_mut().live_state,
                        &tun_ctx,
                        shard_router.as_deref(),
                        &mut tun_ingress,
                        &mut out[..],
                        &socket,
                        &metrics,
                    ) {
                        Ok(more_tun) => more_tun,
                        Err(fault) => {
                            runtime_fault = Some(fault);
                            break;
                        }
                    };
                    if more_tun {
                        tun_notify.notify_one();
                    }
                    // Retry/final-flush any downlinks that were deferred during the
                    // TUN drain above.
                    if let Err(fault) = drain_pending_tun_downlinks(
                        &mut self.live_mut().live_state,
                        &mut out[..],
                        &socket,
                        &metrics,
                    ) {
                        runtime_fault = Some(fault);
                        break;
                    }

                    // Sweep expired entries from 0-RTT anti-replay strike register.
                    if let Some(ref sr) = runtime_config.strike_register {
                        sr.cleanup(self.clock.now());
                    }
                    #[cfg(unix)]
                    if let (Some(interval), Some(deadline)) =
                        (watchdog_interval, next_watchdog)
                    {
                        if Instant::now() >= deadline {
                            record_systemd_notification(
                                "WATCHDOG=1",
                                self::systemd::notify::watchdog(),
                            );
                            next_watchdog = Some(Instant::now() + interval);
                        }
                    }
                    if self.drain_complete() {
                        log::info!(
                            "Server drain complete (active_clients={}, elapsed_ms={})",
                            self.active_client_count(),
                            self.graceful_shutdown.elapsed().as_millis()
                        );
                        self.finish_drain(
                            &socket,
                            &mut out[..],
                            &metrics,
                            b"server_shutdown",
                        )
                        .await;
                        break;
                    }
                    housekeeping.rearm(&self.live().live_state);
                }
                () = egress_wake.notified() => {
                    if let Err(fault) = self
                        .live_mut()
                        .live_state
                        .flush_woken_clients(&socket, &mut out[..], &metrics)
                        .await
                    {
                        runtime_fault = Some(fault);
                        break;
                    }
                }
                // Uplink progress wait: fd readiness on the reactor path,
                // reader-wave notify on the channel path; `Closed` never
                // resolves so the arm stays parked.
                _ = tun_ingress.wait_progress(&tun_notify), if tun_enable && tun_ingress.is_live() => {
                    if let Some(fault) = tun_fault
                        .lock()
                        .clone()
                        .or_else(|| shard_fault.lock().clone())
                    {
                        runtime_fault = Some(fault);
                        break;
                    }
                    let more_tun = match drain_server_tun_packets(
                        &mut self.live_mut().live_state,
                        &tun_ctx,
                        shard_router.as_deref(),
                        &mut tun_ingress,
                        &mut out[..],
                        &socket,
                        &metrics,
                    ) {
                        Ok(more_tun) => more_tun,
                        Err(fault) => {
                            runtime_fault = Some(fault);
                            break;
                        }
                    };
                    if more_tun {
                        tun_notify.notify_one();
                    }
                    if let Err(fault) = drain_pending_tun_downlinks(
                        &mut self.live_mut().live_state,
                        &mut out[..],
                        &socket,
                        &metrics,
                    ) {
                        runtime_fault = Some(fault);
                        break;
                    }
                }
            }
        }

        drop(tun_ingress);
        self.live_mut().admin_actions_rx = Some(admin_actions_rx);
        // Hard-close dataplane shards before domain teardown: their clients
        // reference shared sessions, so CLOSE frames must flush first.
        if !shard_workers.is_empty() {
            self.shutdown_shard_workers(std::mem::take(&mut shard_workers), b"server_shutdown")
                .await;
        }
        let stealth_error = self.shutdown_stealth_runtime().await.err();
        let stop_error = self.stop().err();
        let relay_error = match masque_relay_owner {
            Some(owner) => match Arc::try_unwrap(owner) {
                Ok(owner) => owner.shutdown().await.err(),
                Err(_) => {
                    log::warn!(
                        "MASQUE relay owner still shared at teardown;                          dropping without manager join"
                    );
                    None
                }
            },
            None => None,
        };
        let mut cleanup_errors = Vec::new();
        if let Some(error) = stealth_error {
            cleanup_errors.push(format!("stealth shutdown failed: {error}"));
        }
        if let Some(error) = stop_error {
            cleanup_errors.push(format!("server shutdown failed: {error}"));
        }
        if let Some(error) = relay_error {
            cleanup_errors.push(format!("MASQUE relay shutdown failed: {error}"));
        }
        if let Some(fault) = runtime_fault {
            metrics.record_tun_data_plane_fault();
            let primary = std::io::Error::other(fault);
            return if cleanup_errors.is_empty() {
                Err(primary)
            } else {
                Err(std::io::Error::other(format!("{primary}; {}", cleanup_errors.join("; "))))
            };
        }
        if !cleanup_errors.is_empty() {
            return Err(std::io::Error::other(cleanup_errors.join("; ")));
        }

        Ok(())
    }
}
