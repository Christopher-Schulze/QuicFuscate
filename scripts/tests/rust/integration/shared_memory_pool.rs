//! A process owns one packet pool, so memory does not grow by a pool per client.
//!
//! Pool numbers and resident memory are process-wide values. Both checks need a
//! process of their own and run one after the other.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use quicfuscate::core::QuicFuscateConnection;
use quicfuscate::engine::{EngineConfig, EngineError};
use quicfuscate::error::ConnectionError;
use quicfuscate::fec::FecConfig;
use quicfuscate::implementations::client::ClientRuntime;
use quicfuscate::optimize::{global_pool, MemoryPool, OptimizationManager};
use quicfuscate::stealth::StealthConfig;
use quicfuscate::telemetry;
use quicfuscate::transport::packet::parse_header;
use quicfuscate::transport::{Config, ConnectionId, PROTOCOL_VERSION};

static PROCESS_VALUES: Mutex<()> = Mutex::new(());

const MIB: f64 = 1024.0 * 1024.0;

/// Counts the live heap bytes of this process. Resident memory alone proves little:
/// a system under memory pressure compresses or swaps idle pages.
struct CountingAllocator;

static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn resident_mib() -> f64 {
    telemetry::update_memory_usage();
    telemetry::MEMORY_USAGE_BYTES.load(Ordering::Relaxed) as f64 / MIB
}

fn next_pool_id() -> usize {
    MemoryPool::new(1, 2_048).id()
}

/// A client and its server connection after a complete handshake.
fn idle_connection(
    index: usize,
    optimization_manager: &Arc<OptimizationManager>,
) -> (QuicFuscateConnection, QuicFuscateConnection) {
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 4433));
    let client_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 20_000 + index as u16));
    let mut client_config = Config::new_with_version(PROTOCOL_VERSION).expect("client config");
    client_config.verify_peer(false);
    let mut server_config = Config::new_with_version(PROTOCOL_VERSION).expect("server config");
    let mut client = QuicFuscateConnection::new_client(
        "localhost",
        client_addr,
        server_addr,
        client_config,
        StealthConfig::default(),
        FecConfig::product_default(),
        Arc::clone(optimization_manager),
        None,
        None,
        false,
    )
    .expect("client connection");
    let mut server: Option<QuicFuscateConnection> = None;
    let mut packet = [0u8; 2048];
    for _ in 0..2_000 {
        while let Ok(length @ 1..) = client.send(&mut packet) {
            let server = server.get_or_insert_with(|| {
                let (header, _) = parse_header(&packet[..length], 0).expect("client Initial");
                QuicFuscateConnection::new_server(
                    &ConnectionId::from_ref(&(index as u128 + 1).to_be_bytes()),
                    Some(&ConnectionId::from_ref(&header.dcid)),
                    server_addr,
                    client_addr,
                    &mut server_config,
                    StealthConfig::default(),
                    FecConfig::product_default(),
                    Arc::clone(optimization_manager),
                )
                .expect("server connection")
            });
            let received = server.recv(&packet[..length]);
            assert!(matches!(received, Ok(_) | Err(ConnectionError::Done)), "{received:?}");
        }
        if let Some(server) = server.as_mut() {
            while let Ok(length @ 1..) = server.send(&mut packet) {
                let received = client.recv(&packet[..length]);
                assert!(matches!(received, Ok(_) | Err(ConnectionError::Done)), "{received:?}");
            }
        }
        match server {
            Some(server) if client.conn.is_established() && server.conn.is_established() => {
                return (client, server);
            }
            _ => std::thread::sleep(std::time::Duration::from_millis(1)),
        }
    }
    panic!("handshake {index} did not complete");
}

#[test]
fn a_client_runtime_with_stealth_and_connection_creates_one_pool() {
    let _guard = PROCESS_VALUES.lock().unwrap_or_else(|error| error.into_inner());
    global_pool();
    let occupied = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("occupied UDP port");
    let mut config = EngineConfig::default();
    config.connection.local = occupied.local_addr().expect("occupied address").to_string();

    let before = next_pool_id();
    let mut runtime = ClientRuntime::new(config).expect("client runtime");
    // `ClientRuntime::connect` hands this pool to the TUN device.
    let runtime_pool = runtime.pool().id();
    runtime.start().expect("stealth subsystem");
    // The connection exists before its socket fails to bind.
    let error = runtime.connect().expect_err("the UDP port is occupied");
    assert!(matches!(&error, EngineError::Io(text) if text.contains("UDP bind")), "{error:?}");
    let after = next_pool_id();
    runtime.stop().expect("client stop");

    assert_eq!((runtime_pool, after), (before + 1, before + 2));
}

#[test]
fn a_hundred_idle_clients_stay_below_200_mib() {
    let _guard = PROCESS_VALUES.lock().unwrap_or_else(|error| error.into_inner());
    // An empty file selects the bundled roots. Reading the macOS keychain takes half a
    // second for each of the hundred clients.
    std::env::set_var("SSL_CERT_FILE", "/dev/null");
    let baseline = LIVE_BYTES.load(Ordering::Relaxed);
    let optimization_manager = Arc::new(OptimizationManager::new_with_config(1024, 65_536));
    let pool = optimization_manager.memory_pool();
    let unused = pool.accounting_snapshot();

    let mut connections = Vec::new();
    let mut heap_mib = 0.0;
    for clients in [1, 10, 100] {
        while connections.len() < clients {
            connections.push(idle_connection(connections.len(), &optimization_manager));
        }
        heap_mib = LIVE_BYTES.load(Ordering::Relaxed).saturating_sub(baseline) as f64 / MIB;
        println!(
            "{clients} idle clients: {heap_mib:.1} MiB heap, process resident {:.1} MiB",
            resident_mib()
        );
    }
    assert_eq!(pool.accounting_snapshot(), unused, "idle connections must hold no block");
    assert!(heap_mib < 200.0, "100 idle clients need {heap_mib:.1} MiB");
}
