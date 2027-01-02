//! Headless desktop-style E2E client.
//!
//! Uses the EngineConfig path (same as GUI) to validate QKey parsing,
//! token propagation, connect, stats snapshot, and clean disconnect.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use quicfuscate::engine::{
    qkey, EngineConfig, EngineState, FecMode, QuicFuscateEngine, Recovery, StealthMode,
};
use quicfuscate::interface::{
    open_native_tun, register_tun_factory, TunConfig, TunDevice, TunReadContract,
};

/// Writes the log to the file `QF_E2E_LOG` with the time in seconds and the thread.
struct TraceLog(Mutex<std::fs::File>);

impl log::Log for TraceLog {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            let time = std::time::UNIX_EPOCH.elapsed().unwrap_or_default().as_secs_f64();
            if let Ok(mut file) = self.0.lock() {
                let thread = std::thread::current().id();
                let _ = writeln!(file, "{time:.6} {thread:?} {}", record.args());
            }
        }
    }

    fn flush(&self) {}
}

fn parse_args() -> Result<(String, u64, u64, bool), String> {
    match parse_args_from(std::env::args().skip(1))? {
        Some(args) => Ok(args),
        None => std::process::exit(0),
    }
}

fn parse_u64_arg<I>(args: &mut I, flag: &str) -> Result<u64, String>
where
    I: Iterator<Item = String>,
{
    let value = args.next().ok_or_else(|| format!("missing value for {flag}"))?;
    if value.starts_with("--") {
        return Err(format!("missing value for {flag}"));
    }
    value.parse::<u64>().map_err(|_| format!("{flag} must be an unsigned integer"))
}

fn parse_args_from<I>(arguments: I) -> Result<Option<(String, u64, u64, bool)>, String>
where
    I: IntoIterator<Item = String>,
{
    let mut qkey_value: Option<String> = None;
    let mut timeout_ms: u64 = 8000;
    let mut hold_ms: u64 = 1500;
    let mut no_tun = false;

    let mut args = arguments.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--qkey" => qkey_value = args.next(),
            "--timeout-ms" => timeout_ms = parse_u64_arg(&mut args, "--timeout-ms")?,
            "--hold-ms" => hold_ms = parse_u64_arg(&mut args, "--hold-ms")?,
            "--no-tun" => {
                no_tun = true;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: qf-e2e-desktop --qkey QKEY [--timeout-ms MS] [--hold-ms MS] [--no-tun]"
                );
                return Ok(None);
            }
            other => return Err(format!("Unknown arg: {other}")),
        }
    }

    let qkey_value = qkey_value.ok_or_else(|| "missing --qkey".to_string())?;
    Ok(Some((qkey_value, timeout_ms, hold_ms, no_tun)))
}

fn map_stealth_mode(value: &str) -> StealthMode {
    match value.trim() {
        "off" => StealthMode::Off,
        "performance" => StealthMode::Performance,
        "stealth" => StealthMode::Stealth,
        "Stealth MAX" => StealthMode::StealthMax,
        "manual" => StealthMode::Manual,
        "dynamic" => StealthMode::Dynamic,
        _ => StealthMode::Dynamic,
    }
}

fn map_fec_mode(value: &str) -> FecMode {
    match value.trim().to_ascii_lowercase().as_str() {
        "off" => FecMode::Off,
        _ => FecMode::Auto,
    }
}

struct NullTun {
    name: String,
    mtu: u16,
    next_emit: Mutex<Instant>,
}

impl TunDevice for NullTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        let now = Instant::now();
        let mut next_emit = match self.next_emit.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if now >= *next_emit {
            let probe = b"qf-e2e-desktop-no-tun-probe";
            let len = probe.len().min(buf.len());
            buf[..len].copy_from_slice(&probe[..len]);
            *next_emit = now + Duration::from_millis(10);
            return Ok(len);
        }
        Err(std::io::Error::new(std::io::ErrorKind::WouldBlock, "no-tun mode"))
    }

    fn write(&self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }

    fn wait_readable(&self, shutdown: &AtomicBool) -> std::io::Result<bool> {
        std::thread::sleep(Duration::from_millis(10));
        Ok(!shutdown.load(Ordering::Acquire))
    }
}

/// The real device of this platform behind the interface that Wintun has: no descriptor, but a way to wait. It takes the
/// engine through the path of the Windows application.
struct WithoutDescriptor(Box<dyn TunDevice>);

impl TunDevice for WithoutDescriptor {
    fn name(&self) -> &str {
        self.0.name()
    }

    fn mtu(&self) -> u16 {
        self.0.mtu()
    }

    fn read_contract(&self) -> TunReadContract {
        TunReadContract::NonBlocking
    }

    fn set_mtu(&self, mtu: u16) -> std::io::Result<()> {
        self.0.set_mtu(mtu)
    }

    fn read(&self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }

    fn write(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }

    #[cfg(unix)]
    fn wait_readable(&self, shutdown: &AtomicBool) -> std::io::Result<bool> {
        let fd = self.0.raw_fd().ok_or(std::io::ErrorKind::Unsupported)?;
        while !shutdown.load(Ordering::Acquire) {
            let mut entry = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            // SAFETY: `entry` is one initialized element that outlives the call, and the device keeps `fd` open.
            if unsafe { libc::poll(&mut entry, 1, 100) } > 0 {
                return Ok(true);
            }
        }
        Ok(false)
    }

    #[cfg(not(unix))]
    fn wait_readable(&self, shutdown: &AtomicBool) -> std::io::Result<bool> {
        self.0.wait_readable(shutdown)
    }
}

/// Connect and disconnect as often as asked, each time with a new engine as the application does, and report what this
/// process still holds after each time.
fn connect_repeatedly(
    config: &EngineConfig,
    cycles: usize,
) -> Result<(), Box<dyn std::error::Error>> {
    for cycle in 1..=cycles {
        let mut engine = QuicFuscateEngine::new(config.clone())?;
        engine.start()?;
        engine.connect()?;
        // Long enough for the first traffic, and every other time before it.
        std::thread::sleep(Duration::from_millis(if cycle % 2 == 0 { 0 } else { 60 }));
        engine.disconnect()?;
        engine.stop()?;
        drop(engine);
        println!("cycle {cycle} {}", held_resources()?);
    }
    println!("finished");
    Ok(())
}

/// Open files, own threads and resident memory of this process, and how many threads have which name. The kernel lists its
/// helpers for io_uring here too. It starts and ends them as it likes, at most one for each thread that uses a ring.
fn held_resources() -> std::io::Result<String> {
    let files = std::fs::read_dir("/proc/self/fd")?.count();
    let mut names = std::collections::BTreeMap::<String, usize>::new();
    for task in std::fs::read_dir("/proc/self/task")? {
        // A thread may end between the two reads.
        if let Ok(name) = std::fs::read_to_string(task?.path().join("comm")) {
            *names.entry(name.trim().to_string()).or_default() += 1;
        }
    }
    let (kernel, own): (Vec<_>, Vec<_>) =
        names.iter().partition(|(name, _)| name.starts_with("iou-wrk-"));
    let count =
        |threads: Vec<(&String, &usize)>| -> usize { threads.iter().map(|(_, n)| **n).sum() };
    let (kernel, threads) = (count(kernel), count(own));
    let status = std::fs::read_to_string("/proc/self/status")?;
    let resident = status.lines().find_map(|line| line.strip_prefix("VmRSS:")).unwrap_or_default();
    let resident = resident.trim().trim_end_matches(" kB");
    Ok(format!("files={files} threads={threads} kib={resident} kernel={kernel} {names:?}"))
}

/// Connects with the configuration file `QF_E2E_CONFIG` and changes as often as asked between its two circuits, as the
/// button of the application does.
fn rotate_repeatedly(path: &str, changes: usize) -> Result<(), Box<dyn std::error::Error>> {
    let mut next = EngineConfig::from_file(path)?;
    let mut engine = QuicFuscateEngine::new(next.clone())?;
    engine.start()?;
    engine.connect()?;
    println!("connected {}", held_resources()?);
    for change in 1..=changes {
        std::thread::sleep(Duration::from_secs(2));
        std::mem::swap(&mut next.circuit, &mut next.alternate_circuit);
        let begin = Instant::now();
        engine.rotate_circuit(next.clone())?;
        println!(
            "change {change} ms={} standby={} {}",
            begin.elapsed().as_millis(),
            engine.prebuilt_circuit_diagnostics().is_some(),
            held_resources()?
        );
    }
    std::thread::sleep(Duration::from_secs(2));
    if let Some(reason) = engine.pending_connection_loss() {
        return Err(format!("the last circuit was lost: {reason:?}").into());
    }
    engine.disconnect()?;
    engine.stop()?;
    println!("finished");
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let (Ok(path), Ok(changes)) =
        (std::env::var("QF_E2E_CONFIG"), std::env::var("QF_E2E_CHANGES"))
    {
        return rotate_repeatedly(&path, changes.parse()?);
    }
    let (qkey_value, timeout_ms, hold_ms, no_tun) = parse_args().map_err(|e| {
        eprintln!("{e}");
        e
    })?;

    if let Some(path) = std::env::var_os("QF_E2E_LOG") {
        let log = TraceLog(Mutex::new(std::fs::File::create(path)?));
        log::set_boxed_logger(Box::new(log))?;
        log::set_max_level(log::LevelFilter::Info);
    }

    if no_tun {
        let _ = register_tun_factory(Box::new(|cfg: &TunConfig| {
            let name = cfg.name.clone().unwrap_or_else(|| "qf-null0".to_string());
            Ok(Box::new(NullTun { name, mtu: cfg.mtu, next_emit: Mutex::new(Instant::now()) }))
        }));
    } else if std::env::var_os("QF_E2E_WITHOUT_DESCRIPTOR").is_some() {
        let _ = register_tun_factory(Box::new(|cfg: &TunConfig| {
            let device = open_native_tun(cfg)
                .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
            Ok(Box::new(WithoutDescriptor(device)))
        }));
    }

    let qk = qkey::parse(&qkey_value).map_err(|e| format!("QKey parse failed: {e}"))?;

    let mut cfg = EngineConfig::default();
    cfg.connection.remote = qk.remote.clone();
    cfg.connection.sni = qk.sni.clone();
    cfg.connection.qkey_token = qk.token.clone();
    cfg.connection.qkey_id = Some(qkey::id(&qkey_value));
    cfg.connection.qkey_hidden_id = qk.hidden_id;
    if let Ok(path) = std::env::var("QF_E2E_CA_FILE") {
        cfg.connection.ca_file = path;
    }
    if let Ok(timeout) = std::env::var("QF_E2E_HEARTBEAT_MS") {
        cfg.security.heartbeat_timeout_ms = timeout.parse()?;
    }

    if let Some(ref stealth) = qk.stealth {
        cfg.stealth.mode = map_stealth_mode(stealth);
    }
    if let Some(ref fec) = qk.fec {
        cfg.fec.mode = map_fec_mode(fec);
    }

    // A null device cannot carry traffic, so the host keeps its own routes.
    cfg.interface.split_tunnel = no_tun;

    if let Ok(cycles) = std::env::var("QF_E2E_CYCLES") {
        return connect_repeatedly(&cfg, cycles.parse()?);
    }

    let mut engine = QuicFuscateEngine::new(cfg).map_err(|e| format!("engine init failed: {e}"))?;
    if let Err(e) = engine.start() {
        let msg = format!("{e}");
        if msg.contains("PermissionDenied") || msg.contains("Operation not permitted") {
            eprintln!("SKIP: TUN permission denied");
            std::process::exit(2);
        }
        return Err(format!("engine start failed: {msg}").into());
    }
    engine.connect().map_err(|e| format!("engine connect failed: {e}"))?;

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    while engine.state() != EngineState::Connected {
        if Instant::now() > deadline {
            return Err(format!("timeout waiting for connected state ({timeout_ms}ms)").into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let stats = engine.stats();
    println!(
        "connected bytes_sent={} packets_sent={} bytes_received={} packets_received={}",
        stats.bytes_sent, stats.packets_sent, stats.bytes_received, stats.packets_received
    );

    // The application looks after its connection in the same way, see `watch_connection` of its host.
    let end = Instant::now() + Duration::from_millis(hold_ms);
    let mut counters = [0; 2];
    while Instant::now() < end {
        std::thread::sleep(Duration::from_millis(250));
        let now = [
            quicfuscate::telemetry::IO_URING_OVERTAKEN.get(),
            quicfuscate::telemetry::TUN_MISSED_WAKEUPS.get(),
        ];
        if now != counters {
            counters = now;
            println!("overtaken {} missed {}", now[0], now[1]);
        }
        if let Some(reason) = engine.pending_connection_loss() {
            let message = engine.connection_loss_message().unwrap_or_default();
            let recovery = engine.recovery_after_loss(Instant::now());
            engine.service_connection_health()?;
            println!("lost {reason:?}, state {:?}, message {message}", engine.state());
            if engine.pending_connection_loss().is_some() {
                return Err("the loss is still pending after it was serviced".into());
            }
            if std::env::var_os("QF_E2E_RECOVER").is_some() && recover(&mut engine, recovery) {
                continue;
            }
            break;
        }
    }

    let stats = engine.stats();
    println!(
        "live rtt_us={} rtt_ms={} loss_ppm={} bytes_received={} fec_received={} fec_recovered={}",
        stats.rtt_us,
        stats.rtt_ms,
        stats.loss_ppm,
        stats.bytes_received,
        stats.fec_received_packets,
        stats.fec_recovered_packets
    );

    if engine.state() == EngineState::Connected {
        engine.disconnect().map_err(|e| format!("engine disconnect failed: {e}"))?;
    }
    if std::env::var_os("QF_E2E_STAY").is_some() {
        println!("stays");
        std::thread::sleep(end.saturating_duration_since(Instant::now()));
    }
    engine.stop().map_err(|e| format!("engine stop failed: {e}"))?;
    println!("disconnected");
    Ok(())
}

/// Connects again like the application. Returns whether that worked.
fn recover(engine: &mut QuicFuscateEngine, mut recovery: Option<Recovery>) -> bool {
    while let Some(attempts) = recovery {
        if !attempts.is_due(Instant::now()) {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        match engine.connect() {
            Ok(()) => {
                println!("recovered");
                return true;
            }
            Err(error) => println!("attempt failed: {error}"),
        }
        recovery = attempts.after_failure(Instant::now());
    }
    println!("not recovered");
    false
}

#[cfg(test)]
mod tests {
    use super::parse_args_from;

    fn arguments(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn probe_duration_flags_reject_malformed_values() {
        for flag in ["--timeout-ms", "--hold-ms"] {
            let result = parse_args_from(arguments(&[flag, "not-a-number"]));
            assert_eq!(result, Err(format!("{flag} must be an unsigned integer")));
        }
    }

    #[test]
    fn probe_duration_flags_reject_missing_values() {
        assert_eq!(
            parse_args_from(arguments(&["--timeout-ms"])),
            Err("missing value for --timeout-ms".to_owned())
        );
        assert_eq!(
            parse_args_from(arguments(&["--hold-ms", "--timeout-ms", "1"])),
            Err("missing value for --hold-ms".to_owned())
        );
    }

    #[test]
    fn probe_duration_flags_accept_zero_and_preserve_last_value() {
        let parsed =
            parse_args_from(arguments(&["--qkey", "test", "--timeout-ms", "0", "--hold-ms", "0"]))
                .unwrap()
                .unwrap();
        assert_eq!(parsed.1, 0);
        assert_eq!(parsed.2, 0);

        let parsed = parse_args_from(arguments(&[
            "--qkey",
            "test",
            "--timeout-ms",
            "1",
            "--timeout-ms",
            "2",
            "--hold-ms",
            "3",
            "--hold-ms",
            "4",
        ]))
        .unwrap()
        .unwrap();
        assert_eq!(parsed.1, 2);
        assert_eq!(parsed.2, 4);
    }
}
