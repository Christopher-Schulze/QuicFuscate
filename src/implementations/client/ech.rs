//! Encrypted Client Hello resolution for the shared outer hop (TODO-1064).
//!
//! ECH only conceals anything when the peer address is shared. A direct dial
//! to a dedicated VPN IP already identifies the service, so the TLS ClientHello
//! SNI adds nothing — ECH is therefore applied exclusively to the configured
//! MASQUE outer hop (or a configured circuit's entry hop), never to the
//! dedicated exit listener.
//!
//! The ECHConfigList comes from the hop's own DNS `HTTPS` record resolved over
//! the TODO-1058 DoH path — same persona, same endpoint. When the record has
//! no `ech` parameter the hop dials without ECH. The client never invents or
//! greases an ECH configuration.

use qf_dns::https_record::{build_https_query, read_https_answer, HttpsAnswer, HttpsService};
use qf_engine_types::EngineConfig;
use std::time::{Duration, Instant};

/// Bounded retry for the DoH HTTPS-record lookup — covers transient resolver
/// or network failures at startup without delaying the dial path.
const ECH_LOOKUP_ATTEMPTS: usize = 3;
/// Further questions if the records are found under another name.
const ECH_ALIAS_LOOKUPS: usize = 3;
/// Longest time that a lookup may delay a dial.
const ECH_LOOKUP_LIMIT: Duration = Duration::from_secs(4);
const ECH_LOOKUP_RETRY_DELAY: Duration = Duration::from_millis(250);

/// A key that a hop offered. The keys outlive the engine, because the desktop app builds a new one
/// for every connection.
struct KnownKey {
    hostname: String,
    key: Vec<u8>,
    valid_until: Instant,
}

/// More hops than one configuration can name.
const KNOWN_KEYS_MAX: usize = 16;

/// Known keys, the latest last.
#[derive(Default)]
struct KnownKeys(Vec<KnownKey>);

static KNOWN_KEYS: parking_lot::Mutex<KnownKeys> = parking_lot::Mutex::new(KnownKeys(Vec::new()));

impl KnownKeys {
    fn find(&self, hostname: &str) -> Option<&KnownKey> {
        self.0.iter().find(|known| known.hostname.eq_ignore_ascii_case(hostname))
    }

    fn forget(&mut self, hostname: &str) {
        self.0.retain(|known| !known.hostname.eq_ignore_ascii_case(hostname));
    }

    /// Takes in what a lookup found and returns the key to dial with.
    fn learn(&mut self, hostname: &str, lookup: KeyLookup, now: Instant) -> Option<Vec<u8>> {
        match lookup {
            KeyLookup::Found { key, ttl } => {
                log::info!(
                    "ECH offered to shared outer hop '{hostname}' ({} bytes, valid for {} s)",
                    key.len(),
                    ttl.as_secs()
                );
                self.forget(hostname);
                if self.0.len() == KNOWN_KEYS_MAX {
                    self.0.remove(0);
                }
                self.0.push(KnownKey {
                    hostname: hostname.to_string(),
                    key: key.clone(),
                    valid_until: now + ttl,
                });
                Some(key)
            }
            KeyLookup::NotOffered => {
                log::info!("ECH: '{hostname}' offers no key; dialing without ECH");
                self.forget(hostname);
                None
            }
            KeyLookup::Failed(error) => {
                let known = self.find(hostname).map(|known| known.key.clone());
                match known {
                    Some(_) => log::warn!(
                        "ECH: lookup for '{hostname}' failed ({error}); using the last known key"
                    ),
                    None => log::info!(
                        "ECH: lookup for '{hostname}' failed ({error}); dialing without ECH"
                    ),
                }
                known
            }
        }
    }
}

/// What a lookup found out about the ECH key of a hop.
#[derive(Debug)]
enum KeyLookup {
    Found {
        key: Vec<u8>,
        ttl: Duration,
    },
    /// The hop offers none. This is an answer, not a failure.
    NotOffered,
    Failed(String),
}

/// Make sure that the outer hop of `config` has the ECH key of its DNS `HTTPS` record.
///
/// Call this before a kill switch closes the way to the resolver. A key that is still valid needs no
/// lookup. If the lookup fails, the last known key stays: a hop that no longer accepts it refuses the
/// handshake, while a dial without a key would show the name of the hop to every observer. A hop
/// that never offered a key is dialed with a normal ClientHello.
///
/// Blocks for at most [`ECH_LOOKUP_LIMIT`].
pub fn refresh_outer_hop_ech(config: &mut EngineConfig) {
    let Some(hostname) = outer_hop_hostname(config) else { return };
    let now = Instant::now();
    let valid = KNOWN_KEYS
        .lock()
        .find(&hostname)
        .filter(|known| now < known.valid_until)
        .map(|known| known.key.clone());
    let key = match valid {
        Some(key) => Some(key),
        None => {
            let lookup = look_up_blocking(config, &hostname);
            KNOWN_KEYS.lock().learn(&hostname, lookup, now)
        }
    };
    if let Some(hop) = outer_hop_mut(config) {
        hop.ech_config_list = key;
    }
}

/// Put the keys of a refusal into `config`. Returns whether they are others than the refused ones.
pub(super) fn offer_keys_once(config: &mut EngineConfig, keys: Vec<u8>) -> bool {
    let Some(hop) = outer_hop_mut(config) else { return false };
    let refused = hop.ech_config_list.replace(keys);
    refused != hop.ech_config_list
}

fn look_up_blocking(config: &EngineConfig, hostname: &str) -> KeyLookup {
    // The caller may be on a thread of any runtime, which could not drive another one.
    let lookup = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|error| error.to_string())?;
                let limited = runtime.block_on(async {
                    tokio::time::timeout(ECH_LOOKUP_LIMIT, look_up_key(config, hostname)).await
                });
                // A lookup that is still blocked in the system resolver must not hold up the dial.
                runtime.shutdown_background();
                limited.map_err(|_| "timed out".to_string())
            })
            .join()
    });
    match lookup {
        Ok(Ok(lookup)) => lookup,
        Ok(Err(error)) => KeyLookup::Failed(error),
        Err(_) => KeyLookup::Failed("the lookup thread panicked".to_string()),
    }
}

async fn look_up_key(config: &EngineConfig, hostname: &str) -> KeyLookup {
    match look_up_service(config, hostname).await {
        Ok(Some(HttpsService { ech_config_list: Some(key), ttl, target, .. })) => {
            if let Some(target) = target.filter(|target| !target.eq_ignore_ascii_case(hostname)) {
                // The key belongs to that service. If the configured endpoint is another one, it
                // refuses the handshake, which reveals nothing.
                log::info!("ECH: the HTTPS record of '{hostname}' describes '{target}'");
            }
            KeyLookup::Found { key, ttl: Duration::from_secs(u64::from(ttl)) }
        }
        Ok(_) => KeyLookup::NotOffered,
        Err(error) => KeyLookup::Failed(error),
    }
}

async fn look_up_service(
    config: &EngineConfig,
    hostname: &str,
) -> Result<Option<HttpsService>, String> {
    let stealth = config
        .stealth
        .to_runtime_config(&config.fingerprint_rotation)
        .map_err(|error| error.to_string())?;
    let endpoint = stealth.doh_provider.trim().to_string();
    // Pinning the resolver may ask the system for its address, which blocks.
    let client = tokio::task::spawn_blocking(move || {
        super::dns_runtime::ClientDnsRuntime::prepare(&stealth)
            .map_err(|error| error.to_string())?
            .doh_client()
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|error| error.to_string())??;
    lookup_service(hostname, &endpoint, &client).await
}

/// Finds the HTTPS service record of `hostname`, following aliases that lead out of a response.
async fn lookup_service(
    hostname: &str,
    endpoint: &str,
    client: &reqwest::Client,
) -> Result<Option<HttpsService>, String> {
    let mut name = hostname.to_string();
    for _ in 0..=ECH_ALIAS_LOOKUPS {
        let query = build_https_query(&name, 0).ok_or_else(|| format!("invalid name '{name}'"))?;
        let response = resolve_with_retry(&query, endpoint, client).await?;
        match read_https_answer(&response, &name) {
            Ok(HttpsAnswer::Service(service)) => return Ok(Some(service)),
            Ok(HttpsAnswer::None) => return Ok(None),
            Ok(HttpsAnswer::Alias(target)) => name = target,
            Err(error) => return Err(format!("rejected response for '{name}': {error}")),
        }
    }
    Err("too many aliases".to_string())
}

/// A transient DoH failure at startup must not leave ECH off for the whole session when the hop
/// actually advertises a config: bounded retry, still fail-soft. A definitive answer is not retried
/// and a persistent resolver outage still dials a normal ClientHello.
async fn resolve_with_retry(
    query: &[u8],
    endpoint: &str,
    client: &reqwest::Client,
) -> Result<Vec<u8>, String> {
    let mut last_error = String::new();
    for attempt in 1..=ECH_LOOKUP_ATTEMPTS {
        match qf_dns::resolve_via_doh_with_client(query, endpoint, client).await {
            Ok(response) => return Ok(response),
            Err(error) => last_error = error.to_string(),
        }
        if attempt < ECH_LOOKUP_ATTEMPTS {
            tokio::time::sleep(ECH_LOOKUP_RETRY_DELAY).await;
        }
    }
    Err(format!("{last_error}, {ECH_LOOKUP_ATTEMPTS} attempts"))
}

/// Hostname for the outer hop's HTTPS record: the hop SNI is the authoritative
/// service name; the endpoint host is the fallback when no SNI is configured.
fn outer_hop_hostname(config: &EngineConfig) -> Option<String> {
    let hop = outer_hop_ref(config)?;
    let sni = hop.sni.trim();
    if !sni.is_empty() {
        return Some(sni.to_string());
    }
    hop.parsed_endpoint()
        .ok()
        .map(|endpoint| endpoint.host)
        .filter(|host| !host.trim().is_empty())
        .filter(|host| host.parse::<std::net::IpAddr>().is_err())
}

fn outer_hop_ref(config: &EngineConfig) -> Option<&qf_engine_types::HopConfig> {
    if config.connection.outer_hop != qf_engine_types::OuterHop::None {
        config.connection.outer_hop_relay.as_ref()
    } else {
        config.circuit.as_ref()?.hops.first()
    }
}

fn outer_hop_mut(config: &mut EngineConfig) -> Option<&mut qf_engine_types::HopConfig> {
    if config.connection.outer_hop != qf_engine_types::OuterHop::None {
        config.connection.outer_hop_relay.as_mut()
    } else {
        config.circuit.as_mut()?.hops.first_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qf_engine_types::{CircuitConfig, HopConfig, OuterHop, StealthMode};

    fn base_config() -> EngineConfig {
        let mut config = EngineConfig::default();
        config.engine.mode = qf_engine_types::EngineMode::Client;
        config.stealth.mode = StealthMode::Stealth;
        config
    }

    fn relay_hop(sni: &str, endpoint: &str) -> HopConfig {
        HopConfig {
            label: "edge".to_string(),
            endpoint: endpoint.to_string(),
            sni: sni.to_string(),
            role: qf_engine_types::HopRole::Relay,
            ..HopConfig::default()
        }
    }

    #[test]
    fn hostname_prefers_outer_hop_sni() {
        let mut config = base_config();
        config.connection.outer_hop = OuterHop::Masque;
        config.connection.outer_hop_relay =
            Some(relay_hop("relay.example.com", "203.0.113.5:4433"));
        assert_eq!(outer_hop_hostname(&config).as_deref(), Some("relay.example.com"));
    }

    #[test]
    fn hostname_falls_back_to_endpoint_host() {
        let mut config = base_config();
        config.connection.outer_hop = OuterHop::Masque;
        config.connection.outer_hop_relay = Some(relay_hop("", "relay.example.com:4433"));
        assert_eq!(outer_hop_hostname(&config).as_deref(), Some("relay.example.com"));
    }

    #[test]
    fn ip_literal_endpoint_is_no_ech_target() {
        // An IP literal has no DNS HTTPS record to look up — nothing to do.
        let mut config = base_config();
        config.connection.outer_hop = OuterHop::Masque;
        config.connection.outer_hop_relay = Some(relay_hop("", "203.0.113.5:4433"));
        assert!(outer_hop_hostname(&config).is_none());
    }

    #[test]
    fn circuit_entry_hop_is_the_ech_target() {
        let mut config = base_config();
        config.circuit = Some(CircuitConfig {
            hops: vec![
                relay_hop("entry.example.com", "entry.example.com:4433"),
                HopConfig {
                    label: "exit".to_string(),
                    endpoint: "exit.example.com:4433".to_string(),
                    sni: "exit.example.com".to_string(),
                    role: qf_engine_types::HopRole::Exit,
                    ..HopConfig::default()
                },
            ],
            ..CircuitConfig::default()
        });
        assert_eq!(outer_hop_hostname(&config).as_deref(), Some("entry.example.com"));

        let bytes = vec![1u8, 2, 3];
        outer_hop_mut(&mut config).expect("entry hop").ech_config_list = Some(bytes.clone());
        assert_eq!(
            config.circuit.as_ref().unwrap().hops[0].ech_config_list.as_deref(),
            Some(bytes.as_slice())
        );
        assert!(config.circuit.as_ref().unwrap().hops[1].ech_config_list.is_none());
    }

    #[test]
    fn a_failed_lookup_never_takes_a_known_key_away() {
        let now = Instant::now();
        let mut known = KnownKeys::default();
        let failed = || KeyLookup::Failed("blocked by the kill switch".to_string());
        let found = |key| KeyLookup::Found { key: vec![key], ttl: Duration::from_secs(60) };
        assert_eq!(known.learn("relay.example", failed(), now), None);

        assert_eq!(known.learn("relay.example", found(1), now), Some(vec![1]));
        assert_eq!(known.find("Relay.Example").unwrap().valid_until, now + Duration::from_secs(60));
        assert_eq!(known.learn("relay.example", failed(), now), Some(vec![1]));
        assert_eq!(known.learn("relay.example", found(2), now), Some(vec![2]));
        assert_eq!(known.learn("other.example", failed(), now), None);

        // Only the hop itself can take it back.
        assert_eq!(known.learn("relay.example", KeyLookup::NotOffered, now), None);
        assert_eq!(known.learn("relay.example", failed(), now), None);

        for number in 0..40 {
            known.learn(&format!("hop{number}.example"), found(3), now);
        }
        assert_eq!(known.0.len(), KNOWN_KEYS_MAX);
        assert!(known.find("hop39.example").is_some() && known.find("hop0.example").is_none());
    }

    #[test]
    fn keys_of_a_refusal_count_for_one_dial_and_are_not_remembered() {
        let mut config = base_config();
        assert!(!offer_keys_once(&mut config, vec![1]), "no hop uses ECH");
        config.connection.outer_hop = OuterHop::Masque;
        config.connection.outer_hop_relay = Some(relay_hop("refused.example", "203.0.113.5:4433"));
        outer_hop_mut(&mut config).unwrap().ech_config_list = Some(vec![1]);
        assert!(!offer_keys_once(&mut config, vec![1]), "the same key would be refused again");
        assert!(offer_keys_once(&mut config, vec![2]));
        assert_eq!(outer_hop_ref(&config).unwrap().ech_config_list, Some(vec![2]));
        assert!(KNOWN_KEYS.lock().find("refused.example").is_none());
    }

    #[test]
    fn a_valid_key_needs_no_lookup_and_an_expired_one_survives_a_dead_resolver() {
        const HOP: &str = "refresh-test.example.com";
        let mut config = base_config();
        // Nothing listens there, and the name is never looked up.
        config.stealth.doh_provider = Some("https://127.0.0.1:9/dns-query".to_string());
        config.connection.outer_hop = OuterHop::Masque;
        config.connection.outer_hop_relay = Some(relay_hop(HOP, "203.0.113.5:4433"));
        let started = Instant::now();
        let know = |seconds| {
            let found = KeyLookup::Found { key: vec![7], ttl: Duration::from_secs(seconds) };
            KNOWN_KEYS.lock().learn(HOP, found, started)
        };

        know(600);
        refresh_outer_hop_ech(&mut config);
        assert!(started.elapsed() < ECH_LOOKUP_RETRY_DELAY, "a lookup took place");
        assert_eq!(outer_hop_ref(&config).unwrap().ech_config_list, Some(vec![7]));

        // A new engine starts from a configuration without the key.
        outer_hop_mut(&mut config).unwrap().ech_config_list = None;
        know(0);
        refresh_outer_hop_ech(&mut config);
        assert!(started.elapsed() >= ECH_LOOKUP_RETRY_DELAY, "no lookup took place");
        assert_eq!(outer_hop_ref(&config).unwrap().ech_config_list, Some(vec![7]));
    }

    #[test]
    fn direct_dial_has_no_ech_target() {
        let config = base_config();
        assert!(outer_hop_hostname(&config).is_none());
    }
}
