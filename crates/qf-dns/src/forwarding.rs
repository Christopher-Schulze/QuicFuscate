//! DNS forwarding and DoH transport owners.

use super::*;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};

/// How long the resolvers asked so far may stay silent before the next one is asked as well.
pub(super) const DNS_UPSTREAM_STAGGER: Duration = Duration::from_millis(250);

/// Handle a DNS query packet by forwarding it to an upstream resolver and
/// returning the response. This is the server-side path: plain DNS over UDP
/// to upstream resolvers.
///
/// Security: the response source IP is validated to match the upstream
/// resolver, preventing DNS amplification and response spoofing attacks.
/// The response is also size-limited to 4096 bytes (well above the typical
/// DNS UDP payload size of 512 bytes, accommodating EDNS0 but preventing
/// oversized amplification payloads).
pub fn forward_dns_query(query: &[u8], upstream: Ipv4Addr) -> std::io::Result<Vec<u8>> {
    validate_dns_query_size(query).map_err(dns_query_size_io_error)?;
    forward_dns_query_until(
        query,
        upstream_address(upstream),
        Instant::now() + DNS_FORWARDING_DEADLINE,
    )
}

pub(super) fn dns_query_size_io_error(error: DnsQuerySizeError) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, error.to_string())
}

pub(super) fn remaining_until(deadline: Instant) -> std::io::Result<Duration> {
    let now = Instant::now();
    match deadline.checked_duration_since(now) {
        Some(remaining) if !remaining.is_zero() => Ok(remaining),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "DNS forwarding deadline exceeded",
        )),
    }
}

/// Test-only counter of real cleartext-UDP upstream send attempts. Lets the
/// stealth-policy tests prove "zero UDP/53 left the host" without sniffing.
#[cfg(test)]
pub(super) static UDP_FALLBACK_ATTEMPTS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn upstream_address(upstream: Ipv4Addr) -> SocketAddr {
    SocketAddr::from((upstream, 53))
}

fn upstream_socket(deadline: Instant) -> std::io::Result<UdpSocket> {
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_write_timeout(Some(remaining_until(deadline)?))?;
    Ok(sock)
}

/// Ask one resolver. The socket is connected, so a resolver that refuses is
/// reported at once instead of after the deadline.
pub(super) fn forward_dns_query_until(
    query: &[u8],
    upstream: SocketAddr,
    deadline: Instant,
) -> std::io::Result<Vec<u8>> {
    #[cfg(test)]
    UDP_FALLBACK_ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let sock = upstream_socket(deadline)?;
    sock.connect(upstream)?;
    sock.send(query)?;
    receive_dns_response(&sock, upstream, query, deadline)
}

/// Ask several resolvers in order and return the first valid answer. The next
/// resolver is asked once the earlier ones have been silent for
/// [`DNS_UPSTREAM_STAGGER`]. Their late answers still count until the deadline.
pub(super) fn forward_dns_query_staggered(
    query: &[u8],
    upstreams: &[SocketAddr],
    deadline: Instant,
) -> std::io::Result<Vec<u8>> {
    let mut sock = upstream_socket(deadline)?;
    let mut asked = Vec::with_capacity(upstreams.len());
    let mut unanswered = 0usize;
    let mut last_error = None;
    for (index, upstream) in upstreams.iter().enumerate() {
        #[cfg(test)]
        UDP_FALLBACK_ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match sock.send_to(query, upstream) {
            Ok(_) => {
                asked.push(*upstream);
                unanswered += 1;
            }
            Err(error) => {
                log::debug!("DNS upstream {upstream} failed: {error}");
                last_error = Some(error);
            }
        }
        let is_last = index + 1 == upstreams.len();
        let wait_until =
            if is_last { deadline } else { deadline.min(Instant::now() + DNS_UPSTREAM_STAGGER) };
        while unanswered > 0 {
            match receive_dns_response_from_any(&sock, &asked, query, wait_until) {
                Ok(response) => return Ok(response),
                Err(error) => {
                    log::debug!("DNS upstreams {asked:?} failed: {error}");
                    match error.kind() {
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => break,
                        // Windows reports a refusing resolver on the shared
                        // socket. The other ones may still answer.
                        std::io::ErrorKind::ConnectionReset => unanswered -= 1,
                        // Too many invalid answers reached this port.
                        _ => {
                            sock = upstream_socket(deadline)?;
                            asked.clear();
                            unanswered = 0;
                        }
                    }
                    last_error = Some(error);
                    if !is_last {
                        break;
                    }
                }
            }
        }
        remaining_until(deadline)?;
    }
    Err(last_error.unwrap_or_else(|| std::io::ErrorKind::TimedOut.into()))
}

pub(super) fn receive_dns_response(
    sock: &UdpSocket,
    upstream: SocketAddr,
    query: &[u8],
    deadline: Instant,
) -> std::io::Result<Vec<u8>> {
    receive_dns_response_from_any(sock, &[upstream], query, deadline)
}

fn receive_dns_response_from_any(
    sock: &UdpSocket,
    upstreams: &[SocketAddr],
    query: &[u8],
    deadline: Instant,
) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; DNS_MESSAGE_MAX_SIZE + 1];
    let mut rejections = 0u32;
    loop {
        sock.set_read_timeout(Some(remaining_until(deadline)?))?;
        let (len, resp_addr) = sock.recv_from(&mut buf)?;
        // Reject responses from any source other than the asked resolvers.
        // This prevents DNS spoofing/amplification attacks where an attacker
        // sends a forged response from a different IP.
        if !upstreams.contains(&resp_addr) {
            rejections += 1;
            log::warn!(
                "DNS: rejecting response from {resp_addr} (expected {upstreams:?}) [{rejections}/{DNS_MAX_SPOOFED_REJECTIONS}]"
            );
            if rejections >= DNS_MAX_SPOOFED_REJECTIONS {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "DNS: too many spoofed responses from non-upstream sources",
                ));
            }
            continue;
        }
        if len > DNS_MESSAGE_MAX_SIZE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("DNS: upstream response exceeds {} bytes", DNS_MESSAGE_MAX_SIZE),
            ));
        }
        // The source address only proves who sent the datagram, not which question it
        // answers. A stale, misdirected, or forged response from the resolver's own
        // address must not satisfy this query, so bind it to the outstanding
        // transaction and question before it leaves the forwarding boundary. A
        // mismatch keeps waiting under the same bounded rejection budget, because the
        // legitimate answer may still be in flight.
        let response = buf.get(..len).unwrap_or(&[]);
        if let Err(reason) = match_response_to_query(query, response) {
            rejections += 1;
            log::warn!(
                "DNS: rejecting unmatched response from {resp_addr}: {reason} [{rejections}/{DNS_MAX_SPOOFED_REJECTIONS}]"
            );
            if rejections >= DNS_MAX_SPOOFED_REJECTIONS {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "DNS: too many responses that do not match the outstanding question",
                ));
            }
            continue;
        }
        buf.truncate(len);
        return Ok(buf);
    }
}

/// Build a shared `reqwest::Client` tuned for DoH resolution: short
/// timeouts, HTTPS-only, no redirects, rustls TLS backend. The client
/// owns a connection pool so reusing it across queries avoids a fresh
/// TLS handshake per DNS request. Cloning the returned client is cheap
/// (Arc bump) and shares the pool.
pub fn build_doh_client() -> Result<reqwest::Client, DnsProxyError> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .connect_timeout(std::time::Duration::from_secs(3))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| DnsProxyError::DohError(format!("HTTP client build failed: {e}")))
}

/// Addresses of public DoH servers, confirmed with their certificates on 2026-12-29.
fn public_doh_addresses(host: &str) -> &'static [&'static str] {
    match host {
        "cloudflare-dns.com" => {
            &["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]
        }
        "dns.google" => &["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
        "dns.quad9.net" => &["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
        _ => &[],
    }
}

/// Addresses for a DoH host name: the configured ones, else the known ones of a public
/// server, else those of the system resolver. The last one is a clear DNS query outside
/// the tunnel, so it needs permission.
fn doh_addresses(
    host: &str,
    port: u16,
    configured: &[std::net::IpAddr],
    allow_system_lookup: bool,
) -> Result<Vec<SocketAddr>, DnsProxyError> {
    let known: Vec<std::net::IpAddr> = if configured.is_empty() {
        public_doh_addresses(host).iter().filter_map(|address| address.parse().ok()).collect()
    } else {
        configured.to_vec()
    };
    if !known.is_empty() {
        return Ok(known.into_iter().map(|address| SocketAddr::new(address, port)).collect());
    }
    if !allow_system_lookup {
        return Err(DnsProxyError::ConfigError(format!(
            "looking up the DoH server {host:?} would send an open DNS query outside the tunnel; \
             write its addresses to stealth.doh_addresses"
        )));
    }
    let addresses: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|error| {
            DnsProxyError::ConfigError(format!(
                "could not resolve DoH endpoint host {host:?}: {error}"
            ))
        })?
        .collect();
    if addresses.is_empty() {
        return Err(DnsProxyError::ConfigError(format!(
            "DoH endpoint host resolved to no addresses: {host}"
        )));
    }
    Ok(addresses)
}

/// Browser whose DoH requests are imitated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DohBrowser {
    /// Chrome, Edge and every other browser on the Chromium network stack.
    Chromium,
    /// Firefox.
    Firefox,
}

/// What a DoH connection takes over from the browser of the tunnel.
#[derive(Clone, Debug)]
pub struct DohPersona {
    /// TLS cipher suite IDs in their order, TLS 1.3 only.
    pub ciphers: Vec<u16>,
    /// Key exchanges in their order. None keeps those of the TLS library.
    pub key_exchanges: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    /// Browser whose request headers are sent. Without one no name is sent at all.
    pub browser: Option<DohBrowser>,
}

/// Headers that a DoH request carries besides its media types.
///
/// Chromium names itself without a version (`net/dns/dns_http_attempt.cc`), Firefox removes its
/// name (`netwerk/dns/TRR.cpp`). Our own name would tell the resolver who uses this product, so
/// nothing is sent without a browser to imitate.
pub(super) fn doh_headers(browser: Option<DohBrowser>) -> reqwest::header::HeaderMap {
    use reqwest::header::{self, HeaderMap, HeaderName, HeaderValue};
    let headers: &[(HeaderName, &'static str)] = match browser {
        Some(DohBrowser::Chromium) => &[
            (header::ACCEPT_LANGUAGE, "*"),
            (header::USER_AGENT, "Chrome"),
            (header::ACCEPT_ENCODING, "identity"),
        ],
        Some(DohBrowser::Firefox) => {
            &[(header::CACHE_CONTROL, "no-store"), (header::ACCEPT_ENCODING, "")]
        }
        None => &[],
    };
    headers
        .iter()
        .map(|(name, value)| (name.clone(), HeaderValue::from_static(value)))
        .collect::<HeaderMap>()
}

/// Build a DoH client with static resolution overrides for each endpoint.
///
/// The overrides are deliberately resolved synchronously before a client-side
/// DNS proxy changes the host resolver. The URL hostname remains the TLS SNI
/// and HTTP authority, while the connection destination remains stable after
/// the local resolver becomes active.
///
/// `persona` carries the ciphers and key exchanges of the tunnel persona, mapped
/// onto a rustls `ClientConfig` via `use_preconfigured_tls`. `None` keeps the
/// plain reqwest rustls default. ALPN stays `h2` — the tunnel persona's `h3`
/// is a QUIC advertisement that no honest TCP-TLS client sends.
pub fn build_doh_client_for_endpoints(
    endpoints: &[String],
    addresses: &[std::net::IpAddr],
    allow_system_lookup: bool,
    persona: Option<&DohPersona>,
) -> Result<reqwest::Client, DnsProxyError> {
    if endpoints.is_empty() {
        return Err(DnsProxyError::ConfigError(
            "at least one DoH endpoint is required".to_string(),
        ));
    }
    if endpoints.len() > 8 {
        return Err(DnsProxyError::ConfigError(
            "at most eight DoH endpoints are supported".to_string(),
        ));
    }

    let mut builder = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .connect_timeout(std::time::Duration::from_secs(3))
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .default_headers(doh_headers(persona.and_then(|persona| persona.browser)));

    if let Some(persona) = persona {
        builder = builder.use_preconfigured_tls(persona_rustls_config(persona)?);
    }

    for endpoint in endpoints {
        let url = url::Url::parse(endpoint).map_err(|error| {
            DnsProxyError::ConfigError(format!("invalid DoH endpoint {endpoint:?}: {error}"))
        })?;
        if url.scheme() != "https" {
            return Err(DnsProxyError::ConfigError(format!(
                "DoH endpoint must use https: {endpoint}"
            )));
        }
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err(DnsProxyError::ConfigError(format!(
                "DoH endpoint contains unsupported credentials or fragment: {endpoint}"
            )));
        }
        let host = url.host_str().ok_or_else(|| {
            DnsProxyError::ConfigError(format!("DoH endpoint has no host: {endpoint}"))
        })?;
        let port = url.port_or_known_default().ok_or_else(|| {
            DnsProxyError::ConfigError(format!("DoH endpoint has no usable port: {endpoint}"))
        })?;
        if host.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        let addresses = doh_addresses(host, port, addresses, allow_system_lookup)?;
        builder = builder.resolve_to_addrs(host, &addresses);
    }

    builder
        .build()
        .map_err(|error| DnsProxyError::DohError(format!("HTTP client build failed: {error}")))
}

/// Build the rustls `ClientConfig` with the ciphers and key exchanges of the
/// tunnel persona (TODO-1058). The persona fixture only carries TLS 1.3 suites
/// (0x1301/0x1302/0x1303 in preference order), so the client offers exactly these
/// and no TLS 1.2. Every public DoH server speaks TLS 1.3. Unknown suite IDs are
/// skipped; a persona that maps to nothing is a configuration error.
pub(super) fn persona_rustls_config(
    persona: &DohPersona,
) -> Result<rustls::ClientConfig, DnsProxyError> {
    use rustls::crypto::ring as ring_provider;

    let mut provider = ring_provider::default_provider();
    let mapped: Vec<rustls::SupportedCipherSuite> = persona
        .ciphers
        .iter()
        .filter_map(|id| match *id {
            0x1301 => Some(rustls::CipherSuite::TLS13_AES_128_GCM_SHA256),
            0x1302 => Some(rustls::CipherSuite::TLS13_AES_256_GCM_SHA384),
            0x1303 => Some(rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
            _ => None,
        })
        .filter_map(|suite| {
            provider.cipher_suites.iter().find(|supported| supported.suite() == suite).copied()
        })
        .collect();
    if mapped.is_empty() {
        return Err(DnsProxyError::ConfigError(
            "DoH persona cipher list maps to no rustls-supported suite".to_string(),
        ));
    }
    provider.cipher_suites = mapped;
    if !persona.key_exchanges.is_empty() {
        provider.kx_groups.clone_from(&persona.key_exchanges);
    }

    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for error in &native.errors {
        log::debug!("DoH native root load warning: {error}");
    }
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err(DnsProxyError::ConfigError(
            "DoH persona TLS has no usable root certificates".to_string(),
        ));
    }

    let mut config = rustls::ClientConfig::builder_with_provider(provider.into())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| {
            DnsProxyError::ConfigError(format!("DoH persona TLS versions rejected: {error}"))
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // DoH rides HTTP/2 on TCP-TLS. The tunnel persona's `h3` ALPN is a QUIC
    // advertisement that no honest TCP client sends — `h2` is the functional
    // and fingerprint-correct choice here.
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

/// Handle a DNS query by resolving via DoH (client-side) using a caller-
/// supplied `reqwest::Client`. Sends the raw DNS query as
/// `application/dns-message` (RFC 8484) to the DoH endpoint via HTTP POST.
/// The response body is the raw DNS response packet.
///
/// The client is expected to be built via [`build_doh_client`] (or an
/// equivalent configuration) and reused across queries to benefit from
/// connection pooling and avoid a per-query TLS handshake.
pub async fn resolve_via_doh_with_client(
    query: &[u8],
    doh_endpoint: &str,
    client: &reqwest::Client,
) -> Result<Vec<u8>, DnsProxyError> {
    validate_dns_query_size(query).map_err(DnsProxyError::QuerySize)?;

    let mut response = client
        .post(doh_endpoint)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(query.to_vec())
        .send()
        .await
        .map_err(|e| DnsProxyError::DohError(format!("DoH request failed: {e}")))?;

    if !response.status().is_success() {
        return Err(DnsProxyError::DohError(format!(
            "DoH endpoint returned HTTP {}",
            response.status()
        )));
    }

    let content_type =
        response.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
    if !content_type.contains("application/dns-message") {
        return Err(DnsProxyError::DohError(format!(
            "DoH endpoint returned unexpected content-type: {content_type}"
        )));
    }

    validate_doh_content_length(response.content_length())?;
    let mut body = Vec::with_capacity(
        response
            .content_length()
            .and_then(|length| usize::try_from(length).ok())
            .unwrap_or(DNS_HEADER_SIZE),
    );
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| DnsProxyError::DohError(format!("DoH response read failed: {e}")))?
    {
        append_bounded_dns_response(&mut body, &chunk)?;
    }

    // Validate that the response is a valid DNS packet (at least 12-byte header).
    if body.len() < DNS_HEADER_SIZE {
        return Err(DnsProxyError::DohError("DoH response too short for DNS packet".into()));
    }

    // RFC 8484 sec. 4.2.1 says the ID "SHOULD be set to 0" in DoH, but
    // configured providers echo the query ID. Keep that correlation check
    // and bind it to the complete bounded question tuple; otherwise a
    // same-ID response for another query could cross this boundary.
    validate_doh_response_semantics(query, &body)?;

    Ok(body)
}

pub(super) fn validate_doh_content_length(
    content_length: Option<u64>,
) -> Result<(), DnsProxyError> {
    if let Some(length) = content_length {
        if length > DNS_MESSAGE_MAX_SIZE as u64 {
            return Err(DnsProxyError::ResponseTooLarge {
                actual: length,
                maximum: DNS_MESSAGE_MAX_SIZE,
            });
        }
    }
    Ok(())
}

pub(super) fn append_bounded_dns_response(
    body: &mut Vec<u8>,
    chunk: &[u8],
) -> Result<(), DnsProxyError> {
    let attempted_length = body.len().saturating_add(chunk.len());
    if attempted_length > DNS_MESSAGE_MAX_SIZE {
        return Err(DnsProxyError::ResponseTooLarge {
            actual: attempted_length as u64,
            maximum: DNS_MESSAGE_MAX_SIZE,
        });
    }
    body.extend_from_slice(chunk);
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct DnsQuestionIdentity {
    id: u16,
    qname: Vec<u8>,
    qtype: u16,
    qclass: u16,
}

fn parse_dns_question_identity(
    packet: &[u8],
    response: bool,
) -> Result<DnsQuestionIdentity, &'static str> {
    if packet.len() < DNS_HEADER_SIZE {
        return Err("DNS message is shorter than its header");
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let has_response_flag = flags & DNS_FLAG_QR != 0;
    if response {
        if !has_response_flag {
            return Err("response QR flag is not set");
        }
        if flags & DNS_FLAG_OPCODE_MASK != DNS_OPCODE_QUERY {
            return Err("DNS message uses an unsupported opcode");
        }
    } else if !valid_dns_query_flags(flags) {
        return Err("DNS query uses an unsupported flag combination");
    }

    let question_count = u16::from_be_bytes([packet[4], packet[5]]);
    if question_count != 1 {
        return Err("DNS message must contain exactly one question");
    }

    let (qname, question_end) = parse_canonical_dns_name(packet, DNS_HEADER_SIZE)
        .ok_or("DNS question name is malformed")?;
    let fields_end = question_end.checked_add(4).ok_or("DNS question field offset overflow")?;
    let fields = packet.get(question_end..fields_end).ok_or("DNS question fields are truncated")?;

    Ok(DnsQuestionIdentity {
        id,
        qname,
        qtype: u16::from_be_bytes([fields[0], fields[1]]),
        qclass: u16::from_be_bytes([fields[2], fields[3]]),
    })
}

/// Parse one bounded DNS name into a canonical, case-insensitive wire form.
///
/// The caller only uses this for the first question. The pointer rules still
/// reject forward references, reserved label prefixes, loops, and names above
/// the RFC 1035 255-byte wire limit. Answer and additional sections remain
/// opaque to preserve valid compression and EDNS records.
pub(super) fn parse_canonical_dns_name(packet: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let parsed = parse_dns_name(packet, start)?;
    let mut canonical = parsed.wire;
    let mut cursor = 0;
    while cursor < canonical.len() {
        let label_length = usize::from(canonical[cursor]);
        if label_length == 0 {
            break;
        }
        let label_start = cursor.checked_add(1)?;
        let label_end = label_start.checked_add(label_length)?;
        let label = canonical.get_mut(label_start..label_end)?;
        for byte in label {
            if byte.is_ascii_uppercase() {
                *byte += b'a' - b'A';
            }
        }
        cursor = label_end;
    }
    Some((canonical, parsed.end))
}

/// Why a response could not be bound to its outstanding query.
///
/// The variants separate the three cases a caller must not conflate: the query we
/// sent is unparseable (a local defect), the response is unparseable (a remote or
/// forged message), and a well-formed response that answers a different question.
#[derive(Debug)]
enum DnsResponseMismatch {
    QueryParse(&'static str),
    ResponseParse(&'static str),
    Mismatch(String),
}

impl std::fmt::Display for DnsResponseMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::QueryParse(reason) => write!(f, "query semantic validation failed: {reason}"),
            Self::ResponseParse(reason) => {
                write!(f, "response semantic validation failed: {reason}")
            }
            Self::Mismatch(detail) => f.write_str(detail),
        }
    }
}

/// Bind a response to the outstanding query by transaction ID and the complete
/// question tuple.
///
/// Source-address equality is not transaction authentication: a stale, misdirected,
/// or forged datagram can arrive from the configured resolver's address and answer a
/// different question. This is transport-neutral and owns that check for both the UDP
/// forwarder and DoH.
fn match_response_to_query(query: &[u8], response: &[u8]) -> Result<(), DnsResponseMismatch> {
    let expected =
        parse_dns_question_identity(query, false).map_err(DnsResponseMismatch::QueryParse)?;
    let actual =
        parse_dns_question_identity(response, true).map_err(DnsResponseMismatch::ResponseParse)?;

    if expected.id != actual.id {
        return Err(DnsResponseMismatch::Mismatch(format!(
            "response ID mismatch: expected {}, got {}",
            expected.id, actual.id
        )));
    }
    if expected.qname != actual.qname {
        return Err(DnsResponseMismatch::Mismatch("response QNAME mismatch".into()));
    }
    if expected.qtype != actual.qtype {
        return Err(DnsResponseMismatch::Mismatch(format!(
            "response QTYPE mismatch: expected {}, got {}",
            expected.qtype, actual.qtype
        )));
    }
    if expected.qclass != actual.qclass {
        return Err(DnsResponseMismatch::Mismatch(format!(
            "response QCLASS mismatch: expected {}, got {}",
            expected.qclass, actual.qclass
        )));
    }
    Ok(())
}

pub(super) fn validate_doh_response_semantics(
    query: &[u8],
    response: &[u8],
) -> Result<(), DnsProxyError> {
    match_response_to_query(query, response)
        .map_err(|reason| DnsProxyError::DohError(format!("DoH {reason}")))
}

/// Handle a DNS query by resolving via DoH (client-side). Convenience
/// wrapper around [`resolve_via_doh_with_client`] that builds a one-off
/// `reqwest::Client` per call. Suitable for standalone/test use; for
/// high-volume DNS proxying, build a client once with [`build_doh_client`]
/// and call [`resolve_via_doh_with_client`] directly.
pub async fn resolve_via_doh(query: &[u8], doh_endpoint: &str) -> Result<Vec<u8>, DnsProxyError> {
    validate_dns_query_size(query).map_err(DnsProxyError::QuerySize)?;
    let client = build_doh_client()?;
    resolve_via_doh_with_client(query, doh_endpoint, &client).await
}

pub(super) async fn resolve_via_doh_endpoints(
    query: &[u8],
    doh_endpoints: &[String],
    client: &reqwest::Client,
) -> Result<Vec<u8>, DnsProxyError> {
    resolve_via_doh_endpoints_until(
        query,
        doh_endpoints,
        client,
        tokio::time::Instant::now() + DNS_FORWARDING_DEADLINE,
    )
    .await
}

pub(super) async fn resolve_via_doh_endpoints_until(
    query: &[u8],
    doh_endpoints: &[String],
    client: &reqwest::Client,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, DnsProxyError> {
    validate_dns_query_size(query).map_err(DnsProxyError::QuerySize)?;
    let mut last_error = None;
    for endpoint in doh_endpoints {
        if tokio::time::Instant::now() >= deadline {
            return Err(DnsProxyError::DeadlineExceeded(DnsForwardingStage::Doh));
        }
        match tokio::time::timeout_at(
            deadline,
            resolve_via_doh_with_client(query, endpoint, client),
        )
        .await
        {
            Err(_) => return Err(DnsProxyError::DeadlineExceeded(DnsForwardingStage::Doh)),
            Ok(Ok(response)) => return Ok(response),
            Ok(Err(DnsProxyError::QuerySize(error))) => {
                return Err(DnsProxyError::QuerySize(error));
            }
            Ok(Err(error)) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(DnsProxyError::DeadlineExceeded(DnsForwardingStage::Doh));
                }
                last_error = Some(error.to_string());
            }
        }
    }
    Err(DnsProxyError::UpstreamError(format!(
        "all DoH endpoints failed{}",
        last_error.map(|error| format!(": {error}")).unwrap_or_default()
    )))
}

pub(super) async fn run_dns_blocking_with_deadline<T, F>(
    deadline: Instant,
    operation: F,
) -> Result<T, DnsProxyError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, DnsProxyError> + Send + 'static,
{
    // Native DNS socket deadlines stay in the blocking worker's std clock
    // domain. Tokio only receives the remaining duration, avoiding an
    // implicit Instant conversion at the async boundary.
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(DnsProxyError::DeadlineExceeded(DnsForwardingStage::Udp));
    }
    let task = tokio::task::spawn_blocking(operation);
    match tokio::time::timeout(remaining, task).await {
        Ok(Ok(result)) => result,
        Ok(Err(error)) => {
            Err(DnsProxyError::UpstreamError(format!("DNS forwarding worker failed: {error}")))
        }
        Err(_) => Err(DnsProxyError::DeadlineExceeded(DnsForwardingStage::Udp)),
    }
}

pub(super) async fn resolve_via_dns_upstreams_async(
    query: &[u8],
    upstream_resolvers: &[Ipv4Addr],
) -> Result<Vec<u8>, DnsProxyError> {
    validate_dns_query_size(query).map_err(DnsProxyError::QuerySize)?;
    let query = query.to_vec();
    let upstream_resolvers = upstream_resolvers.to_vec();
    let deadline = Instant::now() + DNS_FORWARDING_DEADLINE;
    run_dns_blocking_with_deadline(deadline, move || {
        resolve_via_dns_upstreams_until(&query, &upstream_resolvers, deadline)
    })
    .await
}

pub(super) fn resolve_via_dns_upstreams_until(
    query: &[u8],
    upstream_resolvers: &[Ipv4Addr],
    deadline: Instant,
) -> Result<Vec<u8>, DnsProxyError> {
    validate_dns_query_size(query).map_err(DnsProxyError::QuerySize)?;
    if upstream_resolvers.is_empty() {
        return Err(DnsProxyError::UpstreamError(
            "no DNS upstream resolvers are configured".to_string(),
        ));
    }

    let upstreams: Vec<SocketAddr> =
        upstream_resolvers.iter().copied().map(upstream_address).collect();
    let result = match upstreams.as_slice() {
        [upstream] => forward_dns_query_until(query, *upstream, deadline),
        _ => forward_dns_query_staggered(query, &upstreams, deadline),
    };
    result.map_err(|error| {
        if error.kind() == std::io::ErrorKind::TimedOut || Instant::now() >= deadline {
            return DnsProxyError::DeadlineExceeded(DnsForwardingStage::Udp);
        }
        DnsProxyError::UpstreamError(format!("all DNS upstream resolvers failed: {error}"))
    })
}

/// Resolve through plain DNS upstreams using the shared typed result contract.
/// A successful response is returned unchanged, including a genuine upstream
/// NXDOMAIN. Transport and configuration failures remain errors so callers can
/// synthesize SERVFAIL without confusing failure with a negative answer.
pub fn resolve_via_dns_upstreams(
    query: &[u8],
    upstream_resolvers: &[Ipv4Addr],
) -> Result<Vec<u8>, DnsProxyError> {
    validate_dns_query_size(query).map_err(DnsProxyError::QuerySize)?;
    resolve_via_dns_upstreams_until(
        query,
        upstream_resolvers,
        Instant::now() + DNS_FORWARDING_DEADLINE,
    )
}
