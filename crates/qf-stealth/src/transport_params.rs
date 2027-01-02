//! Browser transport-parameter fixtures (TODO-1047).
//!
//! `fixtures/transport_params.toml` is the single source for the QUIC
//! transport-parameter block emitted in Initial and for the flow-control
//! values applied to the internal transport configuration. It is loaded and
//! checked once at first use. What passes can be sent without further checks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use serde::Deserialize;

use crate::profiles::BrowserProfile;

/// Why a fixture or a parameter block is not usable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportParamError {
    /// The fixture file is no valid TOML or has fields of a wrong type.
    Syntax(String),
    /// The named entry of a fixture is missing, unknown, listed twice or outside its range.
    Missing(String),
    Unknown(String),
    Repeated(String),
    OutOfRange(String),
    /// A parameter block ends inside a parameter.
    Truncated,
    /// A parameter block carries this identifier twice (RFC 9000, section 7.4).
    Duplicate(u64),
    /// The given parameter is not exactly one `version_information`.
    NotVersionInformation,
}

impl std::fmt::Display for TransportParamError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Syntax(error) => write!(formatter, "unreadable fixture: {error}"),
            Self::Missing(name) => write!(formatter, "fixture lacks '{name}'"),
            Self::Unknown(name) => write!(formatter, "fixture has the unknown entry '{name}'"),
            Self::Repeated(name) => write!(formatter, "fixture lists '{name}' twice"),
            Self::OutOfRange(name) => write!(formatter, "fixture value '{name}' is out of range"),
            Self::Truncated => write!(formatter, "transport parameters end too early"),
            Self::Duplicate(id) => write!(formatter, "transport parameter {id:#x} appears twice"),
            Self::NotVersionInformation => {
                write!(formatter, "expected one version_information parameter")
            }
        }
    }
}

impl std::error::Error for TransportParamError {}

/// Browser engine family a transport-parameter fixture describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineFamily {
    /// Chromium QUIC stack (Chrome, Edge).
    Chromium,
    /// Firefox/neqo QUIC stack.
    Firefox,
    /// WebKit QUIC stack (Safari).
    WebKit,
}

impl EngineFamily {
    /// Maps a browser persona to its engine fixture.
    pub fn from_browser(browser: BrowserProfile) -> Self {
        match browser {
            BrowserProfile::Chrome | BrowserProfile::Edge => Self::Chromium,
            BrowserProfile::Firefox => Self::Firefox,
            BrowserProfile::Safari => Self::WebKit,
        }
    }
}

/// Handshake connection IDs authenticated by the TLS transport-parameter block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeConnectionIds {
    Client { initial_source: Vec<u8> },
    Server { initial_source: Vec<u8>, original_destination: Vec<u8>, retry_source: Option<Vec<u8>> },
}

impl HandshakeConnectionIds {
    pub fn client(initial_source: &[u8]) -> Self {
        Self::Client { initial_source: initial_source.to_vec() }
    }

    pub fn server(
        initial_source: &[u8],
        original_destination: &[u8],
        retry_source: Option<&[u8]>,
    ) -> Self {
        Self::Server {
            initial_source: initial_source.to_vec(),
            original_destination: original_destination.to_vec(),
            retry_source: retry_source.map(<[u8]>::to_vec),
        }
    }

    pub fn initial_source(&self) -> &[u8] {
        match self {
            Self::Client { initial_source } | Self::Server { initial_source, .. } => initial_source,
        }
    }
}

/// Flow-control values shared between the wire fixture and the runtime
/// transport configuration. Applying the same struct to both paths makes a
/// drift between advertised and internal parameters impossible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportParamValues {
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: u64,
    pub initial_max_streams_uni: u64,
    pub max_idle_timeout_ms: u64,
}

/// Where a client lists the reserved version that keeps servers tolerant (RFC 9368).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ReservedVersion {
    First,
    Random,
    /// Behind the real ones, where the transport puts it.
    #[default]
    Last,
}

#[derive(Debug, Deserialize)]
struct FixtureFile {
    #[allow(dead_code)]
    snapshot: String,
    chrome: FixtureEntry,
    firefox: FixtureEntry,
    safari: FixtureEntry,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct FixtureEntry {
    provenance: String,
    captured_at: String,
    browser_version: String,
    source: String,
    randomize_order: bool,
    /// So many of the first parameters start at a random one of them and go round.
    #[serde(default)]
    rotated_params: usize,
    #[serde(default)]
    grease_tp: bool,
    #[serde(default)]
    grease_value_len_max: usize,
    #[serde(default)]
    version_information: bool,
    #[serde(default)]
    reserved_version: ReservedVersion,
    #[serde(default)]
    initial_layout: crate::InitialLayout,
    #[serde(default)]
    random_first_packet_number: bool,
    /// UDP payload of the first packets, if it is more than the minimum of 1200 bytes.
    #[serde(default)]
    initial_datagram_len: usize,
    /// Shortest and longest connection ID that the browser invents for the server.
    #[serde(default)]
    initial_destination_connection_id_len: Option<[usize; 2]>,
    #[serde(default)]
    initial_source_connection_id_len: Option<usize>,
    #[serde(flatten)]
    values: BTreeMap<String, toml::Value>,
    sends: Vec<String>,
    absent: Vec<String>,
    notes: Option<String>,
    #[serde(default)]
    cipher_suites: Vec<String>,
    #[serde(default)]
    supported_groups: Vec<String>,
    #[serde(default)]
    key_share_groups: Vec<String>,
    #[serde(default)]
    alpn: Vec<String>,
    #[serde(default)]
    signature_algorithms: Vec<String>,
    #[serde(default)]
    extension_order: Vec<String>,
}

/// One parameter that an engine sends, ready for the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SentParam {
    SourceConnectionId,
    VersionInformation,
    /// The smaller one of this value and what the path carries.
    MaxUdpPayload(u64),
    Fixed {
        id: u64,
        value: Vec<u8>,
    },
}

/// Parsed and checked fixture for one engine family.
#[derive(Debug)]
pub struct TransportParamFixture {
    provenance: String,
    captured_at: String,
    browser_version: String,
    source: String,
    randomize_order: bool,
    rotated_params: usize,
    grease_tp: bool,
    grease_value_len_max: usize,
    reserved_version: ReservedVersion,
    initial_layout: crate::InitialLayout,
    random_first_packet_number: bool,
    initial_datagram_len: usize,
    source_id_len: Option<usize>,
    destination_id_len: Option<[usize; 2]>,
    values: BTreeMap<String, u64>,
    flow_control: TransportParamValues,
    sent: Vec<SentParam>,
    sends: Vec<String>,
    absent: Vec<String>,
    notes: Option<String>,
    cipher_suites: Vec<u16>,
    supported_groups: Vec<u16>,
    key_share_groups: Vec<u16>,
    alpn: Vec<String>,
    signature_algorithms: Vec<u16>,
    extension_order: Option<Vec<u16>>,
}

impl TransportParamFixture {
    /// How the fixture values were established.
    pub fn provenance(&self) -> &str {
        &self.provenance
    }

    /// Date the fixture was captured or sourced (`YYYY-MM-DD`).
    pub fn captured_at(&self) -> &str {
        &self.captured_at
    }

    /// Browser version the fixture describes.
    pub fn browser_version(&self) -> &str {
        &self.browser_version
    }

    /// Documented source of the values.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Free-form provenance notes, if present.
    pub fn notes(&self) -> Option<&str> {
        self.notes.as_deref()
    }

    /// How the engine cuts its ClientHello into frames.
    pub fn initial_layout(&self) -> crate::InitialLayout {
        self.initial_layout
    }

    /// Number of the first packet of a connection. Everybody can read it.
    pub fn first_packet_number(&self, random: &mut dyn rand::RngCore) -> u64 {
        if !self.random_first_packet_number {
            return 0;
        }
        // Firefox: 1 to 32, and one time in eight a multiple of 32 up to 992 on top.
        let [low, high, ..] = random.next_u32().to_le_bytes();
        u64::from(low & 0x1f) + (u64::from(high.saturating_sub(224)) << 5) + 1
    }

    /// UDP payload of the first packets of the engine, or 0 for the minimum.
    pub fn initial_datagram_len(&self) -> usize {
        self.initial_datagram_len
    }

    /// Lengths of the connection IDs that a connection of this engine starts with, its own and the one it invents for the
    /// server, or nothing while no capture shows them.
    pub fn connection_id_lens(&self, random: &mut dyn rand::RngCore) -> Option<(usize, usize)> {
        let [shortest, longest] = self.destination_id_len?;
        // Firefox prefers short ones: two halves of a random byte combined, never less than the shortest.
        let byte = random.next_u32() as usize & 0xff;
        let drawn = 5 + (byte & (byte >> 4));
        Some((self.source_id_len?, drawn.clamp(shortest, longest)))
    }

    /// Captured ClientHello cipher-suite list and order.
    pub fn cipher_suites(&self) -> &[u16] {
        &self.cipher_suites
    }

    /// Captured supported-groups list and order. The provider intersects
    /// this with groups rustls can mint key shares for.
    pub fn supported_groups(&self) -> &[u16] {
        &self.supported_groups
    }

    /// Captured key-share groups (which groups carried real shares).
    pub fn key_share_groups(&self) -> &[u16] {
        &self.key_share_groups
    }

    /// Captured ALPN protocol list.
    pub fn alpn(&self) -> &[String] {
        &self.alpn
    }

    /// Captured signature-algorithm list and order.
    pub fn signature_algorithms(&self) -> &[u16] {
        &self.signature_algorithms
    }

    /// Captured ClientHello extension order, when the fixture recorded one.
    /// Documentary only: rustls emits its own fixed extension order.
    pub fn extension_order(&self) -> Option<&[u16]> {
        self.extension_order.as_deref()
    }

    /// Numeric parameter values keyed by transport-parameter name.
    pub fn values(&self) -> &BTreeMap<String, u64> {
        &self.values
    }

    /// Parameter names the engine advertises, in canonical order.
    pub fn sends(&self) -> &[String] {
        &self.sends
    }

    /// Parameter names the engine does not advertise.
    pub fn absent(&self) -> &[String] {
        &self.absent
    }

    /// Whether the engine permutes parameter order per connection.
    pub fn randomizes_order(&self) -> bool {
        self.randomize_order
    }

    /// Whether the engine inserts a GREASE transport parameter.
    pub fn sends_grease_tp(&self) -> bool {
        self.grease_tp
    }

    /// Flow-control values shared by wire emission and internal config.
    pub fn flow_control(&self) -> TransportParamValues {
        self.flow_control
    }
}

/// Wire identifier of each transport parameter we can encode.
fn tp_wire_id(name: &str) -> Option<u64> {
    Some(match name {
        "max_idle_timeout" => 0x01,
        "max_udp_payload_size" => 0x03,
        "initial_max_data" => 0x04,
        "initial_max_stream_data_bidi_local" => 0x05,
        "initial_max_stream_data_bidi_remote" => 0x06,
        "initial_max_stream_data_uni" => 0x07,
        "initial_max_streams_bidi" => 0x08,
        "initial_max_streams_uni" => 0x09,
        "ack_delay_exponent" => 0x0a,
        "max_ack_delay" => 0x0b,
        "disable_active_migration" => 0x0c,
        "active_connection_id_limit" => 0x0e,
        "initial_source_connection_id" => 0x0f,
        "version_information" => 0x11,
        "reset_stream_at" => 0x1d,
        "max_datagram_frame_size" => 0x20,
        "grease_quic_bit" => 0x2ab2,
        "google_connection_options" => 0x3128,
        "min_ack_delay" => 0xff02_de1a,
        "apple_ff080808" => 0xff08_0808,
        _ => return None,
    })
}

/// RFC 9000 section 16 variable-length integer encoding.
fn put_varint(out: &mut Vec<u8>, value: u64) {
    if value < 0x40 {
        out.push(value as u8);
    } else if value < 0x4000 {
        out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes());
    } else if value < 0x4000_0000 {
        out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn put_param(out: &mut Vec<u8>, id: u64, value: &[u8]) {
    put_varint(out, id);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

/// Reserved GREASE transport-parameter identifier space (RFC 9000 section
/// 18.1): identifiers of the form `31 * N + 27`.
fn grease_tp_id(random: u64) -> u64 {
    31 * (random % ((1u64 << 57) - 1)) + 27
}

/// RFC 9000 section 16 variable-length integer decoding.
pub fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = (first & 0x3f) as u64;
    for &byte in &buf[1..len] {
        value = (value << 8) | byte as u64;
    }
    Some((value, len))
}

/// The value of a fully framed `version_information` parameter.
fn version_information_value(framed: &[u8]) -> Result<Vec<u8>, TransportParamError> {
    match decode_transport_params(framed)?.as_slice() {
        // The chosen version and a list of whole ones.
        [(0x11, value)] if !value.is_empty() && value.len().is_multiple_of(4) => Ok(value.clone()),
        _ => Err(TransportParamError::NotVersionInformation),
    }
}

/// The fixture of an engine family. It is part of the program, and a test checks it.
pub fn transport_param_fixture(family: EngineFamily) -> &'static TransportParamFixture {
    static PARSED: OnceLock<[TransportParamFixture; 3]> = OnceLock::new();
    let [chrome, firefox, safari] = PARSED.get_or_init(|| {
        parse_fixtures(include_str!("../fixtures/transport_params.toml"))
            .expect("the embedded transport_params.toml must be valid")
    });
    match family {
        EngineFamily::Chromium => chrome,
        EngineFamily::Firefox => firefox,
        EngineFamily::WebKit => safari,
    }
}

fn parse_fixtures(text: &str) -> Result<[TransportParamFixture; 3], TransportParamError> {
    let file: FixtureFile =
        toml::from_str(text).map_err(|error| TransportParamError::Syntax(error.to_string()))?;
    Ok([convert_entry(file.chrome)?, convert_entry(file.firefox)?, convert_entry(file.safari)?])
}

fn parse_hex_list(raw: &[String]) -> Result<Vec<u16>, TransportParamError> {
    let parse = |item: &String| {
        item.strip_prefix("0x")
            .and_then(|digits| u16::from_str_radix(digits, 16).ok())
            .ok_or_else(|| TransportParamError::OutOfRange(item.clone()))
    };
    raw.iter().map(parse).collect()
}

/// Smallest and largest legal value of a numeric parameter (RFC 9000, section 18.2).
fn legal_range(name: &str) -> std::ops::RangeInclusive<u64> {
    const VARINT_MAX: u64 = (1 << 62) - 1;
    match name {
        "max_udp_payload_size" => 1200..=65_527,
        "initial_max_streams_bidi" | "initial_max_streams_uni" => 0..=1 << 60,
        "ack_delay_exponent" => 0..=20,
        "max_ack_delay" => 0..=(1 << 14) - 1,
        "active_connection_id_limit" => 2..=VARINT_MAX,
        _ => 0..=VARINT_MAX,
    }
}

fn parse_value(name: &str, raw: &toml::Value) -> Result<u64, TransportParamError> {
    raw.as_integer()
        .and_then(|number| u64::try_from(number).ok())
        .filter(|number| legal_range(name).contains(number))
        .ok_or_else(|| TransportParamError::OutOfRange(name.to_string()))
}

/// Resolve one name of `sends`. Everything that the wire needs must be there.
fn sent_param(
    name: &str,
    values: &BTreeMap<String, u64>,
    google_connection_options: Option<&[u8]>,
) -> Result<SentParam, TransportParamError> {
    let id = tp_wire_id(name).ok_or_else(|| TransportParamError::Unknown(name.to_string()))?;
    let missing = || TransportParamError::Missing(name.to_string());
    Ok(match name {
        "initial_source_connection_id" => SentParam::SourceConnectionId,
        "version_information" => SentParam::VersionInformation,
        "max_udp_payload_size" => SentParam::MaxUdpPayload(*values.get(name).ok_or_else(missing)?),
        "grease_quic_bit" | "reset_stream_at" | "disable_active_migration" => {
            SentParam::Fixed { id, value: Vec::new() }
        }
        "google_connection_options" => {
            SentParam::Fixed { id, value: google_connection_options.ok_or_else(missing)?.to_vec() }
        }
        _ => {
            let mut value = Vec::new();
            put_varint(&mut value, *values.get(name).ok_or_else(missing)?);
            SentParam::Fixed { id, value }
        }
    })
}

/// Lengths that a fixture may set beside the parameters.
fn check_lengths(entry: &FixtureEntry) -> Result<(), TransportParamError> {
    /// More would not look like any browser and could push the block out of the first packets.
    const GREASE_VALUE_MAX: usize = 64;
    let own = entry.initial_source_connection_id_len;
    let invented = entry.initial_destination_connection_id_len;
    for (name, is_legal) in [
        ("grease_value_len_max", entry.grease_value_len_max <= GREASE_VALUE_MAX),
        (
            "initial_datagram_len",
            entry.initial_datagram_len == 0 || (1200..=1500).contains(&entry.initial_datagram_len),
        ),
        ("initial_source_connection_id_len", own.is_none_or(|len| len <= 20)),
        ("rotated_params", entry.rotated_params <= entry.sends.len()),
        // RFC 9000, section 7.2: at least eight bytes that nobody can guess.
        (
            "initial_destination_connection_id_len",
            invented.is_none_or(|[shortest, longest]| {
                8 <= shortest && shortest <= longest && longest <= 20
            }),
        ),
    ] {
        if !is_legal {
            return Err(TransportParamError::OutOfRange(name.to_string()));
        }
    }
    if own.is_some() != invented.is_some() {
        return Err(TransportParamError::Missing("initial connection ID lengths".to_string()));
    }
    Ok(())
}

fn convert_entry(entry: FixtureEntry) -> Result<TransportParamFixture, TransportParamError> {
    check_lengths(&entry)?;
    let mut values = BTreeMap::new();
    let mut google_connection_options = None;
    for (name, raw) in &entry.values {
        if tp_wire_id(name).is_none() {
            return Err(TransportParamError::Unknown(name.clone()));
        }
        if name == "google_connection_options" {
            let text = raw.as_str().ok_or_else(|| TransportParamError::OutOfRange(name.clone()))?;
            google_connection_options = Some(text.as_bytes());
        } else {
            values.insert(name.clone(), parse_value(name, raw)?);
        }
    }
    let mut named = BTreeSet::new();
    for name in entry.sends.iter().chain(&entry.absent) {
        if !named.insert(name) {
            return Err(TransportParamError::Repeated(name.clone()));
        }
    }
    let sent = entry
        .sends
        .iter()
        .map(|name| sent_param(name, &values, google_connection_options))
        .collect::<Result<Vec<_>, _>>()?;
    if entry.version_information != sent.contains(&SentParam::VersionInformation) {
        return Err(TransportParamError::Missing("version_information".to_string()));
    }
    let value = |name: &str| {
        values.get(name).copied().ok_or_else(|| TransportParamError::Missing(name.to_string()))
    };
    let flow_control = TransportParamValues {
        initial_max_data: value("initial_max_data")?,
        initial_max_stream_data_bidi_local: value("initial_max_stream_data_bidi_local")?,
        initial_max_stream_data_bidi_remote: value("initial_max_stream_data_bidi_remote")?,
        initial_max_stream_data_uni: value("initial_max_stream_data_uni")?,
        initial_max_streams_bidi: value("initial_max_streams_bidi")?,
        initial_max_streams_uni: value("initial_max_streams_uni")?,
        max_idle_timeout_ms: value("max_idle_timeout")?,
    };
    let extension_order = parse_hex_list(&entry.extension_order)?;
    Ok(TransportParamFixture {
        provenance: entry.provenance,
        captured_at: entry.captured_at,
        browser_version: entry.browser_version,
        source: entry.source,
        randomize_order: entry.randomize_order,
        rotated_params: entry.rotated_params,
        grease_tp: entry.grease_tp,
        grease_value_len_max: entry.grease_value_len_max,
        reserved_version: entry.reserved_version,
        initial_layout: entry.initial_layout,
        random_first_packet_number: entry.random_first_packet_number,
        initial_datagram_len: entry.initial_datagram_len,
        source_id_len: entry.initial_source_connection_id_len,
        destination_id_len: entry.initial_destination_connection_id_len,
        values,
        flow_control,
        sent,
        sends: entry.sends,
        absent: entry.absent,
        notes: entry.notes,
        cipher_suites: parse_hex_list(&entry.cipher_suites)?,
        supported_groups: parse_hex_list(&entry.supported_groups)?,
        key_share_groups: parse_hex_list(&entry.key_share_groups)?,
        alpn: entry.alpn,
        signature_algorithms: parse_hex_list(&entry.signature_algorithms)?,
        extension_order: (!extension_order.is_empty()).then_some(extension_order),
    })
}

/// Move the reserved version of a `version_information` value, which starts with the chosen version, to where the browser
/// lists it. The order of the real versions stays.
fn place_reserved_version(
    value: &mut Vec<u8>,
    place: ReservedVersion,
    random: &mut dyn rand::RngCore,
) {
    let (versions, _) = value.as_chunks::<4>();
    let mut versions = versions.to_vec();
    let is_reserved = |version: &[u8; 4]| version.iter().all(|byte| byte & 0x0f == 0x0a);
    let Some(from) = versions.iter().skip(1).position(is_reserved) else { return };
    let reserved = versions.remove(from + 1);
    let to = match place {
        ReservedVersion::First => 1,
        ReservedVersion::Random => 1 + random.next_u32() as usize % versions.len(),
        ReservedVersion::Last => versions.len(),
    };
    versions.insert(to, reserved);
    *value = versions.concat();
}

/// Encodes the fixture-driven transport-parameter block for one connection.
///
/// * `path_max_udp_payload` is the concrete MTU/path budget of this hop; when
///   the fixture advertises `max_udp_payload_size`, the emitted value is the
///   minimum of both caps.
/// * `connection_ids` supplies mandatory role-specific CIDs from the actual
///   handshake, independently of persona fixture membership.
/// * `version_information` carries the already-encoded version_information
///   parameter (parameter id + length + value) and is appended when the
///   fixture advertises it.
/// * `random` supplies per-connection entropy for GREASE and ordering.
///
/// Returns the wire-format parameter block (without the outer extension
/// framing), or an error if `version_information` is not exactly that parameter.
pub fn encode_transport_params(
    family: EngineFamily,
    path_max_udp_payload: u64,
    connection_ids: &HandshakeConnectionIds,
    version_information: &[u8],
    random: &mut dyn rand::RngCore,
) -> Result<Vec<u8>, TransportParamError> {
    let fixture = transport_param_fixture(family);
    let mut entries: Vec<(u64, Vec<u8>)> = Vec::with_capacity(fixture.sent.len() + 3);
    let mut initial_source_emitted = false;

    let mut versions = match version_information {
        [] => None,
        framed => Some(version_information_value(framed)?),
    };
    if let (Some(value), HandshakeConnectionIds::Client { .. }) = (&mut versions, connection_ids) {
        place_reserved_version(value, fixture.reserved_version, random);
    }

    for param in &fixture.sent {
        match param {
            SentParam::SourceConnectionId => {
                entries.push((0x0f, connection_ids.initial_source().to_vec()));
                initial_source_emitted = true;
            }
            SentParam::VersionInformation => {
                entries.extend(versions.take().map(|value| (0x11, value)));
            }
            SentParam::MaxUdpPayload(limit) => {
                let mut value = Vec::new();
                put_varint(&mut value, (*limit).min(path_max_udp_payload));
                entries.push((0x03, value));
            }
            SentParam::Fixed { id, value } => entries.push((*id, value.clone())),
        }
    }

    if fixture.rotated_params > 1 {
        let start = random.next_u32() as usize % fixture.rotated_params;
        entries[..fixture.rotated_params].rotate_left(start);
    }
    // A browser without this list speaks version 1 only. Our servers refuse another version without it.
    if let Some(value) = versions.filter(|value| !value.starts_with(&1u32.to_be_bytes())) {
        entries.push((0x11, value));
    }

    if !initial_source_emitted {
        entries.push((0x0f, connection_ids.initial_source().to_vec()));
    }
    if let HandshakeConnectionIds::Server { original_destination, retry_source, .. } =
        connection_ids
    {
        entries.push((0x00, original_destination.clone()));
        if let Some(retry_source) = retry_source {
            entries.push((0x10, retry_source.clone()));
        }
    }

    // Per-connection GREASE transport parameter at a random position, when
    // the engine emits one.
    if fixture.grease_tp {
        let mut draw = [0u8; 8];
        random.fill_bytes(&mut draw);
        let id = grease_tp_id(u64::from_be_bytes(draw));
        let mut value = vec![0u8; usize::from(draw[7]) % (fixture.grease_value_len_max + 1)];
        random.fill_bytes(&mut value);
        let position = (draw[0] as usize) % (entries.len() + 1);
        entries.insert(position, (id, value));
    }

    // Chrome permutes the parameter order per connection (Fisher-Yates).
    if fixture.randomize_order && entries.len() > 1 {
        for i in (1..entries.len()).rev() {
            let mut draw = [0u8; 8];
            random.fill_bytes(&mut draw);
            let j = (u64::from_be_bytes(draw) as usize) % (i + 1);
            entries.swap(i, j);
        }
    }

    let mut out = Vec::with_capacity(
        entries.len() * 8 + connection_ids.initial_source().len() + version_information.len(),
    );
    for (id, value) in entries {
        put_param(&mut out, id, &value);
    }
    Ok(out)
}

/// Decodes a wire-format transport-parameter block into `(id, value)` pairs
/// in wire order.
pub fn decode_transport_params(encoded: &[u8]) -> Result<Vec<(u64, Vec<u8>)>, TransportParamError> {
    fn take_varint(rest: &mut &[u8]) -> Result<u64, TransportParamError> {
        let (value, len) = read_varint(rest).ok_or(TransportParamError::Truncated)?;
        *rest = &rest[len..];
        Ok(value)
    }
    let mut out: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut rest = encoded;
    while !rest.is_empty() {
        let id = take_varint(&mut rest)?;
        let len = take_varint(&mut rest)?;
        let (value, after) = usize::try_from(len)
            .ok()
            .and_then(|len| rest.split_at_checked(len))
            .ok_or(TransportParamError::Truncated)?;
        if out.iter().any(|(other, _)| *other == id) {
            return Err(TransportParamError::Duplicate(id));
        }
        out.push((id, value.to_vec()));
        rest = after;
    }
    Ok(out)
}

/// Applies the fixture flow-control values to a fingerprint profile. Called
/// during profile construction so every persona carries the fixture numbers.
pub fn apply_to_fingerprint(profile: &mut crate::fingerprint_profile::FingerprintProfile) {
    let values =
        transport_param_fixture(EngineFamily::from_browser(profile.browser)).flow_control();
    profile.initial_max_data = values.initial_max_data;
    profile.initial_max_stream_data_bidi_local = values.initial_max_stream_data_bidi_local;
    profile.initial_max_stream_data_bidi_remote = values.initial_max_stream_data_bidi_remote;
    profile.initial_max_stream_data_uni = values.initial_max_stream_data_uni;
    profile.initial_max_streams_bidi = values.initial_max_streams_bidi;
    profile.initial_max_streams_uni = values.initial_max_streams_uni;
    profile.max_idle_timeout = values.max_idle_timeout_ms;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::OsProfile;

    /// The real file with one change that must be refused.
    fn refused(from: &str, to: &str) -> TransportParamError {
        let text = include_str!("../fixtures/transport_params.toml");
        assert!(text.contains(from), "{from}");
        parse_fixtures(&text.replacen(from, to, 1)).expect_err(to)
    }

    #[test]
    fn a_broken_fixture_is_refused_with_its_reason() {
        use TransportParamError::{Missing, OutOfRange, Repeated, Syntax, Unknown};
        let data = "initial_max_data = 15728640";
        let named = |error: fn(String) -> TransportParamError, name: &str| error(name.to_string());
        for (from, to, reason) in [
            (data, "initial_max_data = -1", named(OutOfRange, "initial_max_data")),
            (data, "initial_max_data = 4611686018427387904", named(OutOfRange, "initial_max_data")),
            (data, "initial_max_data = \"much\"", named(OutOfRange, "initial_max_data")),
            (data, "", named(Missing, "initial_max_data")),
            (data, "initial_max_date = 1", named(Unknown, "initial_max_date")),
            ("max_datagram_frame_size = 65536", "", named(Missing, "max_datagram_frame_size")),
            (
                "google_connection_options = \"ORIG\"",
                "",
                named(Missing, "google_connection_options"),
            ),
            (
                "max_udp_payload_size = 1472",
                "max_udp_payload_size = 1199",
                named(OutOfRange, "max_udp_payload_size"),
            ),
            (
                "active_connection_id_limit = 8",
                "active_connection_id_limit = 1",
                named(OutOfRange, "active_connection_id_limit"),
            ),
            (
                "  \"initial_max_data\",",
                "  \"initial_max_dada\",",
                named(Unknown, "initial_max_dada"),
            ),
            (
                "  \"initial_max_data\",",
                "  \"max_idle_timeout\",",
                named(Repeated, "max_idle_timeout"),
            ),
            (
                "  \"preferred_address\",",
                "  \"initial_max_data\",",
                named(Repeated, "initial_max_data"),
            ),
            (
                "version_information = true",
                "version_information = false",
                named(Missing, "version_information"),
            ),
            (
                "grease_value_len_max = 15",
                "grease_value_len_max = 65",
                named(OutOfRange, "grease_value_len_max"),
            ),
            (
                "initial_datagram_len = 1250",
                "initial_datagram_len = 1199",
                named(OutOfRange, "initial_datagram_len"),
            ),
            (
                "connection_id_len = [8, 8]",
                "connection_id_len = [7, 8]",
                named(OutOfRange, "initial_destination_connection_id_len"),
            ),
            (
                "connection_id_len = [8, 20]",
                "connection_id_len = [20, 8]",
                named(OutOfRange, "initial_destination_connection_id_len"),
            ),
            (
                "initial_source_connection_id_len = 0",
                "",
                named(Missing, "initial connection ID lengths"),
            ),
            ("\"0x1301\"", "\"1301\"", named(OutOfRange, "1301")),
            ("\"0x1301\"", "\"0x11301\"", named(OutOfRange, "0x11301")),
        ] {
            assert_eq!(refused(from, to), reason, "{to}");
        }
        assert!(matches!(
            refused("grease_value_len_max = 15", "grease_value_len_max = -1"),
            Syntax(_)
        ));
        assert!(matches!(refused("[chrome]", "[chrom]"), Syntax(_)));
    }

    #[test]
    fn a_broken_parameter_block_is_an_error() {
        use TransportParamError::{Duplicate, NotVersionInformation, Truncated};
        assert_eq!(decode_transport_params(&[]), Ok(Vec::new()));
        assert_eq!(decode_transport_params(&[4, 1, 7, 5, 0]), Ok(vec![(4, vec![7]), (5, vec![])]));
        // An identifier, a length and a value that end too early, and a length beyond any memory.
        let endless = [&[4][..], &[0xff; 8]].concat();
        for block in [&[0x40][..], &[4], &[4, 0x40], &[4, 2, 7], &endless] {
            assert_eq!(decode_transport_params(block), Err(Truncated), "{block:?}");
        }
        assert_eq!(decode_transport_params(&[4, 0, 4, 1, 7]), Err(Duplicate(4)));

        let client = HandshakeConnectionIds::client(&[7; 8]);
        let encode = |versions: &[u8]| {
            let family = EngineFamily::Chromium;
            encode_transport_params(family, 1350, &client, versions, &mut rand::rng())
        };
        assert!(encode(&[0x11, 4, 0, 0, 0, 1]).is_ok());
        // Another parameter, two of them, nothing chosen and half a version.
        for versions in
            [&[0x12, 4, 0, 0, 0, 1][..], &[4, 0, 0x11, 4, 0, 0, 0, 1], &[0x11, 0], &[0x11, 2, 0, 1]]
        {
            assert_eq!(encode(versions), Err(NotVersionInformation), "{versions:?}");
        }
        assert_eq!(encode(&[0x11, 4, 0]), Err(Truncated));
    }

    #[test]
    fn fixtures_parse_and_carry_provenance() {
        let chrome = transport_param_fixture(EngineFamily::Chromium);
        assert_eq!(chrome.provenance(), "wire-capture");
        assert_eq!(chrome.browser_version(), "Google Chrome 159.0.8154.113");
        assert!(chrome.randomizes_order());
        assert!(chrome.sends_grease_tp());

        let firefox = transport_param_fixture(EngineFamily::Firefox);
        assert_eq!(firefox.provenance(), "wire-capture");
        assert!(!firefox.randomizes_order());

        let safari = transport_param_fixture(EngineFamily::WebKit);
        assert_eq!(safari.provenance(), "stack-capture");
    }

    #[test]
    fn fingerprint_carries_fixture_flow_control() {
        // The same parsed fixture values populate FingerprintProfile and the
        // wire encoder; this is the drift guard between internal transport
        // configuration and the advertised Initial parameters.
        for (browser, os, family) in [
            (BrowserProfile::Chrome, OsProfile::Windows, EngineFamily::Chromium),
            (BrowserProfile::Edge, OsProfile::Windows, EngineFamily::Chromium),
            (BrowserProfile::Firefox, OsProfile::Linux, EngineFamily::Firefox),
            (BrowserProfile::Safari, OsProfile::MacOS, EngineFamily::WebKit),
        ] {
            let profile = crate::fingerprint_profile::FingerprintProfile::new(browser, os);
            let values = transport_param_fixture(family).flow_control();
            assert_eq!(profile.initial_max_data, values.initial_max_data, "{browser:?} max_data");
            assert_eq!(
                profile.initial_max_stream_data_bidi_local,
                values.initial_max_stream_data_bidi_local
            );
            assert_eq!(
                profile.initial_max_stream_data_bidi_remote,
                values.initial_max_stream_data_bidi_remote
            );
            assert_eq!(profile.initial_max_stream_data_uni, values.initial_max_stream_data_uni);
            assert_eq!(profile.initial_max_streams_bidi, values.initial_max_streams_bidi);
            assert_eq!(profile.initial_max_streams_uni, values.initial_max_streams_uni);
            assert_eq!(profile.max_idle_timeout, values.max_idle_timeout_ms);
        }
    }

    #[test]
    fn encoded_block_decodes_to_fixture_ids() {
        // framed version_information: chosen=1, available=[1]
        let version_information = [0x11u8, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01];
        let mut rng = rand::rng();
        for family in [EngineFamily::Chromium, EngineFamily::Firefox, EngineFamily::WebKit] {
            let fixture = transport_param_fixture(family);
            let scid = [0xabu8; 16];
            let encoded = encode_transport_params(
                family,
                1350,
                &HandshakeConnectionIds::client(&scid),
                &version_information,
                &mut rng,
            )
            .expect("parameters");
            let decoded = decode_transport_params(&encoded).expect("parameters");
            let decoded_ids: std::collections::BTreeSet<u64> =
                decoded.iter().map(|(id, _)| *id).collect();

            for name in fixture.sends() {
                let Some(id) = tp_wire_id(name) else { continue };
                assert!(decoded_ids.contains(&id), "{family:?} must emit '{name}' (id {id:#x})");
            }
            // SCID is the real local value.
            let scid_entry = decoded.iter().find(|(id, _)| *id == 0x0f).expect("scid present");
            assert_eq!(scid_entry.1, scid.to_vec());
            // GREASE TP count matches fixture policy. min_ack_delay
            // (0xff02de1a) and grease_quic_bit (0x2ab2) deliberately live in
            // the reserved grease space, so they are excluded.
            let grease_count = decoded
                .iter()
                .filter(|(id, _)| id % 31 == 27 && !matches!(*id, 0x2ab2 | 0xff02_de1a))
                .count();
            assert_eq!(grease_count, usize::from(fixture.grease_tp));
        }
    }

    #[test]
    fn the_reserved_version_stands_where_the_browser_lists_it() {
        // Chosen v2, then v2, v1 and a reserved one, as the transport writes it.
        let [v1, v2, reserved] = [[0, 0, 0, 1], [0x6b, 0x33, 0x43, 0xcf], [0x1a, 0x2a, 0x3a, 0x4a]];
        let framed = [&[0x11, 16][..], &[v2, v2, v1, reserved].concat()].concat();
        let list = |family, ids: &HandshakeConnectionIds| {
            let block = encode_transport_params(family, 1350, ids, &framed, &mut rand::rng())
                .expect("parameters");
            let (_, value) = decode_transport_params(&block)
                .expect("parameters")
                .into_iter()
                .find(|(id, _)| *id == 0x11)
                .unwrap();
            value.as_chunks::<4>().0.to_vec()
        };
        let client = HandshakeConnectionIds::client(&[7; 8]);
        assert_eq!(list(EngineFamily::Firefox, &client), [v2, reserved, v2, v1]);
        assert_eq!(list(EngineFamily::WebKit, &client), [v2, v2, v1, reserved]);
        let places: std::collections::BTreeSet<_> = (0..100)
            .map(|_| {
                let mut versions = list(EngineFamily::Chromium, &client);
                let place = versions.iter().position(|version| *version == reserved).unwrap();
                versions.remove(place);
                assert_eq!(versions, [v2, v2, v1]);
                place
            })
            .collect();
        assert_eq!(places.into_iter().collect::<Vec<_>>(), [1, 2, 3]);
        // No browser shows what a server lists.
        let server = HandshakeConnectionIds::server(&[1; 8], &[2; 8], None);
        assert_eq!(list(EngineFamily::Firefox, &server), [v2, v2, v1, reserved]);
    }

    #[test]
    fn the_parameters_of_safari_start_at_a_random_one() {
        let client = HandshakeConnectionIds::client(&[]);
        let order = |versions: &[u8]| -> Vec<u64> {
            let family = EngineFamily::WebKit;
            let block = encode_transport_params(family, 1350, &client, versions, &mut rand::rng())
                .expect("parameters");
            decode_transport_params(&block).expect("parameters").iter().map(|(id, _)| *id).collect()
        };
        let cycle = [0x09, 0x0e, 0x0f, 0x04, 0x05, 0x06, 0x07];
        let starts: BTreeSet<_> = (0..500)
            .map(|_| {
                let mut order = order(&[0x11, 8, 0, 0, 0, 1, 0, 0, 0, 1]);
                assert_eq!(order.pop(), Some(0xff08_0808), "nothing follows with version 1");
                let start = order.iter().position(|id| *id == cycle[0]).unwrap();
                order.rotate_left(start);
                assert_eq!(order, cycle);
                start
            })
            .collect();
        assert_eq!(starts.len(), cycle.len());
        // Version 2 needs its list, or the server refuses it.
        let v2 = [0x6b, 0x33, 0x43, 0xcf];
        assert_eq!(order(&[&[0x11, 8][..], &v2, &v2].concat()).last(), Some(&0x11));
    }

    #[test]
    fn connection_ids_have_the_length_of_the_browser() {
        let lens = |family| -> std::collections::BTreeSet<_> {
            let fixture = transport_param_fixture(family);
            (0..5_000).map(|_| fixture.connection_id_lens(&mut rand::rng())).collect()
        };
        assert_eq!(lens(EngineFamily::Chromium).into_iter().collect::<Vec<_>>(), [Some((0, 8))]);
        assert_eq!(lens(EngineFamily::WebKit).into_iter().collect::<Vec<_>>(), [Some((0, 8))]);
        let firefox = lens(EngineFamily::Firefox);
        assert!(firefox.iter().all(|lens| matches!(lens, Some((3, 8..=20)))), "{firefox:?}");
        assert!(firefox.contains(&Some((3, 8))) && firefox.contains(&Some((3, 20))));
    }

    #[test]
    fn packets_are_counted_from_where_the_browser_starts() {
        let first = |family| transport_param_fixture(family).first_packet_number(&mut rand::rng());
        for family in [EngineFamily::Chromium, EngineFamily::WebKit] {
            assert!((0..100).all(|_| first(family) == 0));
        }
        let firefox: Vec<_> = (0..8_000).map(|_| first(EngineFamily::Firefox)).collect();
        assert!(firefox.iter().all(|number| (1..=1_024).contains(number)));
        let large = firefox.iter().filter(|number| **number > 32).count();
        assert!((700..1_250).contains(&large), "{large} of 8000 are large");
    }

    #[test]
    fn the_reserved_parameter_has_a_random_length() {
        let client = HandshakeConnectionIds::client(&[7; 8]);
        let lengths: std::collections::BTreeSet<_> = (0..500)
            .map(|_| {
                let block = encode_transport_params(
                    EngineFamily::Chromium,
                    1350,
                    &client,
                    &[],
                    &mut rand::rng(),
                )
                .expect("parameters");
                let parameters = decode_transport_params(&block).expect("parameters");
                let (_, value) = parameters.iter().find(|(id, _)| tp_name_is_unknown(*id)).unwrap();
                value.len()
            })
            .collect();
        assert_eq!(lengths.into_iter().collect::<Vec<_>>(), (0..16).collect::<Vec<_>>());
    }

    fn tp_name_is_unknown(id: u64) -> bool {
        transport_param_fixture(EngineFamily::Chromium)
            .sends()
            .iter()
            .all(|name| tp_wire_id(name) != Some(id))
    }

    #[test]
    fn engines_produce_distinct_parameter_sets() {
        let mut rng = rand::rng();
        let scid = [1u8; 8];
        let chrome: std::collections::BTreeSet<u64> = decode_transport_params(
            &encode_transport_params(
                EngineFamily::Chromium,
                1350,
                &HandshakeConnectionIds::client(&scid),
                &[],
                &mut rng,
            )
            .expect("parameters"),
        )
        .expect("parameters")
        .into_iter()
        .map(|(id, _)| id)
        .collect();
        let firefox: std::collections::BTreeSet<u64> = decode_transport_params(
            &encode_transport_params(
                EngineFamily::Firefox,
                1350,
                &HandshakeConnectionIds::client(&scid),
                &[],
                &mut rng,
            )
            .expect("parameters"),
        )
        .expect("parameters")
        .into_iter()
        .map(|(id, _)| id)
        .collect();
        assert_ne!(chrome, firefox);
    }

    #[test]
    fn every_persona_keeps_server_handshake_cids_exactly_once() {
        let mut rng = rand::rng();
        let ids =
            HandshakeConnectionIds::server(b"server-scid", b"original-dcid", Some(b"retry-scid"));
        for family in [EngineFamily::Chromium, EngineFamily::Firefox, EngineFamily::WebKit] {
            let encoded =
                encode_transport_params(family, 1350, &ids, &[], &mut rng).expect("parameters");
            let decoded = decode_transport_params(&encoded).expect("parameters");
            for (id, expected) in [
                (0x0f, b"server-scid".as_slice()),
                (0x00, b"original-dcid".as_slice()),
                (0x10, b"retry-scid".as_slice()),
            ] {
                let values: Vec<&[u8]> = decoded
                    .iter()
                    .filter(|(parameter_id, _)| *parameter_id == id)
                    .map(|(_, value)| value.as_slice())
                    .collect();
                assert_eq!(values, vec![expected], "{family:?} CID parameter {id:#x}");
            }
        }
    }

    #[test]
    fn version_information_parameter_is_carried() {
        // chosen=1, available=[1, 0x6b3343cf]
        let framed =
            [0x11u8, 0x0c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x6b, 0x33, 0x43, 0xcf];
        let mut rng = rand::rng();
        let encoded = encode_transport_params(
            EngineFamily::Firefox,
            1350,
            &HandshakeConnectionIds::client(&[7u8; 8]),
            &framed,
            &mut rng,
        )
        .expect("parameters");
        let decoded = decode_transport_params(&encoded).expect("parameters");
        let vi = decoded.iter().find(|(id, _)| *id == 0x11).expect("version_information present");
        assert_eq!(vi.1, framed[2..].to_vec());
    }
}
