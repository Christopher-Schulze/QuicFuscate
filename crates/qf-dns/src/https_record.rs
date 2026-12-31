//! HTTPS/SVCB resource-record support for the ECH outer-hop path (TODO-1064).
//!
//! The client resolves the relay's `HTTPS` record over DoH before dialing the
//! configured MASQUE outer hop. When the record carries an `ech` SvcParam the
//! raw ECHConfigList bytes are handed to rustls; when it does not, the hop
//! connects without ECH. The wire-format `ech` value is already the binary
//! ECHConfigList — no base64 decode step applies (that encoding only exists in
//! zone-file presentation format).

use crate::{parse_dns_name, validate_dns_query_size, DNS_HEADER_SIZE};

/// SvcParam key for the ECHConfigList (RFC 9460 Section 8, "ech" = 5).
const SVC_PARAM_ECH: u16 = 5;
/// DNS resource-record type for HTTPS service binding.
const QTYPE_HTTPS: u16 = 65;
const DNS_CLASS_IN: u16 = 1;
/// Bound answer iteration so a corrupt count cannot drive an oversized scan.
const MAX_ANSWER_RRS: usize = 64;
/// Bound SvcParam iteration inside one HTTPS RDATA.
const MAX_SVC_PARAMS: usize = 64;
/// ECHConfigList payloads are a few hundred bytes; reject absurd values.
const MAX_ECH_BYTES: usize = 4096;

/// Builds a standard recursive-desired query for the HTTPS (type 65) record
/// of `name`. Returns `None` when the name cannot be encoded on the wire.
pub fn build_https_query(name: &str, query_id: u16) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&query_id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    encode_qname(name.trim_end_matches('.'), &mut out)?;
    out.extend_from_slice(&QTYPE_HTTPS.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Some(out)
}

fn encode_qname(name: &str, out: &mut Vec<u8>) -> Option<()> {
    if name.is_empty() {
        return None;
    }
    let mut total = 1usize;
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        total += label.len() + 1;
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    if total > 255 {
        return None;
    }
    out.push(0);
    Some(())
}

/// One usable HTTPS service record in ServiceMode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsService {
    /// Lower values are preferred.
    pub priority: u16,
    /// Host of the service. `None` means the owner of the record.
    pub target: Option<String>,
    /// Port of the service, if it differs from the one of the URL.
    pub port: Option<u16>,
    /// Whether the service speaks HTTP/3. Unknown without an `alpn` parameter.
    pub http3: Option<bool>,
    pub ech_config_list: Option<Vec<u8>>,
    /// Seconds for which the whole path from the question to this record is valid.
    pub ttl: u32,
}

/// What a resolver says about the HTTPS records of a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HttpsAnswer {
    /// The preferred record that this client understands.
    Service(HttpsService),
    /// The records are found under another name, which this response does not cover.
    Alias(String),
    /// The name has no usable record.
    None,
}

/// A response that must not be used, not even in part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MalformedResponse(pub &'static str);

impl std::fmt::Display for MalformedResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for MalformedResponse {}

const TYPE_CNAME: u16 = 5;
/// CNAME and AliasMode steps within one response.
const MAX_ALIASES: usize = 8;
/// SvcParam keys that this client understands: mandatory, alpn, no-default-alpn, port, ipv4hint, ech
/// and ipv6hint (RFC 9460, section 14.3.2).
const KNOWN_PARAMS: std::ops::RangeInclusive<u16> = 0..=6;

struct ServiceRecord {
    owner: Vec<u8>,
    ttl: u32,
    priority: u16,
    target: String,
    target_wire: Vec<u8>,
    port: Option<u16>,
    http3: Option<bool>,
    ech: Option<Vec<u8>>,
    /// A mandatory parameter is unknown, so the record is not for this client.
    unusable: bool,
}

struct Alias {
    owner: Vec<u8>,
    target: String,
    target_wire: Vec<u8>,
    ttl: u32,
}

/// Reads the answer to the HTTPS question for `name` (RFC 9460).
///
/// Only records count that belong to `name` or to a name it is an alias for. The whole answer
/// section is checked before anything is selected, because a broken record says that the rest cannot
/// be trusted either.
pub fn read_https_answer(response: &[u8], name: &str) -> Result<HttpsAnswer, MalformedResponse> {
    let mut wanted = Vec::new();
    encode_qname(name.trim_end_matches('.'), &mut wanted).ok_or(MalformedResponse("name"))?;
    wanted.make_ascii_lowercase();
    if validate_dns_query_size(response).is_err() {
        return Err(MalformedResponse("message size"));
    }
    if response[2] & 0x80 == 0 {
        return Err(MalformedResponse("a question, not an answer"));
    }
    if response[2] & 0x02 != 0 {
        return Err(MalformedResponse("truncated"));
    }
    match response[3] & 0x0f {
        0 => {}
        // The name does not exist.
        3 => return Ok(HttpsAnswer::None),
        _ => return Err(MalformedResponse("the resolver reports an error")),
    }
    let count = |at: usize| usize::from(u16::from_be_bytes([response[at], response[at + 1]]));
    let answers = count(6);
    if count(4) != 1 || answers > MAX_ANSWER_RRS {
        return Err(MalformedResponse("record count"));
    }
    let question =
        parse_dns_name(response, DNS_HEADER_SIZE).ok_or(MalformedResponse("question"))?;
    if !question.wire.eq_ignore_ascii_case(&wanted)
        || read_u16(response, question.end) != Some(QTYPE_HTTPS)
        || read_u16(response, question.end + 2) != Some(DNS_CLASS_IN)
    {
        return Err(MalformedResponse("answer to another question"));
    }

    let (mut services, mut aliases) = (Vec::new(), Vec::new());
    let mut cursor = question.end + 4;
    for _ in 0..answers {
        let (record, end) = read_record(response, cursor).ok_or(MalformedResponse("record"))?;
        match record {
            Some(Record::Service(service)) => services.push(service),
            Some(Record::Alias(alias)) => aliases.push(alias),
            None => {}
        }
        cursor = end;
    }
    select(wanted, services, aliases)
}

fn select(
    wanted: Vec<u8>,
    services: Vec<ServiceRecord>,
    aliases: Vec<Alias>,
) -> Result<HttpsAnswer, MalformedResponse> {
    let (mut owner, mut display, mut ttl) = (wanted, None::<String>, u32::MAX);
    for _ in 0..=MAX_ALIASES {
        let own = || services.iter().filter(|record| record.owner == owner);
        // AliasMode wins over ServiceMode records of the same name.
        if let Some(alias) = own().find(|record| record.priority == 0) {
            if alias.target.is_empty() {
                // "." says that the service does not exist.
                return Ok(HttpsAnswer::None);
            }
            ttl = ttl.min(alias.ttl);
            display = Some(alias.target.clone());
            owner = alias.target_wire.clone();
            continue;
        }
        let best = own()
            .filter(|record| !record.unusable)
            .min_by_key(|record| (record.http3 == Some(false), record.priority));
        if let Some(record) = best {
            return Ok(HttpsAnswer::Service(HttpsService {
                priority: record.priority,
                target: (!record.target.is_empty())
                    .then(|| record.target.clone())
                    .or_else(|| display.clone()),
                port: record.port,
                http3: record.http3,
                ech_config_list: record.ech.clone(),
                ttl: ttl.min(record.ttl),
            }));
        }
        if own().next().is_some() {
            return Ok(HttpsAnswer::None);
        }
        match aliases.iter().find(|alias| alias.owner == owner) {
            Some(alias) => {
                ttl = ttl.min(alias.ttl);
                display = Some(alias.target.clone());
                owner = alias.target_wire.clone();
            }
            None => return Ok(display.map_or(HttpsAnswer::None, HttpsAnswer::Alias)),
        }
    }
    Err(MalformedResponse("alias loop"))
}

enum Record {
    Service(ServiceRecord),
    Alias(Alias),
}

/// Reads one record. Types and classes of no interest give `None`.
fn read_record(message: &[u8], at: usize) -> Option<(Option<Record>, usize)> {
    let mut owner = parse_dns_name(message, at)?;
    owner.wire.make_ascii_lowercase();
    let fixed = owner.end;
    let kind = read_u16(message, fixed)?;
    let class = read_u16(message, fixed + 2)?;
    let ttl =
        u32::from(read_u16(message, fixed + 4)?) << 16 | u32::from(read_u16(message, fixed + 6)?);
    // The highest bit is not a longer time but an error (RFC 2181, section 8).
    let ttl = if ttl > i32::MAX as u32 { 0 } else { ttl };
    let data = fixed + 10;
    let end = data.checked_add(usize::from(read_u16(message, fixed + 8)?))?;
    let rdata = message.get(data..end)?;
    if class != DNS_CLASS_IN {
        return Some((None, end));
    }
    let record = match kind {
        QTYPE_HTTPS => Some(Record::Service(read_service(rdata, owner.wire, ttl)?)),
        TYPE_CNAME => {
            let mut target = parse_dns_name(message, data)?;
            if target.end != end {
                return None;
            }
            target.wire.make_ascii_lowercase();
            Some(Record::Alias(Alias {
                owner: owner.wire,
                target: target.display,
                target_wire: target.wire,
                ttl,
            }))
        }
        _ => None,
    };
    Some((record, end))
}

fn read_service(rdata: &[u8], owner: Vec<u8>, ttl: u32) -> Option<ServiceRecord> {
    let priority = read_u16(rdata, 0)?;
    // The target must not be compressed (RFC 9460, section 2.2).
    let mut cursor = 2usize;
    let mut labels = Vec::new();
    let mut target_wire = Vec::new();
    loop {
        let length = usize::from(*rdata.get(cursor)?);
        if length > 63 || target_wire.len() + length + 1 > 255 {
            return None;
        }
        target_wire.extend_from_slice(rdata.get(cursor..cursor + 1 + length)?);
        cursor += 1 + length;
        if length == 0 {
            break;
        }
        labels.push(String::from_utf8_lossy(&rdata[cursor - length..cursor]).into_owned());
    }
    target_wire.make_ascii_lowercase();
    let mut record = ServiceRecord {
        owner,
        ttl,
        priority,
        target: labels.join("."),
        target_wire,
        port: None,
        http3: None,
        ech: None,
        unusable: false,
    };
    // Parameters of an alias have no meaning and are ignored.
    if priority == 0 {
        return Some(record);
    }

    let (mut previous, mut mandatory, mut present) = (None, Vec::new(), Vec::new());
    while cursor < rdata.len() {
        let key = read_u16(rdata, cursor)?;
        let start = cursor + 4;
        let end = start.checked_add(usize::from(read_u16(rdata, cursor + 2)?))?;
        let value = rdata.get(start..end)?;
        // Keys are unique and ascending, so nobody can hide a second value.
        if previous.is_some_and(|previous| key <= previous) || present.len() == MAX_SVC_PARAMS {
            return None;
        }
        match key {
            0 => {
                let (keys, rest) = value.as_chunks::<2>();
                mandatory = keys.iter().map(|key| u16::from_be_bytes(*key)).collect();
                let ascending = mandatory.windows(2).all(|pair| pair[0] < pair[1]);
                if !rest.is_empty() || mandatory.is_empty() || mandatory[0] == 0 || !ascending {
                    return None;
                }
            }
            1 => record.http3 = Some(names_http3(value)?),
            2 if !value.is_empty() => return None,
            3 => record.port = Some(u16::from_be_bytes(value.try_into().ok()?)),
            4 if value.is_empty() || value.len() % 4 != 0 => return None,
            6 if value.is_empty() || value.len() % 16 != 0 => return None,
            SVC_PARAM_ECH => {
                if value.is_empty() || value.len() > MAX_ECH_BYTES {
                    return None;
                }
                record.ech = Some(value.to_vec());
            }
            _ => {}
        }
        present.push(key);
        previous = Some(key);
        cursor = end;
    }
    if mandatory.iter().any(|key| !present.contains(key)) {
        return None;
    }
    record.unusable = mandatory.iter().any(|key| !KNOWN_PARAMS.contains(key));
    Some(record)
}

/// Whether the list of protocol names contains HTTP/3. `None` if it is broken.
fn names_http3(mut list: &[u8]) -> Option<bool> {
    if list.is_empty() {
        return None;
    }
    let mut found = false;
    while let Some((&length, rest)) = list.split_first() {
        let name = rest.get(..usize::from(length)).filter(|name| !name.is_empty())?;
        found |= name == b"h3";
        list = &rest[name.len()..];
    }
    Some(found)
}

/// The ECH configuration of the preferred record for the name in the question. A response that
/// breaks a rule gives none, never a guess.
pub fn extract_ech_config_list(response: &[u8]) -> Option<Vec<u8>> {
    let question = parse_dns_name(response, DNS_HEADER_SIZE)?;
    match read_https_answer(response, &question.display) {
        Ok(HttpsAnswer::Service(service)) => service.ech_config_list,
        Ok(HttpsAnswer::Alias(_) | HttpsAnswer::None) | Err(_) => None,
    }
}

fn read_u16(buf: &[u8], at: usize) -> Option<u16> {
    let bytes = buf.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}
