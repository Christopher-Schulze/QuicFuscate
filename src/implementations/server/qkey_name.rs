//! The TLS name that an issued QKey tells the client to expect.

use rustls::pki_types::{CertificateDer, ServerName};

/// The certificate this server presents, seen through the names it proves.
pub struct CertificateNames(CertificateDer<'static>);

impl CertificateNames {
    pub fn new(certificate: CertificateDer<'static>) -> Result<Self, webpki::Error> {
        webpki::EndEntityCert::try_from(&certificate)?;
        Ok(Self(certificate))
    }

    /// Whether a client that expects `host` accepts the certificate.
    fn covers(&self, host: &str) -> bool {
        let (Ok(certificate), Ok(name)) =
            (webpki::EndEntityCert::try_from(&self.0), ServerName::try_from(host))
        else {
            return false;
        };
        certificate.verify_is_valid_for_subject_name(&name).is_ok()
    }

    fn dns_names(&self) -> Vec<String> {
        webpki::EndEntityCert::try_from(&self.0)
            .map(|certificate| certificate.valid_dns_names().map(str::to_string).collect())
            .unwrap_or_default()
    }
}

/// Host part of `host`, `host:port` or `[address]:port`, lowercase, if TLS can
/// verify it.
pub(super) fn tls_host(endpoint: &str) -> Option<String> {
    let endpoint = endpoint.trim();
    let host = match endpoint.strip_prefix('[') {
        Some(rest) => rest.split_once(']')?.0,
        None if endpoint.parse::<std::net::Ipv6Addr>().is_ok() => endpoint,
        None => match endpoint.rsplit_once(':') {
            Some((host, port)) if port.parse::<u16>().is_ok() => host,
            _ => endpoint,
        },
    };
    let host = host.to_ascii_lowercase();
    ServerName::try_from(host.as_str()).is_ok().then_some(host)
}

/// Choose the name for one QKey. The client always verifies the certificate, so a
/// name that the certificate does not cover would lock the client out.
///
/// `fixed` takes the requested name, `off` the address that clients dial. Otherwise
/// the configured cover targets come first, then the dialed address, then the names
/// of the certificate. Without a loaded certificate, as in tests, nothing is proven.
pub(super) fn resolve_server_name(
    certificate: Option<&CertificateNames>,
    cover_targets: &[String],
    endpoint: &str,
    strategy: Option<&str>,
    requested: Option<&str>,
) -> Result<String, String> {
    let dialed = tls_host(endpoint);
    let candidates: Vec<String> = match strategy.unwrap_or("").trim().to_ascii_lowercase().as_str()
    {
        "" | "auto" | "rotating" | "auto_rotating" => cover_targets
            .iter()
            .filter_map(|target| tls_host(target))
            .chain(dialed)
            .chain(certificate.map(CertificateNames::dns_names).unwrap_or_default())
            .collect(),
        "fixed" => {
            let requested = requested.map(str::trim).filter(|name| !name.is_empty());
            let requested = requested.ok_or("The strategy 'fixed' needs a domain")?;
            vec![tls_host(requested).ok_or_else(|| format!("Invalid TLS name '{requested}'"))?]
        }
        "off" => dialed.into_iter().collect(),
        _ => return Err("Invalid SNI strategy. Valid: fixed, auto_rotating, off".to_string()),
    };
    candidates
        .iter()
        .find(|name| {
            // A wildcard is no name a client could ask for.
            !name.starts_with('*') && certificate.is_none_or(|certificate| certificate.covers(name))
        })
        .cloned()
        .ok_or_else(|| {
            format!(
                "The server certificate does not cover {}. It covers: {}. Clients verify the certificate, so set connection.public_address to a covered name or install a matching certificate",
                if candidates.is_empty() { endpoint.to_string() } else { candidates.join(", ") },
                certificate.map(|certificate| certificate.dns_names().join(", ")).unwrap_or_default(),
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificate(names: &[&str]) -> CertificateNames {
        let names: Vec<String> = names.iter().map(ToString::to_string).collect();
        let certified = rcgen::generate_simple_self_signed(names).expect("certificate");
        CertificateNames::new(certified.cert.der().clone()).expect("end-entity certificate")
    }

    #[test]
    fn only_verifiable_hosts_are_names() {
        for (endpoint, host) in [
            ("Example.com:4433", Some("example.com")),
            ("example.com", Some("example.com")),
            ("[::1]:4433", Some("::1")),
            ("2001:db8::7", Some("2001:db8::7")),
            ("", None),
            ("https://host.com", None),
            ("host.com/path", None),
            ("user@host", None),
            ("bad name:443", None),
        ] {
            assert_eq!(tls_host(endpoint).as_deref(), host, "{endpoint}");
        }
    }

    #[test]
    fn a_qkey_names_only_what_the_certificate_proves() {
        let own = ["vpn.example.com", "203.0.113.7", "2001:db8::7"];
        let wildcard = ["*.example.com"];
        let cover = ["cdn.cloudflare.com:443", "vpn.example.com"];
        type Case<'a> = (
            &'a [&'a str],
            &'a [&'a str],
            &'a str,
            Option<&'a str>,
            Option<&'a str>,
            Option<&'a str>,
        );
        let cases: &[Case] = &[
            // A server with its own domain and no other setting.
            (&own, &[], "vpn.example.com:4433", None, None, Some("vpn.example.com")),
            // Dialed by an address that the certificate covers as well.
            (&own, &[], "203.0.113.7:4433", None, None, Some("203.0.113.7")),
            (&own, &[], "[2001:db8::7]:4433", None, None, Some("2001:db8::7")),
            // Dialed by an address it does not cover: the certificate knows a name.
            (&own, &[], "198.51.100.1:4433", None, None, Some("vpn.example.com")),
            (&own, &[], "198.51.100.1:4433", Some("off"), None, None),
            // A cover target counts only if the certificate covers it.
            (&own, &cover, "198.51.100.1:4433", None, None, Some("vpn.example.com")),
            (
                &["cdn.cloudflare.com"],
                &cover,
                "198.51.100.1:4433",
                None,
                None,
                Some("cdn.cloudflare.com"),
            ),
            (
                &own,
                &[],
                "vpn.example.com:4433",
                Some("fixed"),
                Some("VPN.example.com"),
                Some("vpn.example.com"),
            ),
            (&own, &[], "vpn.example.com:4433", Some("fixed"), Some("cdn.cloudflare.com"), None),
            (&own, &[], "vpn.example.com:4433", Some("fixed"), None, None),
            (&own, &[], "vpn.example.com:4433", Some("fixed"), Some("bad name"), None),
            (&own, &[], "vpn.example.com:4433", Some("other"), None, None),
            (&wildcard, &[], "vpn.example.com:4433", None, None, Some("vpn.example.com")),
            (&wildcard, &[], "198.51.100.1:4433", None, None, None),
        ];
        for &(names, cover, endpoint, strategy, requested, expected) in cases {
            let cover: Vec<String> = cover.iter().map(ToString::to_string).collect();
            let resolved = resolve_server_name(
                Some(&certificate(names)),
                &cover,
                endpoint,
                strategy,
                requested,
            );
            assert_eq!(
                resolved.as_deref().ok(),
                expected,
                "{names:?} {endpoint} {strategy:?} {requested:?}: {resolved:?}"
            );
        }
    }
}
