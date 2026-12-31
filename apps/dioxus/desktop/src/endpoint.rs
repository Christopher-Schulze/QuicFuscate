//! Checks of what a user types or a QKey contains.
use std::net::Ipv4Addr;

pub const DEFAULT_PORT: u16 = 4433;
/// Cover name for a server that is only known by its address.
const DEFAULT_SNI: &str = "cdn.cloudflare.com";
const NOT_IN_A_HOST: [char; 4] = ['/', '?', '#', '@'];

/// Host and port of a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    /// Reads `host`, `host:port`, `[ipv6]` and `[ipv6]:port`.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() || text.contains(char::is_whitespace) || text.contains(NOT_IN_A_HOST) {
            return None;
        }
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (host, suffix) = rest.split_once(']')?;
            match suffix {
                "" => (host, None),
                _ => (host, Some(suffix.strip_prefix(':')?)),
            }
        } else {
            match text.split_once(':') {
                Some((_, port)) if port.contains(':') => return None,
                // "host:" has always meant the usual port.
                Some((host, "")) => (host, None),
                Some((host, port)) => (host, Some(port)),
                None => (text, None),
            }
        };
        let plain =
            |character: char| character.is_ascii_alphanumeric() || "._-".contains(character);
        if host.is_empty() || (!text.starts_with('[') && !host.chars().all(plain)) {
            return None;
        }
        let port = match port {
            None => DEFAULT_PORT,
            Some(digits)
                if !digits.is_empty() && digits.bytes().all(|digit| digit.is_ascii_digit()) =>
            {
                digits.trim_start_matches('0').parse().ok()?
            }
            Some(_) => return None,
        };
        Some(Self { host: host.to_owned(), port })
    }

    /// Form in which tunnels are saved.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// The server's own name if it has one.
    pub fn cover_name(&self) -> String {
        if self.host.contains(':') || self.host.parse::<Ipv4Addr>().is_ok() {
            DEFAULT_SNI.to_owned()
        } else {
            self.host.to_ascii_lowercase()
        }
    }
}

pub fn is_sni_host(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty()
        && !name.contains(char::is_whitespace)
        && !name.contains(NOT_IN_A_HOST)
        && !name.contains(':')
}

/// Two letters in upper case, nothing for an empty text, or an error.
pub fn country_code(text: &str) -> Result<Option<String>, &'static str> {
    let code = text.trim().to_ascii_uppercase();
    match code.len() {
        0 => Ok(None),
        2 if code.bytes().all(|letter| letter.is_ascii_uppercase()) => Ok(Some(code)),
        _ => Err("Invalid country code. Use 2 letters [e.g. DE]."),
    }
}

/// The first QKey in a pasted text, for example in a whole message.
pub fn find_qkey(text: &str) -> Option<String> {
    let (start, _) = text.match_indices("ey-").find(|(at, _)| {
        text.as_bytes()
            .get(at.wrapping_sub(2)..*at)
            .is_some_and(|name| name == b"QK" || name == b"qk")
            && text[at + 3..].starts_with(is_key_character)
    })?;
    let key = &text[start + 3..];
    let end = key.find(|character| !is_key_character(character)).unwrap_or(key.len());
    Some(format!("QKey-{}", &key[..end]))
}

fn is_key_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || "+/=_-".contains(character)
}

/// Without marks that a messenger or an editor adds and nobody sees.
pub fn clean_pasted_text(text: &str) -> String {
    let visible =
        |character: &char| !matches!(character, '\u{feff}' | '\u{200b}'..='\u{200d}' | '\u{2060}');
    text.replace("\r\n", "\n").replace('\r', "\n").chars().filter(visible).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authority(text: &str) -> Option<String> {
        Endpoint::parse(text).map(|endpoint| endpoint.authority())
    }

    #[test]
    fn an_endpoint_is_read_or_refused_and_never_guessed() {
        for (text, expected) in [
            ("vpn.example.org", "vpn.example.org:4433"),
            (" vpn.example.org:443 ", "vpn.example.org:443"),
            ("vpn.example.org:", "vpn.example.org:4433"),
            ("[2001:db8::1]", "[2001:db8::1]:4433"),
            ("[2001:db8::1]:65535", "[2001:db8::1]:65535"),
        ] {
            assert_eq!(authority(text).as_deref(), Some(expected), "{text}");
        }
        for text in [
            "",
            "a b",
            "https://a",
            "a@b",
            "2001:db8::1",
            "a:0",
            "a:65536",
            "a:+1",
            "a:x",
            "[",
            "[]",
            "[::1]x",
            "[::1]:",
            ":1",
            "ä.de",
        ] {
            assert_eq!(authority(text), None, "{text}");
        }
    }

    #[test]
    fn only_a_server_with_a_name_covers_for_itself() {
        let cover = |text| Endpoint::parse(text).map(|endpoint| endpoint.cover_name());
        assert_eq!(cover("VPN.example.org:1").as_deref(), Some("vpn.example.org"));
        assert_eq!(cover("203.0.113.1").as_deref(), Some(DEFAULT_SNI));
        assert_eq!(cover("[::1]").as_deref(), Some(DEFAULT_SNI));
        // Not an address, so it is a name.
        assert_eq!(cover("999.0.0.1").as_deref(), Some("999.0.0.1"));
    }

    #[test]
    fn a_qkey_is_found_in_any_text() {
        assert_eq!(find_qkey("Your key: qkey-abc_1=, enjoy").as_deref(), Some("QKey-abc_1="));
        assert_eq!(find_qkey("key- QKey- QKey-x").as_deref(), Some("QKey-x"));
        assert_eq!(find_qkey("ey-abc"), None);
        assert_eq!(find_qkey("Qkey-abc"), None);
        assert_eq!(clean_pasted_text("\u{feff}QKey-\u{200b}a\r\nb\rc"), "QKey-a\nb\nc");
    }

    #[test]
    fn country_codes_have_two_letters() {
        assert_eq!(country_code(" de "), Ok(Some("DE".to_owned())));
        assert_eq!(country_code(""), Ok(None));
        assert!(
            country_code("D1").is_err()
                && country_code("DEU").is_err()
                && country_code("ä").is_err()
        );
    }
}
