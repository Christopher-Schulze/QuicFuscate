//! Complete browser/OS fingerprint profiles.

use crate::{parse_profile_slot, BrowserProfile, OsProfile};

// Fingerprint catalog snapshot date (YYYY-MM). The freshness audit gate
// (`bun scripts/qf.js check source`) fails when this marker is
// older than 6 months - browser personas rot, see TODO-1009.
#[doc(hidden)]
pub const PROFILE_CATALOG_SNAPSHOT: &str = "2027-01";
// Updated 2027-01: Chrome 159 and Firefox 162 as the installed browsers on macOS send them. Chromium browsers name no
// real version of the system any more (user agent reduction), and Firefox stays at macOS 10.15. Edge shares the
// major version of Chrome. Safari 18.6 is the version whose system library was captured.
const UA_CHROME_WIN: &str = concat!(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/",
    chromium_version!(),
    " Safari/537.36"
);
const UA_FIREFOX_WIN: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0";
const UA_EDGE_WIN: &str = concat!(
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/",
    chromium_version!(),
    " Safari/537.36 Edg/",
    chromium_version!()
);
const UA_EDGE_MAC: &str = concat!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/", chromium_version!(), " Safari/537.36 Edg/", chromium_version!());
const UA_EDGE_LINUX: &str = concat!(
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/",
    chromium_version!(),
    " Safari/537.36 Edg/",
    chromium_version!()
);
const UA_SAFARI_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15";
const UA_CHROME_MAC: &str = concat!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/", chromium_version!(), " Safari/537.36");
const UA_FIREFOX_MAC: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:162.0) Gecko/20100101 Firefox/162.0";
const UA_CHROME_LINUX: &str = concat!(
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/",
    chromium_version!(),
    " Safari/537.36"
);
const UA_FIREFOX_LINUX: &str =
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:162.0) Gecko/20100101 Firefox/162.0";
const UA_CHROME_ANDROID: &str = concat!(
    "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/",
    chromium_version!(),
    " Mobile Safari/537.36"
);
const UA_FIREFOX_ANDROID: &str =
    "Mozilla/5.0 (Android 16; Mobile; rv:162.0) Gecko/162.0 Firefox/162.0";
const UA_SAFARI_IOS: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1";
const LANG_EN_US_09: &str = "en-US,en;q=0.9";
const LANG_EN_US_05: &str = "en-US,en;q=0.5";

/// Represents a complete client fingerprint profile.
#[derive(Debug, Clone)]
pub struct FingerprintProfile {
    /// Target browser identity for this profile.
    pub browser: BrowserProfile,
    /// Target operating system identity for this profile.
    pub os: OsProfile,
    /// Full User-Agent header string matching the browser/OS combination.
    pub user_agent: String,
    /// Ordered list of TLS cipher suite IANA identifiers for the ClientHello.
    pub tls_cipher_suites: Vec<u16>,
    /// Accept-Language header value matching the browser/OS locale pattern.
    pub accept_language: String,
    /// QUIC initial_max_data transport parameter (bytes).
    pub initial_max_data: u64,
    /// QUIC initial_max_stream_data_bidi_local transport parameter (bytes).
    pub initial_max_stream_data_bidi_local: u64,
    /// QUIC initial_max_stream_data_bidi_remote transport parameter (bytes).
    pub initial_max_stream_data_bidi_remote: u64,
    /// QUIC initial_max_stream_data_uni transport parameter (bytes).
    pub initial_max_stream_data_uni: u64,
    /// QUIC initial_max_streams_bidi transport parameter.
    pub initial_max_streams_bidi: u64,
    /// QUIC initial_max_streams_uni transport parameter.
    pub initial_max_streams_uni: u64,
    /// QUIC max_idle_timeout transport parameter (milliseconds).
    pub max_idle_timeout: u64,
}

impl FingerprintProfile {
    /// Creates a profile only when the requested browser/OS pair is supported.
    ///
    /// [`FingerprintProfile::new`] retains a compatibility fallback for legacy
    /// callers. Configuration and CLI boundaries use this constructor so an
    /// unsupported pair cannot silently become Chrome/Windows.
    pub fn try_new(browser: BrowserProfile, os: OsProfile) -> Result<Self, String> {
        let profile = Self::new(browser, os);
        if profile.browser != browser || profile.os != os {
            return Err(format!("unsupported browser/OS combination {browser:?}@{os:?}"));
        }
        Ok(profile)
    }

    /// Creates a new profile for a given browser and OS combination, with harmonized values.
    pub fn new(browser: BrowserProfile, os: OsProfile) -> Self {
        let mut profile = match (browser, os) {
            // --- Windows Profiles ---
            (BrowserProfile::Chrome, OsProfile::Windows) => Self {
                browser, os,                user_agent: UA_CHROME_WIN.into(),
                tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
                accept_language: LANG_EN_US_09.into(),
                initial_max_data: 10_000_000,
                initial_max_stream_data_bidi_local: 1_000_000,
                initial_max_stream_data_bidi_remote: 1_000_000,
                initial_max_stream_data_uni: 1_000_000,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: 30_000,
            },
           (BrowserProfile::Firefox, OsProfile::Windows) => Self {
                browser, os,                user_agent: UA_FIREFOX_WIN.into(),
                tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
                accept_language: LANG_EN_US_05.into(),
                initial_max_data: 12_582_912,
                initial_max_stream_data_bidi_local: 1_048_576,
                initial_max_stream_data_bidi_remote: 1_048_576,
                initial_max_stream_data_uni: 1_048_576,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: 60_000,
            },
           (BrowserProfile::Edge, OsProfile::Windows) => Self {
               browser, os,               user_agent: UA_EDGE_WIN.into(),
               tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
               accept_language: LANG_EN_US_09.into(),
               initial_max_data: 10_000_000,
               initial_max_stream_data_bidi_local: 1_000_000,
               initial_max_stream_data_bidi_remote: 1_000_000,
                initial_max_stream_data_uni: 1_000_000,
               initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
               max_idle_timeout: 30_000,
           },
           (BrowserProfile::Edge, OsProfile::MacOS) => Self {
               browser, os,               user_agent: UA_EDGE_MAC.into(),
               tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
               accept_language: LANG_EN_US_09.into(),
               initial_max_data: 10_000_000,
               initial_max_stream_data_bidi_local: 1_000_000,
               initial_max_stream_data_bidi_remote: 1_000_000,
                initial_max_stream_data_uni: 1_000_000,
               initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
               max_idle_timeout: 30_000,
           },
           (BrowserProfile::Edge, OsProfile::Linux) => Self {
               browser, os,               user_agent: UA_EDGE_LINUX.into(),
               tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
               accept_language: LANG_EN_US_09.into(),
               initial_max_data: 10_000_000,
               initial_max_stream_data_bidi_local: 1_000_000,
               initial_max_stream_data_bidi_remote: 1_000_000,
                initial_max_stream_data_uni: 1_000_000,
               initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
               max_idle_timeout: 30_000,
           },
            // --- macOS Profiles ---
           (BrowserProfile::Safari, OsProfile::MacOS) => Self {
                browser, os,                user_agent: UA_SAFARI_MAC.into(),
                tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc009, 0xc013, 0xc00a, 0xc014],
                accept_language: LANG_EN_US_09.into(),
                initial_max_data: 15_728_640,
                initial_max_stream_data_bidi_local: 2_097_152,
                initial_max_stream_data_bidi_remote: 2_097_152,
                initial_max_stream_data_uni: 2_097_152,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: 45_000,
            },
            (BrowserProfile::Chrome, OsProfile::MacOS) => Self {
                browser, os,                user_agent: UA_CHROME_MAC.into(),
                tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
                accept_language: LANG_EN_US_09.into(),
                initial_max_data: 10_000_000,
                initial_max_stream_data_bidi_local: 1_000_000,
                initial_max_stream_data_bidi_remote: 1_000_000,
                initial_max_stream_data_uni: 1_000_000,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: 30_000,
            },
            (BrowserProfile::Firefox, OsProfile::MacOS) => Self {
                browser, os,                user_agent: UA_FIREFOX_MAC.into(),
                tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
                accept_language: LANG_EN_US_05.into(),
                initial_max_data: 12_582_912,
                initial_max_stream_data_bidi_local: 1_048_576,
                initial_max_stream_data_bidi_remote: 1_048_576,
                initial_max_stream_data_uni: 1_048_576,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: 60_000,
            },
            (BrowserProfile::Chrome, OsProfile::Linux) => Self {
                browser, os,                user_agent: UA_CHROME_LINUX.into(),
                tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
                accept_language: LANG_EN_US_09.into(),
                initial_max_data: 10_000_000,
                initial_max_stream_data_bidi_local: 1_000_000,
                initial_max_stream_data_bidi_remote: 1_000_000,
                initial_max_stream_data_uni: 1_000_000,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: 30_000,
            },
            (BrowserProfile::Firefox, OsProfile::Linux) => Self {
                browser, os,                user_agent: UA_FIREFOX_LINUX.into(),
                tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
                accept_language: LANG_EN_US_05.into(),
                initial_max_data: 12_582_912,
                initial_max_stream_data_bidi_local: 1_048_576,
                initial_max_stream_data_bidi_remote: 1_048_576,
                initial_max_stream_data_uni: 1_048_576,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: 60_000,
            },
            (BrowserProfile::Chrome, OsProfile::Android) => Self {
                browser, os,                user_agent: UA_CHROME_ANDROID.into(),
                tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
                accept_language: LANG_EN_US_09.into(),
                initial_max_data: 5_000_000,
                initial_max_stream_data_bidi_local: 500_000,
                initial_max_stream_data_bidi_remote: 500_000,
                initial_max_stream_data_uni: 500_000,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: 30_000,
            },
            (BrowserProfile::Firefox, OsProfile::Android) => Self {
                browser, os,                user_agent: UA_FIREFOX_ANDROID.into(),
                tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
                accept_language: LANG_EN_US_09.into(),
                initial_max_data: 5_000_000,
                initial_max_stream_data_bidi_local: 500_000,
                initial_max_stream_data_bidi_remote: 500_000,
                initial_max_stream_data_uni: 500_000,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: 30_000,
            },
            (BrowserProfile::Edge, OsProfile::Android) => Self {
                browser, os,                user_agent: concat!("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/", chromium_version!(), " Mobile Safari/537.36 EdgA/", chromium_version!()).to_string(),
                tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc013, 0xc014],
                accept_language: LANG_EN_US_09.into(),
                initial_max_data: 5_000_000,
                initial_max_stream_data_bidi_local: 500_000,
                initial_max_stream_data_bidi_remote: 500_000,
                initial_max_stream_data_uni: 500_000,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: 30_000,
            },
            (BrowserProfile::Safari, OsProfile::IOS) => Self {
                browser, os,                user_agent: UA_SAFARI_IOS.into(),
                tls_cipher_suites: vec![0x1301, 0x1302, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc009, 0xc013, 0xc00a, 0xc014],
                accept_language: LANG_EN_US_09.into(),
                initial_max_data: 5_000_000,
                initial_max_stream_data_bidi_local: 500_000,
                initial_max_stream_data_bidi_remote: 500_000,
                initial_max_stream_data_uni: 500_000,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: 30_000,
            },
            // --- Fallback Profile ---
            _ => Self::new(BrowserProfile::Chrome, OsProfile::Windows),
        };

        // Flow-control transport parameters come from the checked-in capture
        // fixture for this engine family (TODO-1047): the same parsed values
        // drive both the Initial transport-parameter block and the runtime
        // transport configuration, so they cannot drift apart.
        crate::transport_params::apply_to_fingerprint(&mut profile);
        profile
    }
}

/// Resolve one validated rotation slot into a concrete fingerprint.
///
/// `FingerprintProfile::new` has a historical fallback for unsupported
/// browser/OS combinations. Rotation configuration must not inherit that
/// fallback because it would silently replace the requested persona.
#[doc(hidden)]
pub fn parse_fingerprint_profile_slot(
    value: &str,
    default_os: OsProfile,
) -> Result<FingerprintProfile, String> {
    let (browser, os) = parse_profile_slot(value, default_os)?;
    FingerprintProfile::try_new(browser, os)
        .map_err(|_| format!("unsupported browser/OS combination '{value}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_profile_owns_complete_browser_contract() {
        let profile = FingerprintProfile::new(BrowserProfile::Firefox, OsProfile::Linux);

        assert_eq!(profile.browser, BrowserProfile::Firefox);
        assert_eq!(profile.os, OsProfile::Linux);
        assert_eq!(profile.user_agent, UA_FIREFOX_LINUX);
        assert_eq!(profile.accept_language, LANG_EN_US_05);
    }

    #[test]
    fn compatibility_constructor_falls_back_but_strict_constructor_rejects() {
        let fallback = FingerprintProfile::new(BrowserProfile::Edge, OsProfile::IOS);

        assert_eq!(fallback.browser, BrowserProfile::Chrome);
        assert_eq!(fallback.os, OsProfile::Windows);
        assert!(FingerprintProfile::try_new(BrowserProfile::Edge, OsProfile::IOS).is_err());
    }

    #[test]
    fn rotation_slot_parser_preserves_strict_persona_validation() {
        let profile = parse_fingerprint_profile_slot("firefox@linux", OsProfile::Windows)
            .expect("supported Firefox/Linux persona");
        assert_eq!((profile.browser, profile.os), (BrowserProfile::Firefox, OsProfile::Linux));
        assert!(parse_fingerprint_profile_slot("edge@ios", OsProfile::Windows).is_err());
    }
}
