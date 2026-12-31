//! Numbers and times in the form the interfaces show them.

const KIB: f64 = 1024.0;

pub fn bytes(bytes: u64) -> String {
    let value = bytes as f64;
    if value >= KIB * KIB * KIB {
        format!("{:.2} GB", value / (KIB * KIB * KIB))
    } else if value >= KIB * KIB {
        format!("{:.1} MB", value / (KIB * KIB))
    } else if value >= KIB {
        format!("{:.1} KB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn bit_rate(bits_per_second: f64) -> String {
    if bits_per_second >= 1e9 {
        format!("{:.2} Gbps", bits_per_second / 1e9)
    } else if bits_per_second >= 1e6 {
        format!("{:.1} Mbps", bits_per_second / 1e6)
    } else if bits_per_second >= 1e3 {
        format!("{:.1} Kbps", bits_per_second / 1e3)
    } else {
        format!("{bits_per_second:.0} bps")
    }
}

pub fn duration(seconds: u64) -> String {
    let (days, hours, minutes) = (seconds / 86_400, seconds / 3600 % 24, seconds / 60 % 60);
    let clock = format!("{hours:02}:{minutes:02}:{:02}", seconds % 60);
    if days > 0 {
        format!("{days}d {clock}")
    } else {
        clock
    }
}

/// The flag of a two letter country code, or nothing for anything else.
pub fn flag(country_code: &str) -> String {
    let letters = country_code.as_bytes();
    if letters.len() != 2 || !letters.iter().all(u8::is_ascii_alphabetic) {
        return String::new();
    }
    letters
        .iter()
        .filter_map(|letter| {
            char::from_u32(0x1f1e6 + u32::from(letter.to_ascii_uppercase() - b'A'))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_change_their_unit_exactly_at_its_size() {
        assert_eq!(
            [bytes(1023), bytes(1024), bytes(1 << 20), bytes(1 << 30)],
            ["1023 B", "1.0 KB", "1.0 MB", "1.00 GB"]
        );
        assert_eq!(
            [bit_rate(999.0), bit_rate(1e3), bit_rate(23_400_000.0), bit_rate(1e9)],
            ["999 bps", "1.0 Kbps", "23.4 Mbps", "1.00 Gbps"]
        );
        assert_eq!(
            [duration(59), duration(4521), duration(90_061)],
            ["00:00:59", "01:15:21", "1d 01:01:01"]
        );
    }

    #[test]
    fn only_country_codes_have_a_flag() {
        assert_eq!(flag("de"), "🇩🇪");
        assert_eq!([flag(""), flag("D"), flag("D1"), flag("DEU"), flag("ä")], ["", "", "", "", ""]);
    }
}
