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

/// Unit and value with about three digits, `step` between two units.
fn scaled(value: f64, step: f64, units: &[&str]) -> String {
    let (mut value, mut unit) = (value.max(0.0), 0);
    while value >= step && unit + 1 < units.len() {
        value /= step;
        unit += 1;
    }
    let digits = if value >= 100.0 {
        0
    } else if value >= 10.0 {
        1
    } else {
        2
    };
    format!("{value:.digits$} {}", units[unit])
}

/// A rate with about three digits.
pub fn short_bit_rate(bits_per_second: f64) -> String {
    scaled(bits_per_second, 1000.0, &["bit/s", "Kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"])
}

/// An amount of data with about three digits.
pub fn short_bytes(bytes: u64) -> String {
    scaled(bytes as f64, KIB, &["B", "KB", "MB", "GB", "TB"])
}

/// A whole number in groups of three digits.
pub fn count(value: u64) -> String {
    let digits = value.to_string();
    let mut text = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// The two biggest units of a duration.
pub fn short_duration(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3600 => format!("{}m {}s", seconds / 60, seconds % 60),
        _ => format!("{}h {}m", seconds / 3600, seconds / 60 % 60),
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
    fn short_numbers_have_about_three_digits() {
        assert_eq!(
            [
                short_bit_rate(0.0),
                short_bit_rate(999.0),
                short_bit_rate(19_800_000.0),
                short_bit_rate(3_172_000.0)
            ],
            ["0.00 bit/s", "999 bit/s", "19.8 Mbit/s", "3.17 Mbit/s"]
        );
        assert_eq!(
            [short_bytes(0), short_bytes(1_234_567_890), short_bytes(98_765_432)],
            ["0.00 B", "1.15 GB", "94.2 MB"]
        );
        assert_eq!(
            [count(0), count(999), count(1234), count(1_234_567)],
            ["0", "999", "1,234", "1,234,567"]
        );
        assert_eq!(
            [short_duration(59), short_duration(75), short_duration(93_784)],
            ["59s", "1m 15s", "26h 3m"]
        );
    }

    #[test]
    fn only_country_codes_have_a_flag() {
        assert_eq!(flag("de"), "🇩🇪");
        assert_eq!([flag(""), flag("D"), flag("D1"), flag("DEU"), flag("ä")], ["", "", "", "", ""]);
    }
}
