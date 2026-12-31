//! Reads and changes single values of the server configuration. Everything else in the file, comments included, stays as
//! the administrator wrote it.
use toml::{Table, Value};

/// Section and key of a value.
pub type Key = (&'static str, &'static str);

fn section_name(line: &str) -> Option<&str> {
    let (name, _) = line.trim().strip_prefix('[')?.split_once(']')?;
    Some(name.trim()).filter(|name| !name.is_empty())
}

fn key_and_value(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    let (key, value) = line.split_once('=')?;
    Some((key.trim(), value.trim())).filter(|(key, _)| !key.is_empty())
}

/// Lines of a section with their numbers, without its headline.
fn section_lines<'a>(text: &'a str, section: &'a str) -> impl Iterator<Item = (usize, &'a str)> {
    let mut is_inside = false;
    text.split('\n').enumerate().filter(move |(_, line)| match section_name(line) {
        Some(name) => {
            is_inside = name == section;
            false
        }
        None => is_inside,
    })
}

/// The value as plain text. A key that is written in another way, for example in an inline table, is found as well.
pub fn read(text: &str, (section, key): Key) -> Option<String> {
    let written = section_lines(text, section)
        .filter_map(|(_, line)| key_and_value(line))
        .filter(|(name, _)| *name == key)
        .last();
    if let Some((_, value)) = written {
        let value = value.split('#').next().unwrap_or_default().trim();
        let value = value.strip_prefix('"').unwrap_or(value);
        let value = value.strip_suffix('"').unwrap_or(value).trim();
        if !value.is_empty() {
            return Some(value.to_owned());
        }
    }
    let mut table = &text.parse::<Table>().ok()?;
    for part in section.split('.') {
        table = table.get(part)?.as_table()?;
    }
    match table.get(key)? {
        Value::String(value) => Some(value.clone()).filter(|value| !value.is_empty()),
        Value::Boolean(value) => Some(value.to_string()),
        Value::Integer(value) => Some(value.to_string()),
        Value::Float(value) => Some(value.to_string()),
        Value::Array(_) | Value::Table(_) | Value::Datetime(_) => None,
    }
}

/// The text with one value replaced or added. `value` is written as TOML. Returns nothing when the value would not have
/// that meaning afterwards, for example because the key also exists in an inline table.
pub fn write(text: &str, key: Key, value: &str) -> Option<String> {
    let (section, name) = key;
    let mut lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
    let present = section_lines(text, section)
        .filter(|(_, line)| key_and_value(line).is_some_and(|(each, _)| each == name))
        .last();
    if let Some((number, line)) = present {
        let comment =
            line.find('#').map(|at| format!(" {}", line[at..].trim_end())).unwrap_or_default();
        lines[number] = format!("{name} = {value}{comment}");
    } else if let Some(headline) = lines.iter().position(|line| section_name(line) == Some(section))
    {
        let next = lines[headline + 1..].iter().position(|line| section_name(line).is_some());
        let at = next.map_or(lines.len(), |distance| headline + 1 + distance);
        lines.insert(at, format!("{name} = {value}"));
    } else {
        if lines.last().is_some_and(|line| !line.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.extend([format!("[{section}]"), format!("{name} = {value}")]);
    }
    let changed = lines.join("\n");
    let expected = value.trim().trim_matches(['"', '\'']);
    let is_right = read(&changed, key).unwrap_or_default() == expected;
    let breaks = text.parse::<Table>().is_ok() && changed.parse::<Table>().is_err();
    (is_right && !breaks).then_some(changed)
}

/// Quotes a text for a TOML file.
pub fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Files of very old versions contain `\n` as two characters instead of line breaks.
pub fn with_line_breaks(text: &str) -> String {
    let is_one_line = text.matches('\n').count() <= 1;
    let has_escaped = ["\\n[", "]\\n", "\\n#", "\\n\\n"].iter().any(|mark| text.contains(mark));
    if is_one_line && has_escaped && !text.contains("\"\\\\n\"") && !text.contains("'\\\\n'") {
        text.replace("\\n", "\n")
    } else {
        text.to_owned()
    }
}

/// Whether two files mean the same to the server, whatever their line ends are.
pub fn is_same(first: &str, second: &str) -> bool {
    let plain = |text: &str| with_line_breaks(text).replace("\r\n", "\n").trim_end().to_owned();
    plain(first) == plain(second)
}

const COVER_TARGETS: Key = ("stealth", "reality_cover_targets");
/// The name of the same list in old files.
const OLD_COVER_TARGETS: Key = ("stealth", "fronting_domains");

/// The cover targets as text with commas.
pub fn cover_targets(text: &str) -> String {
    for key in [COVER_TARGETS, OLD_COVER_TARGETS] {
        let list = read(text, key).and_then(|list| format!("list = {list}").parse::<Table>().ok());
        let names: Vec<_> = list
            .iter()
            .filter_map(|table| table.get("list")?.as_array())
            .flatten()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        if !names.is_empty() {
            return names.join(", ");
        }
    }
    String::new()
}

pub fn write_cover_targets(text: &str, targets: &str) -> Option<String> {
    let names: Vec<_> =
        targets.split(',').map(str::trim).filter(|name| !name.is_empty()).map(quoted).collect();
    let changed = write(text, COVER_TARGETS, &format!("[{}]", names.join(", ")))?;
    if read(&changed, OLD_COVER_TARGETS).is_some() {
        // Otherwise the old list would win over the new one.
        write(&changed, OLD_COVER_TARGETS, "[]")
    } else {
        Some(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "# top\n[transport]\nmtu = 1400 # outer\n\n[stealth]\nmode = \"dynamic\"\n";
    const MTU: Key = ("transport", "mtu");

    #[test]
    fn a_value_is_changed_in_place_and_nothing_else() {
        assert_eq!(read(FILE, MTU).as_deref(), Some("1400"));
        assert_eq!(
            write(FILE, MTU, "1300").as_deref(),
            Some("# top\n[transport]\nmtu = 1300 # outer\n\n[stealth]\nmode = \"dynamic\"\n")
        );
        assert_eq!(write(FILE, ("transport", "cc_algorithm"), "\"bbr3\"").as_deref(), Some("# top\n[transport]\nmtu = 1400 # outer\n\ncc_algorithm = \"bbr3\"\n[stealth]\nmode = \"dynamic\"\n"));
        assert_eq!(
            write("a = 1", ("fec", "mode"), "\"off\"").as_deref(),
            Some("a = 1\n\n[fec]\nmode = \"off\"")
        );
    }

    #[test]
    fn a_value_in_an_unusual_form_is_read_and_never_written_twice() {
        let inline = "transport = { mtu = 1400 }";
        assert_eq!(read(inline, MTU).as_deref(), Some("1400"));
        assert_eq!(write(inline, MTU, "1300"), None);
        assert_eq!(read("[a.b]\nc = true", ("a.b", "c")).as_deref(), Some("true"));
        assert_eq!(read(FILE, ("transport", "missing")), None);
    }

    #[test]
    fn cover_targets_are_edited_as_text_and_the_old_list_gives_way() {
        let old = "[stealth]\nfronting_domains = [\"a.example\", 'b.example']\n";
        assert_eq!(cover_targets(old), "a.example, b.example");
        let new = write_cover_targets(old, " c.example ,, d.example:443").unwrap_or_default();
        assert_eq!(cover_targets(&new), "c.example, d.example:443");
        assert!(new.contains("fronting_domains = []"), "{new}");
        assert_eq!(cover_targets(&write_cover_targets(&new, "").unwrap_or_default()), "");
    }

    #[test]
    fn files_with_other_line_breaks_are_understood() {
        assert_eq!(with_line_breaks("[a]\\nb = 1\\n[c]"), "[a]\nb = 1\n[c]");
        assert_eq!(with_line_breaks("a = \"x\\ny\"\n[b]\nc = 1"), "a = \"x\\ny\"\n[b]\nc = 1");
        assert!(is_same("a = 1\r\n", "a = 1") && !is_same("a = 1", "a = 2"));
    }
}
