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

fn parsed(value: &str) -> Option<Value> {
    format!("value = {value}").parse::<Table>().ok()?.remove("value")
}

fn find(text: &str, (section, key): Key) -> Option<Value> {
    if let Ok(document) = text.parse::<Table>() {
        let mut table = &document;
        for part in section.split('.') {
            table = table.get(part)?.as_table()?;
        }
        return table.get(key).cloned();
    }
    // A file with a mistake somewhere still shows what its lines say. The last one counts.
    let (_, value) = section_lines(text, section)
        .filter_map(|(_, line)| key_and_value(line))
        .filter(|(name, _)| *name == key)
        .last()?;
    parsed(value)
        .or_else(|| Some(Value::String(value.split('#').next()?.trim().trim_matches('"').into())))
}

/// The value as plain text, or nothing for a list, a table and an empty text.
pub fn read(text: &str, key: Key) -> Option<String> {
    match find(text, key)? {
        Value::String(value) => Some(value).filter(|value| !value.trim().is_empty()),
        Value::Boolean(value) => Some(value.to_string()),
        Value::Integer(value) => Some(value.to_string()),
        Value::Float(value) => Some(value.to_string()),
        Value::Array(_) | Value::Table(_) | Value::Datetime(_) => None,
    }
}

/// How many lines a value takes, and the comment behind it. A list may go over several lines.
fn extent(lines: &[String]) -> (usize, &str) {
    for count in 1..=lines.len() {
        let (before, last) = (&lines[..count - 1], lines[count - 1].as_str());
        let ends = last.match_indices('#').map(|(at, _)| at).chain([last.len()]);
        for end in ends {
            let mut value = before.join("\n");
            value.push('\n');
            value.push_str(&last[..end]);
            if value.trim_start().parse::<Table>().is_ok() {
                return (count, last[end..].trim_end());
            }
        }
    }
    let first = lines.first().map_or("", String::as_str);
    (1, first.find('#').map_or("", |at| first[at..].trim_end()))
}

/// The text with one value replaced or added. `value` is written as TOML. Returns nothing when the value would not have
/// that meaning afterwards, for example because the key also exists in an inline table.
pub fn write(text: &str, key: Key, value: &str) -> Option<String> {
    let (section, name) = key;
    let mut lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
    let present = section_lines(text, section)
        .filter(|(_, line)| key_and_value(line).is_some_and(|(each, _)| each == name))
        .last();
    if let Some((number, _)) = present {
        let (count, comment) = extent(&lines[number..]);
        let space = if comment.is_empty() { "" } else { " " };
        let line = format!("{name} = {value}{space}{comment}");
        lines.splice(number..number + count, [line]);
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
    let is_right = find(&changed, key) == parsed(value);
    let breaks = text.parse::<Table>().is_ok() && changed.parse::<Table>().is_err();
    (is_right && !breaks).then_some(changed)
}

/// Quotes a text for a TOML file, which knows every escape of JSON.
pub fn quoted(text: &str) -> String {
    serde_json::Value::from(text).to_string()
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

/// The cover targets as text with commas. The server uses both lists together, the new one first.
pub fn cover_targets(text: &str) -> String {
    let lists = [COVER_TARGETS, OLD_COVER_TARGETS].map(|key| find(text, key));
    let names: Vec<_> = lists
        .iter()
        .flatten()
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .collect();
    names.join(", ")
}

pub fn write_cover_targets(text: &str, targets: &str) -> Option<String> {
    let names: Vec<_> =
        targets.split(',').map(str::trim).filter(|name| !name.is_empty()).map(quoted).collect();
    let changed = write(text, COVER_TARGETS, &format!("[{}]", names.join(", ")))?;
    if find(&changed, OLD_COVER_TARGETS).is_some() {
        // Otherwise the server would add the old list to the new one.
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
    fn a_list_over_several_lines_is_shown_and_replaced_as_a_whole() {
        let file = "[stealth]\nreality_cover_targets = [\n  \"a.example\", # first ]\n  \"b.example\",\n] # both\nmode = \"dynamic\"\n";
        assert_eq!(cover_targets(file), "a.example, b.example");
        assert_eq!(
            write_cover_targets(file, "c.example").as_deref(),
            Some("[stealth]\nreality_cover_targets = [\"c.example\"] # both\nmode = \"dynamic\"\n")
        );
    }

    #[test]
    fn both_lists_are_shown_because_the_server_uses_both() {
        let file = "[stealth]\nreality_cover_targets = [\"new.example\"]\nfronting_domains = [\"old.example\"]\n";
        assert_eq!(cover_targets(file), "new.example, old.example");
        let changed = write_cover_targets(file, "new.example, old.example").unwrap_or_default();
        assert_eq!(cover_targets(&changed), "new.example, old.example");
    }

    #[test]
    fn whatever_is_typed_is_saved_exactly_or_not_at_all() {
        let file = "# mine\n[stealth]\nmode = \"dynamic\" # keep # this\n";
        for typed in [
            "a\\b.example",
            "quote\".example",
            "hash#.example",
            "tab\t.example",
            "line\nbreak.example",
            "bell\u{7}.example",
            "b\u{fc}cher.example",
            "[2001:db8::1]:443",
            "same.example, same.example",
        ] {
            let changed = write_cover_targets(file, typed).unwrap_or_default();
            assert_eq!(cover_targets(&changed), typed, "{changed}");
            assert!(changed.starts_with(file), "{changed}");
            assert_eq!(write_cover_targets(&changed, typed).as_deref(), Some(changed.as_str()));
        }
    }

    #[test]
    fn a_file_with_a_mistake_shows_what_its_lines_say() {
        let twice = "[transport]\nmtu = 1400\nmtu = 1500 # last\ncc_algorithm = \"reno\n";
        assert_eq!(read(twice, MTU).as_deref(), Some("1500"));
        assert_eq!(read(twice, ("transport", "cc_algorithm")).as_deref(), Some("reno"));
        assert_eq!(cover_targets("[stealth]\nreality_cover_targets = [\"a.example\", 7"), "");
    }

    #[test]
    fn files_with_other_line_breaks_are_understood() {
        assert_eq!(with_line_breaks("[a]\\nb = 1\\n[c]"), "[a]\nb = 1\n[c]");
        assert_eq!(with_line_breaks("a = \"x\\ny\"\n[b]\nc = 1"), "a = \"x\\ny\"\n[b]\nc = 1");
        assert!(is_same("a = 1\r\n", "a = 1") && !is_same("a = 1", "a = 2"));
    }
}
