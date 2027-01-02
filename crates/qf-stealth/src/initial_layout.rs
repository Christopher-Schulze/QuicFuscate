//! How a browser cuts its ClientHello into frames.
//!
//! Everybody can open an Initial packet, so the order, the number and the size of its frames belong to the fingerprint.
//! Cutting also keeps the server name from standing in the packet in one piece.

use rand::{Rng, RngCore};
use serde::Deserialize;
use std::ops::{Range, RangeInclusive};

/// Least and most cuts, and least and most pings, that Chromium's chaos protection adds to one packet.
const SHUFFLED_EXTRA_FRAMES: RangeInclusive<usize> = 2..=10;
/// Chromium keeps at least this much of the start in the first packet: everything before the extensions. Up to 31 bytes more.
const SHORTEST_START: usize = 55;
/// Chromium counts this much for a CRYPTO frame around the data of a ClientHello.
const FRAME_AROUND_DATA: usize = 5;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InitialLayout {
    /// One piece behind a ping.
    #[default]
    Whole,
    /// Firefox: cut in the middle of the server name, the later half first.
    SplitName,
    /// Chrome: random pieces in random order, with pings and padding between them.
    Shuffled,
}

/// A part of the payload of one packet.
/// A part of the payload of one packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitialPiece {
    /// A CRYPTO frame with this part of the handshake.
    Crypto(Range<u64>),
    Ping,
    /// This many PADDING frames.
    Padding(usize),
}

impl InitialLayout {
    /// Where this browser cuts a complete ClientHello, if it has a fixed place.
    pub fn cut_of(self, hello: &[u8]) -> Option<u64> {
        let cut = if self == Self::SplitName { middle_of_server_name(hello) } else { None };
        cut.map(|cut| cut as u64)
    }

    /// How much of the start and of the end of a complete ClientHello the first packet carries, if it does not fit into one
    /// packet with `room` bytes for frames. The middle follows in the next packets, so none of them shows the message.
    pub fn ends_of(
        self,
        hello: &[u8],
        room: usize,
        random: &mut dyn RngCore,
    ) -> Option<(usize, usize)> {
        let length = hello.len();
        let (start, in_first) = match self {
            Self::Whole => return None,
            Self::SplitName => {
                let middle = middle_of_server_name(hello)?;
                let in_first = length / length.div_ceil(room.max(1));
                // One half of the server name is in this packet, the other one in another. A name far behind has its later
                // half here.
                let start = if middle <= in_first {
                    middle
                } else {
                    in_first.checked_sub(length - middle)?
                };
                (start, in_first)
            }
            Self::Shuffled => {
                let in_other = room.checked_sub(FRAME_AROUND_DATA).filter(|size| *size > 0)?;
                let occupied = length + FRAME_AROUND_DATA;
                let share = occupied.div_ceil(occupied.div_ceil(in_other));
                (SHORTEST_START + random.random_range(0..32), share.checked_sub(FRAME_AROUND_DATA)?)
            }
        };
        let end = in_first.checked_sub(start).filter(|end| *end > 0)?;
        (start > 0 && start + end < length).then_some((start, end))
    }

    /// The payload for these parts of the handshake, with the place from [`Self::cut_of`]. It carries every byte once and takes
    /// at most `room` bytes, unless the data alone needs more.
    pub fn arrange(
        self,
        parts: &[Range<u64>],
        cut: Option<u64>,
        room: usize,
        random: &mut dyn RngCore,
    ) -> Vec<InitialPiece> {
        match self {
            Self::Whole => std::iter::once(InitialPiece::Ping)
                .chain(parts.iter().cloned().map(InitialPiece::Crypto))
                .collect(),
            // The later part always comes first. A message in one packet is cut in the middle of the name.
            Self::SplitName => match (parts, cut) {
                ([part], Some(cut)) if part.start < cut && cut < part.end => {
                    vec![InitialPiece::Crypto(cut..part.end), InitialPiece::Crypto(part.start..cut)]
                }
                _ => parts.iter().rev().cloned().map(InitialPiece::Crypto).collect(),
            },
            Self::Shuffled => shuffle(parts.to_vec(), room, random),
        }
    }
}

fn shuffle(mut parts: Vec<Range<u64>>, room: usize, random: &mut dyn RngCore) -> Vec<InitialPiece> {
    let length = |parts: &[Range<u64>]| -> usize { parts.iter().map(crypto_frame_len).sum() };
    for _ in 0..random.random_range(SHUFFLED_EXTRA_FRAMES) {
        let index = random.random_range(0..parts.len());
        let part = parts[index].clone();
        if part.end - part.start < 2 {
            continue;
        }
        let cut = random.random_range(part.start + 1..part.end);
        parts[index] = part.start..cut;
        parts.push(cut..part.end);
        // One byte stays for a ping.
        if length(&parts) >= room {
            parts.pop();
            parts[index] = part;
            break;
        }
    }
    let mut left = room.saturating_sub(length(&parts));
    let pings = random.random_range(SHUFFLED_EXTRA_FRAMES).min(left);
    left -= pings;
    let mut frames: Vec<_> = parts.into_iter().map(InitialPiece::Crypto).collect();
    frames.extend(std::iter::repeat_n(InitialPiece::Ping, pings));
    for index in (1..frames.len()).rev() {
        frames.swap(index, random.random_range(0..=index));
    }
    let mut pieces = Vec::with_capacity(frames.len() * 2 + 1);
    for frame in frames {
        let padding = random.random_range(0..=left);
        if padding > 0 {
            pieces.push(InitialPiece::Padding(padding));
            left -= padding;
        }
        pieces.push(frame);
    }
    if left > 0 {
        pieces.push(InitialPiece::Padding(left));
    }
    pieces
}

/// Length of a CRYPTO frame: type, offset, length and data.
fn crypto_frame_len(part: &Range<u64>) -> usize {
    let varint = |value: u64| match value {
        0..0x40 => 1,
        0x40..0x4000 => 2,
        0x4000..0x4000_0000 => 4,
        _ => 8,
    };
    let length = part.end - part.start;
    1 + varint(part.start) + varint(length) + length as usize
}

/// Where Firefox cuts: behind the first half of the host name of a ClientHello.
fn middle_of_server_name(hello: &[u8]) -> Option<usize> {
    let number = |at: usize, length: usize| -> Option<usize> {
        let bytes = hello.get(at..at.checked_add(length)?)?;
        Some(bytes.iter().fold(0, |value, &byte| value << 8 | usize::from(byte)))
    };
    if number(0, 1)? != 1 {
        return None;
    }
    // Message header, version and random, then session ID, cipher suites and compression methods.
    let mut at = 4 + 34;
    at += 1 + number(at, 1)?;
    at += 2 + number(at, 2)?;
    at += 1 + number(at, 1)?;
    let end = at + 2 + number(at, 2)?;
    at += 2;
    while at + 4 <= end {
        let (id, length) = (number(at, 2)?, number(at + 2, 2)?);
        if id == 0 {
            // List length, name type and name length come before the name.
            let (name, name_len) = (at + 9, number(at + 7, 2)?);
            return (name_len > 1 && name + name_len <= hello.len()).then_some(name + name_len / 2);
        }
        at += 4 + length;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    /// A ClientHello with one extension before the server name and one behind it.
    fn hello(name: &str) -> Vec<u8> {
        hello_behind(4, name)
    }

    /// The same with this many bytes in the first extension.
    fn hello_behind(before: u16, name: &str) -> Vec<u8> {
        let mut extensions = vec![0, 0x0a];
        extensions.extend(before.to_be_bytes());
        extensions.extend(vec![0x1d; before.into()]);
        extensions.extend([0, 0]);
        let length = name.len() as u8;
        extensions.extend([0, length + 5, 0, length + 3, 0, 0, length]);
        extensions.extend(name.as_bytes());
        extensions.extend([0, 0x2b, 0, 3, 2, 3, 4]);
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.extend([0, 0, 2, 0x13, 1, 1, 0]);
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut hello = vec![1, 0];
        hello.extend((body.len() as u16).to_be_bytes());
        hello.extend(body);
        hello
    }

    /// The data of all CRYPTO frames, which must cover `range` of the message without gap or overlap.
    fn joined(pieces: &[InitialPiece], range: Range<u64>, data: &[u8]) -> Vec<u8> {
        let mut parts: Vec<_> = pieces
            .iter()
            .filter_map(|piece| match piece {
                InitialPiece::Crypto(part) => Some(part.clone()),
                _ => None,
            })
            .filter(|part| range.contains(&part.start))
            .collect();
        parts.sort_by_key(|part| part.start);
        assert!(parts.iter().all(|part| !part.is_empty()));
        assert!(parts.windows(2).all(|pair| pair[0].end == pair[1].start), "gap or overlap");
        parts
            .into_iter()
            .flat_map(|part| data[part.start as usize..part.end as usize].to_vec())
            .collect()
    }

    fn length(pieces: &[InitialPiece]) -> usize {
        pieces
            .iter()
            .map(|piece| match piece {
                InitialPiece::Crypto(part) => crypto_frame_len(part),
                InitialPiece::Ping => 1,
                InitialPiece::Padding(count) => *count,
            })
            .sum()
    }

    #[test]
    fn firefox_cuts_the_server_name_and_sends_the_later_half_first() {
        let data = hello("vpn.example.org");
        let (cut, end) = (InitialLayout::SplitName.cut_of(&data), data.len() as u64);
        let arrange = |parts: &[Range<u64>]| {
            InitialLayout::SplitName.arrange(parts, cut, 1_200, &mut rand::rng())
        };
        let middle = cut.expect("a name");
        assert!(data[..middle as usize].ends_with(b"vpn.exa"));
        assert!(data[middle as usize..].starts_with(b"mple.org"));
        let crypto = InitialPiece::Crypto;
        assert_eq!(
            arrange(std::slice::from_ref(&(0..end))),
            [crypto(middle..end), crypto(0..middle)]
        );
        assert_eq!(arrange(&[0..middle, 90..end]), [crypto(90..end), crypto(0..middle)]);
        for part in [0..middle, middle..end, 0..3] {
            assert_eq!(arrange(std::slice::from_ref(&part)), [crypto(part)]);
        }
        for data in [hello(""), vec![2; 90], vec![1], Vec::new()] {
            assert_eq!(InitialLayout::SplitName.cut_of(&data), None);
        }
        assert_eq!(InitialLayout::Shuffled.cut_of(&data), None);
    }

    /// The captures of Firefox 162 and Chrome 159 have these numbers.
    #[test]
    fn a_long_message_leaves_with_both_ends_first() {
        let mut long = hello("vpn.example.org");
        let middle = middle_of_server_name(&long).expect("a name");
        long.resize(1_891, 7);
        let ends =
            |layout: InitialLayout, data: &[u8], room| layout.ends_of(data, room, &mut rand::rng());
        assert_eq!(ends(InitialLayout::SplitName, &long, 1_211), Some((middle, 945 - middle)));
        // A name far behind.
        let mut late = hello_behind(1_280, "vpn.example.org");
        late.resize(1_891, 7);
        let middle = middle_of_server_name(&late).expect("a name");
        assert!(middle > 945);
        let end = 1_891 - middle;
        assert_eq!(ends(InitialLayout::SplitName, &late, 1_211), Some((945 - end, end)));
        long.resize(1_940, 7);
        let mut starts = std::collections::BTreeSet::new();
        for _ in 0..2_000 {
            let (start, end) = ends(InitialLayout::Shuffled, &long, 1_211).expect("two packets");
            assert_eq!(start + end, 968);
            starts.insert(start);
        }
        assert_eq!(starts, (55..87).collect());
        // Everything fits into one packet, or there is no place at all.
        for layout in [InitialLayout::Shuffled, InitialLayout::SplitName, InitialLayout::Whole] {
            assert_eq!(ends(layout, &long[..1_100], 1_211), None, "{layout:?}");
            for room in 0..90 {
                assert_eq!(ends(layout, &long[..0], room), None);
                let _ = ends(layout, &long, room);
            }
        }
        assert_eq!(ends(InitialLayout::Whole, &long, 1_211), None);
    }

    #[test]
    fn a_cut_message_of_any_length_never_panics() {
        let data = hello("vpn.example.org");
        for length in 0..=data.len() {
            assert!(middle_of_server_name(&data[..length]).is_none_or(|middle| middle < length));
        }
        let mut random = StdRng::seed_from_u64(1);
        for _ in 0..20_000 {
            let mut broken = data.clone();
            let at = random.random_range(0..broken.len());
            broken[at] = random.random();
            assert!(middle_of_server_name(&broken).is_none_or(|middle| middle < broken.len()));
        }
    }

    #[test]
    fn chrome_fills_the_packet_exactly_and_never_the_same_way() {
        let data = hello("vpn.example.org");
        let mut seen = std::collections::HashSet::new();
        let (mut whole_names, mut most_parts) = (0, 0);
        for seed in 0..1_000 {
            let mut random = StdRng::seed_from_u64(seed);
            let end = data.len() as u64;
            let room = if seed % 2 == 0 { 1_150 } else { data.len() + 20 };
            let parts = if seed % 3 == 0 { vec![0..20, 20..end] } else { vec![0..20, 30..end] };
            let pieces = InitialLayout::Shuffled.arrange(&parts, None, room, &mut random);
            for part in parts {
                let expected = &data[part.start as usize..part.end as usize];
                assert_eq!(joined(&pieces, part, &data), expected);
            }
            assert_eq!(length(&pieces), room, "{pieces:?}");
            assert!(pieces.contains(&InitialPiece::Ping));
            let parts: Vec<_> = pieces
                .iter()
                .filter_map(|piece| match piece {
                    InitialPiece::Crypto(part) => {
                        Some(&data[part.start as usize..part.end as usize])
                    }
                    _ => None,
                })
                .collect();
            most_parts = most_parts.max(parts.len());
            let name = b"vpn.example.org";
            whole_names +=
                usize::from(parts.iter().any(|part| part.windows(name.len()).any(|at| at == name)));
            seen.insert(format!("{pieces:?}"));
        }
        assert!(seen.len() > 990);
        assert_eq!(most_parts, SHUFFLED_EXTRA_FRAMES.end() + 2);
        assert!(whole_names < 900, "the name often stands in more than one piece");
        // Without any room the data still leaves.
        let pieces = InitialLayout::Shuffled.arrange(
            std::slice::from_ref(&(0..90)),
            None,
            0,
            &mut rand::rng(),
        );
        assert_eq!(pieces, [InitialPiece::Crypto(0..90)]);
    }
}
