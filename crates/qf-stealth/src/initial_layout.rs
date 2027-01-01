//! How a browser cuts its ClientHello into frames.
//!
//! Everybody can open an Initial packet, so the order, the number and the size of its frames belong to the fingerprint.
//! Cutting also keeps the server name from standing in the packet in one piece.

use rand::{Rng, RngCore};
use serde::Deserialize;
use std::ops::Range;

/// Most cuts and most pings in one packet, as Chromium's chaos protection adds them.
const SHUFFLED_EXTRA_FRAMES: usize = 10;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitialPiece {
    /// A CRYPTO frame with this part of the handshake data.
    Crypto(Range<usize>),
    Ping,
    /// This many PADDING frames.
    Padding(usize),
}

impl InitialLayout {
    /// The payload for `data`, which starts at `offset` of the handshake. It carries every byte once and takes at most
    /// `room` bytes, unless `data` alone needs more.
    pub fn arrange(
        self,
        data: &[u8],
        offset: u64,
        room: usize,
        random: &mut dyn RngCore,
    ) -> Vec<InitialPiece> {
        let whole = 0..data.len();
        match self {
            Self::Whole => vec![InitialPiece::Ping, InitialPiece::Crypto(whole)],
            Self::SplitName => match middle_of_server_name(data).filter(|_| offset == 0) {
                Some(middle) => {
                    vec![InitialPiece::Crypto(middle..data.len()), InitialPiece::Crypto(0..middle)]
                }
                None => vec![InitialPiece::Crypto(whole)],
            },
            Self::Shuffled => shuffle(whole, offset, room, random),
        }
    }
}

fn shuffle(
    whole: Range<usize>,
    offset: u64,
    room: usize,
    random: &mut dyn RngCore,
) -> Vec<InitialPiece> {
    let length = |parts: &[Range<usize>]| -> usize {
        parts.iter().map(|part| crypto_frame_len(offset, part)).sum()
    };
    let mut parts = vec![whole];
    for _ in 0..random.random_range(0..=SHUFFLED_EXTRA_FRAMES) {
        let index = random.random_range(0..parts.len());
        let part = parts[index].clone();
        if part.len() < 2 {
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
    let pings = random.random_range(1..=SHUFFLED_EXTRA_FRAMES).min(left);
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
fn crypto_frame_len(offset: u64, part: &Range<usize>) -> usize {
    let varint = |value: u64| match value {
        0..0x40 => 1,
        0x40..0x4000 => 2,
        0x4000..0x4000_0000 => 4,
        _ => 8,
    };
    1 + varint(offset + part.start as u64) + varint(part.len() as u64) + part.len()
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
        let mut extensions = vec![0, 0x0a, 0, 4, 0, 2, 0, 0x1d, 0, 0];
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

    fn joined(pieces: &[InitialPiece], data: &[u8]) -> Vec<u8> {
        let mut parts: Vec<_> = pieces
            .iter()
            .filter_map(|piece| match piece {
                InitialPiece::Crypto(part) => Some(part.clone()),
                _ => None,
            })
            .collect();
        parts.sort_by_key(|part| part.start);
        assert!(parts.iter().all(|part| !part.is_empty()));
        assert!(parts.windows(2).all(|pair| pair[0].end == pair[1].start), "gap or overlap");
        parts.into_iter().flat_map(|part| data[part].to_vec()).collect()
    }

    fn length(pieces: &[InitialPiece], offset: u64) -> usize {
        pieces
            .iter()
            .map(|piece| match piece {
                InitialPiece::Crypto(part) => crypto_frame_len(offset, part),
                InitialPiece::Ping => 1,
                InitialPiece::Padding(count) => *count,
            })
            .sum()
    }

    #[test]
    fn firefox_cuts_the_server_name_and_sends_the_later_half_first() {
        let data = hello("vpn.example.org");
        let pieces = InitialLayout::SplitName.arrange(&data, 0, 1_200, &mut rand::rng());
        let [InitialPiece::Crypto(first), InitialPiece::Crypto(second)] = &pieces[..] else {
            panic!("two pieces expected: {pieces:?}");
        };
        assert!(data[second.clone()].ends_with(b"vpn.exa"));
        assert!(data[first.clone()].starts_with(b"mple.org"));
        assert_eq!(joined(&pieces, &data), data);
        // Only the start of the handshake can hold the name, and a message without one stays whole.
        for (data, offset) in [(data.clone(), 300), (hello(""), 0), (vec![2; 90], 0), (vec![1], 0)]
        {
            let pieces = InitialLayout::SplitName.arrange(&data, offset, 1_200, &mut rand::rng());
            assert_eq!(pieces, [InitialPiece::Crypto(0..data.len())]);
        }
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
            let room = if seed % 2 == 0 { 1_150 } else { data.len() + 20 };
            let pieces = InitialLayout::Shuffled.arrange(&data, 1_000, room, &mut random);
            assert_eq!(joined(&pieces, &data), data);
            assert_eq!(length(&pieces, 1_000), room, "{pieces:?}");
            assert!(pieces.contains(&InitialPiece::Ping));
            let parts: Vec<_> = pieces
                .iter()
                .filter_map(|piece| match piece {
                    InitialPiece::Crypto(part) => Some(&data[part.clone()]),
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
        assert_eq!(most_parts, SHUFFLED_EXTRA_FRAMES + 1);
        assert!(whole_names < 900, "the name often stands in more than one piece");
        // Without any room the data still leaves.
        let pieces = InitialLayout::Shuffled.arrange(&data, 0, 0, &mut rand::rng());
        assert_eq!(pieces, [InitialPiece::Crypto(0..data.len())]);
    }
}
