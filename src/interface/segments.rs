//! TCP segmentation offload for a TUN device (Linux `IFF_VNET_HDR`).
//!
//! The kernel hands over up to 64 KiB of one TCP stream as a single frame and takes such frames
//! back. [`Splitter`] turns them into the packets that the kernel would have sent without offload.
//! [`Coalescer`] joins consecutive packets of one stream, and only if splitting the result again
//! would give exactly the same packets.

use std::io;

/// Size of `struct virtio_net_hdr` in front of every frame.
pub(crate) const HEADER_LEN: usize = 10;
/// Largest IP packet, and so the largest frame.
pub(crate) const FRAME_MAX: usize = 65_535;

const FLAG_NEEDS_CHECKSUM: u8 = 1;
const GSO_NONE: u8 = 0;
const GSO_TCP4: u8 = 1;
const GSO_TCP6: u8 = 4;

const PROTOCOL_TCP: u8 = 6;
const TCP_CHECKSUM: usize = 16;
const TCP_FLAGS: usize = 13;
const FIN: u8 = 0x01;
const PSH: u8 = 0x08;
const ACK: u8 = 0x10;
const CWR: u8 = 0x80;

/// The part of `struct virtio_net_hdr` that a TUN device uses, in host byte order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FrameHeader {
    flags: u8,
    gso_type: u8,
    header_len: u16,
    segment_size: u16,
    checksum_start: u16,
    checksum_offset: u16,
}

impl FrameHeader {
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn decode(raw: &[u8; HEADER_LEN]) -> Self {
        let word = |at: usize| u16::from_ne_bytes([raw[at], raw[at + 1]]);
        Self {
            flags: raw[0],
            gso_type: raw[1],
            header_len: word(2),
            segment_size: word(4),
            checksum_start: word(6),
            checksum_offset: word(8),
        }
    }

    pub(crate) fn encode(&self) -> [u8; HEADER_LEN] {
        let mut raw = [0u8; HEADER_LEN];
        raw[0] = self.flags;
        raw[1] = self.gso_type;
        for (at, word) in [
            (2, self.header_len),
            (4, self.segment_size),
            (6, self.checksum_start),
            (8, self.checksum_offset),
        ] {
            raw[at..at + 2].copy_from_slice(&word.to_ne_bytes());
        }
        raw
    }
}

/// Adds the big endian 16 bit words of `data`. An odd last byte counts as the high half.
fn sum(data: &[u8], initial: u64) -> u64 {
    let (chunks, rest) = data.as_chunks::<4>();
    let mut tail = [0u8; 4];
    tail[..rest.len()].copy_from_slice(rest);
    chunks
        .iter()
        .chain([&tail])
        .fold(initial, |total, chunk| total + u64::from(u32::from_be_bytes(*chunk)))
}

fn fold(mut total: u64) -> u16 {
    while total >> 16 != 0 {
        total = (total & 0xffff) + (total >> 16);
    }
    total as u16
}

/// Sum of the TCP pseudo header of `packet`, whose IP header is `ip_len` long.
fn pseudo_header(packet: &[u8], ip_len: usize, tcp_len: usize) -> u64 {
    let addresses = if ip_len == 40 { &packet[8..40] } else { &packet[12..20] };
    sum(addresses, u64::from(PROTOCOL_TCP) + tcp_len as u64)
}

fn write_ip_length(packet: &mut [u8], ip_len: usize, total: usize) {
    if ip_len == 40 {
        packet[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
        return;
    }
    packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    packet[10..12].fill(0);
    let checksum = !fold(sum(&packet[..ip_len], 0));
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
}

fn word(packet: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([packet[at], packet[at + 1]])
}

fn sequence(packet: &[u8], ip_len: usize) -> u32 {
    let at = ip_len + 4;
    u32::from_be_bytes([packet[at], packet[at + 1], packet[at + 2], packet[at + 3]])
}

/// Lengths of the IP header and of both headers of a TCP packet that has no IP options, is no
/// fragment and is exactly as long as its header says.
fn tcp_headers(packet: &[u8]) -> Option<(usize, usize)> {
    let ip_len = match packet.first()? >> 4 {
        4 if packet.len() >= 40
            && packet[0] == 0x45
            && packet[9] == PROTOCOL_TCP
            && word(packet, 6) & 0x3fff == 0
            && usize::from(word(packet, 2)) == packet.len() =>
        {
            20
        }
        6 if packet.len() >= 60
            && packet[6] == PROTOCOL_TCP
            && usize::from(word(packet, 4)) + 40 == packet.len() =>
        {
            40
        }
        _ => return None,
    };
    let tcp_len = usize::from(packet[ip_len + 12] >> 4) * 4;
    let headers = ip_len + tcp_len;
    (tcp_len >= 20 && headers <= packet.len()).then_some((ip_len, headers))
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Gives the packets of a large frame one after the other.
pub(crate) struct Splitter {
    frame: Box<[u8]>,
    len: usize,
    ip_len: usize,
    headers: usize,
    segment_size: usize,
    /// Start of the payload that comes next. Everything is delivered once it reaches `len`.
    next: usize,
    index: u16,
}

impl Splitter {
    pub(crate) fn new() -> Self {
        Self {
            frame: vec![0u8; FRAME_MAX].into_boxed_slice(),
            len: 0,
            ip_len: 0,
            headers: 0,
            segment_size: 0,
            next: 0,
            index: 0,
        }
    }

    #[cfg(any(target_os = "linux", test))]
    /// Room for the part of a frame behind its first `room` bytes.
    pub(crate) fn overflow(&mut self, room: usize) -> &mut [u8] {
        let start = room.min(self.frame.len());
        &mut self.frame[start..]
    }

    /// Takes a frame of `len` bytes. Its first `room` bytes are in `out`, the others in [`Self::overflow`].
    /// Returns the length of the first packet, which is in `out` then. Behind it `out` is as empty as before.
    pub(crate) fn accept(
        &mut self,
        header: FrameHeader,
        out: &mut [u8],
        room: usize,
        len: usize,
    ) -> io::Result<usize> {
        let head = len.min(room).min(out.len());
        if header.gso_type == GSO_NONE {
            let len = len.min(out.len());
            // Only a packet from before the device got a smaller MTU is longer than the room.
            out[head..len].copy_from_slice(&self.frame[head..len]);
            if header.flags & FLAG_NEEDS_CHECKSUM != 0 {
                finish_checksum(header, &mut out[..len])?;
            }
            return Ok(len);
        }
        self.frame[..head].copy_from_slice(&out[..head]);
        let (ip_len, headers) = tcp_headers(&self.frame[..len])
            .ok_or_else(|| invalid("TUN offload frame is no plain TCP packet"))?;
        let expected = if ip_len == 40 { GSO_TCP6 } else { GSO_TCP4 };
        let segment_size = usize::from(header.segment_size);
        if header.gso_type != expected || segment_size == 0 || headers + segment_size > out.len() {
            return Err(invalid("TUN offload frame has no usable segment size"));
        }
        (self.len, self.ip_len, self.headers) = (len, ip_len, headers);
        (self.segment_size, self.next, self.index) = (segment_size, headers, 0);
        let first = self.take(out).ok_or_else(|| invalid("TUN offload frame without payload"))?;
        if let Some(rest) = out.get_mut(first..head) {
            rest.fill(0);
        }
        Ok(first)
    }

    /// Writes the next packet of the current frame to `out`.
    pub(crate) fn take(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.next >= self.len {
            return None;
        }
        let payload = self.next..(self.next + self.segment_size).min(self.len);
        let (ip_len, headers, total) = (self.ip_len, self.headers, self.headers + payload.len());
        let packet = out.get_mut(..total)?;
        packet[..headers].copy_from_slice(&self.frame[..headers]);
        packet[headers..].copy_from_slice(&self.frame[payload.clone()]);

        if ip_len == 20 {
            let id = word(&self.frame, 4).wrapping_add(self.index);
            packet[4..6].copy_from_slice(&id.to_be_bytes());
        }
        write_ip_length(packet, ip_len, total);
        let sent = (payload.start - headers) as u32;
        let number = sequence(&self.frame, ip_len).wrapping_add(sent);
        packet[ip_len + 4..ip_len + 8].copy_from_slice(&number.to_be_bytes());
        // As the kernel does: the end belongs to the last packet, the congestion answer to the first.
        if payload.end < self.len {
            packet[ip_len + TCP_FLAGS] &= !(FIN | PSH);
        }
        if self.index > 0 {
            packet[ip_len + TCP_FLAGS] &= !CWR;
        }
        let checksum = ip_len + TCP_CHECKSUM;
        packet[checksum..checksum + 2].fill(0);
        let total_sum = sum(&packet[ip_len..], pseudo_header(packet, ip_len, total - ip_len));
        packet[checksum..checksum + 2].copy_from_slice(&(!fold(total_sum)).to_be_bytes());

        self.next = payload.end;
        self.index = self.index.wrapping_add(1);
        Some(total)
    }
}

/// Splits a joined `frame` again.
pub(crate) fn for_each_packet(
    header: FrameHeader,
    frame: &[u8],
    mut deliver: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut splitter = Splitter::new();
    let mut packet = frame.to_vec();
    let mut len = splitter.accept(header, &mut packet, frame.len(), frame.len())?;
    loop {
        deliver(&packet[..len])?;
        match splitter.take(&mut packet) {
            Some(next) => len = next,
            None => return Ok(()),
        }
    }
}

/// Completes a checksum that the kernel left to the device. The field holds the pseudo header.
fn finish_checksum(header: FrameHeader, packet: &mut [u8]) -> io::Result<()> {
    let start = usize::from(header.checksum_start);
    let field = start + usize::from(header.checksum_offset);
    if field + 2 > packet.len() {
        return Err(invalid("TUN frame has its checksum outside of the packet"));
    }
    let checksum = match !fold(sum(&packet[start..], 0)) {
        // Zero means "no checksum" in UDP. Both values are equal in one's complement.
        0 => 0xffff,
        checksum => checksum,
    };
    packet[field..field + 2].copy_from_slice(&checksum.to_be_bytes());
    Ok(())
}

/// Joins consecutive packets of one TCP stream to a frame.
///
/// The bulk reorder window of the sender swaps neighbours on purpose. The frame puts them back in
/// order. Apart from that packets never overtake each other, because at most one frame is open.
#[derive(Default)]
pub(crate) struct Coalescer {
    frame: Vec<u8>,
    ip_len: usize,
    headers: usize,
    segment_size: usize,
    packets: u16,
    /// A short packet or one that is marked as the end closes the frame.
    closed: bool,
    /// The packet after the missing one, or empty.
    early: Vec<u8>,
    /// Keeps its memory while two packets trade places.
    spare: Vec<u8>,
}

impl Coalescer {
    /// Opens a frame with `packet` if a following packet could join it. The frame must be empty.
    pub(crate) fn open(&mut self, packet: &[u8]) -> bool {
        let Some((ip_len, headers)) = joinable(packet) else { return false };
        self.frame.clear();
        self.frame.extend_from_slice(packet);
        (self.ip_len, self.headers) = (ip_len, headers);
        self.segment_size = packet.len() - headers;
        (self.packets, self.closed) = (1, packet[ip_len + TCP_FLAGS] & PSH != 0);
        true
    }

    /// Takes `packet` if it belongs to the open frame.
    pub(crate) fn join(&mut self, packet: &[u8]) -> bool {
        if self.append(packet) {
            if !self.early.is_empty() {
                let early = std::mem::take(&mut self.early);
                let joined = self.append(&early);
                self.early = early;
                if joined {
                    self.early.clear();
                } else {
                    self.closed = true;
                }
            }
            return true;
        }
        if self.packets == 0 || !self.early.is_empty() {
            return false;
        }
        let Some((ip_len, headers)) = joinable(packet) else { return false };
        if (ip_len, headers) != (self.ip_len, self.headers) {
            return false;
        }
        let start = sequence(packet, ip_len);
        let payload = (packet.len() - headers) as u32;
        if self.packets == 1 && start.wrapping_add(payload) == sequence(&self.frame, ip_len) {
            return self.prepend(packet);
        }
        let missing = self.segment_size as u32;
        let end = sequence(&self.frame, ip_len)
            .wrapping_add((self.frame.len() - headers) as u32)
            .wrapping_add(missing);
        if self.closed || start != end || payload > missing {
            return false;
        }
        self.early.extend_from_slice(packet);
        true
    }

    /// Puts `packet` in front of the only packet of the frame.
    fn prepend(&mut self, packet: &[u8]) -> bool {
        let mut later = std::mem::take(&mut self.spare);
        std::mem::swap(&mut later, &mut self.frame);
        let joined = self.open(packet) && self.append(&later);
        if !joined {
            self.open(&later);
        }
        self.spare = later;
        joined
    }

    /// Appends `packet` if it continues the open frame.
    fn append(&mut self, packet: &[u8]) -> bool {
        if self.packets == 0 || self.closed || !self.continues(packet) {
            return false;
        }
        // The kernel trusts a joined frame, so a damaged packet must stay alone and be noticed.
        if !checksums_match(packet, self.ip_len)
            || (self.packets == 1 && !checksums_match(&self.frame, self.ip_len))
        {
            return false;
        }
        let end = packet[self.ip_len + TCP_FLAGS] & PSH;
        self.frame.extend_from_slice(&packet[self.headers..]);
        self.frame[self.ip_len + TCP_FLAGS] |= end;
        self.closed = end != 0 || packet.len() - self.headers < self.segment_size;
        self.packets += 1;
        true
    }

    fn continues(&self, packet: &[u8]) -> bool {
        let (ip_len, headers) = (self.ip_len, self.headers);
        if joinable(packet) != Some((ip_len, headers))
            || packet.len() - headers > self.segment_size
            || self.frame.len() + packet.len() - headers > FRAME_MAX
        {
            return false;
        }
        let expected =
            sequence(&self.frame, ip_len).wrapping_add((self.frame.len() - headers) as u32);
        let same_ip = if ip_len == 20 {
            // Type of service, flags, time to live, protocol and addresses.
            packet[..2] == self.frame[..2]
                && packet[6..10] == self.frame[6..10]
                && packet[12..20] == self.frame[12..20]
                && word(packet, 4) == word(&self.frame, 4).wrapping_add(self.packets)
        } else {
            packet[..4] == self.frame[..4] && packet[6..40] == self.frame[6..40]
        };
        // Everything of the TCP header but sequence number, end mark and checksum.
        let (new, open) = (&packet[ip_len..headers], &self.frame[ip_len..headers]);
        same_ip
            && sequence(packet, ip_len) == expected
            && new[..4] == open[..4]
            && new[8..13] == open[8..13]
            && new[14..16] == open[14..16]
            && new[18..] == open[18..]
    }

    /// Gives back the packet whose predecessor never came. It follows the finished frame.
    pub(crate) fn take_early(
        &mut self,
        deliver: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.early.is_empty() {
            return Ok(());
        }
        let result = deliver(&self.early);
        self.early.clear();
        result
    }

    /// Closes the frame. A single packet comes back unchanged.
    pub(crate) fn finish(&mut self) -> Option<(FrameHeader, &[u8])> {
        let packets = std::mem::take(&mut self.packets);
        if packets < 2 {
            return (packets == 1).then_some((FrameHeader::default(), &self.frame[..]));
        }
        let (ip_len, total) = (self.ip_len, self.frame.len());
        write_ip_length(&mut self.frame, ip_len, total);
        let pseudo = fold(pseudo_header(&self.frame, ip_len, total - ip_len));
        let checksum = ip_len + TCP_CHECKSUM;
        self.frame[checksum..checksum + 2].copy_from_slice(&pseudo.to_be_bytes());
        let header = FrameHeader {
            flags: FLAG_NEEDS_CHECKSUM,
            gso_type: if ip_len == 40 { GSO_TCP6 } else { GSO_TCP4 },
            header_len: self.headers as u16,
            segment_size: self.segment_size as u16,
            checksum_start: ip_len as u16,
            checksum_offset: TCP_CHECKSUM as u16,
        };
        Some((header, &self.frame[..]))
    }
}

/// A packet with payload and no flags besides ACK and PSH.
fn joinable(packet: &[u8]) -> Option<(usize, usize)> {
    let (ip_len, headers) = tcp_headers(packet)?;
    let flags = packet[ip_len + TCP_FLAGS];
    (packet.len() > headers && flags & !PSH == ACK).then_some((ip_len, headers))
}

fn checksums_match(packet: &[u8], ip_len: usize) -> bool {
    let tcp = sum(&packet[ip_len..], pseudo_header(packet, ip_len, packet.len() - ip_len));
    fold(tcp) == 0xffff && (ip_len == 40 || fold(sum(&packet[..ip_len], 0)) == 0xffff)
}

#[cfg(test)]
mod tests {
    use super::super::{MemoryPool, TunDevice, TunInterface, TunWriteBatch};
    use super::*;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    const ROOM: usize = 4096;

    #[derive(Clone, Copy)]
    struct Stream {
        v6: bool,
        options: usize,
        id: u16,
        sequence: u32,
    }

    const V4: Stream = Stream { v6: false, options: 12, id: 0xfffe, sequence: u32::MAX - 1500 };
    const V6: Stream = Stream { v6: true, options: 0, id: 0, sequence: 77 };

    impl Stream {
        /// The packet with `payload` at `offset` of the stream, the `index`th one.
        fn packet(self, index: u16, offset: usize, payload: &[u8], flags: u8) -> Vec<u8> {
            let ip_len = if self.v6 { 40 } else { 20 };
            let headers = ip_len + 20 + self.options;
            let mut packet = vec![0u8; headers];
            if self.v6 {
                packet[0] = 0x60;
                packet[6] = PROTOCOL_TCP;
                packet[7] = 64;
                packet[8..40].fill(0x2a);
            } else {
                packet[0] = 0x45;
                packet[4..6].copy_from_slice(&self.id.wrapping_add(index).to_be_bytes());
                packet[6] = 0x40;
                packet[8] = 64;
                packet[9] = PROTOCOL_TCP;
                packet[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
            }
            let tcp = &mut packet[ip_len..];
            tcp[..4].copy_from_slice(&[0x01, 0xbb, 0xc0, 0x01]);
            tcp[4..8].copy_from_slice(&self.sequence.wrapping_add(offset as u32).to_be_bytes());
            tcp[8..12].copy_from_slice(&[1, 2, 3, 4]);
            tcp[12] = ((20 + self.options) / 4 * 16) as u8;
            tcp[13] = flags;
            tcp[14] = 0x20;
            tcp[20..].fill(1);
            packet.extend_from_slice(payload);
            seal(&mut packet, ip_len);
            packet
        }

        /// `total` bytes in packets of `size`, the last one marked as the end.
        fn packets(self, total: usize, size: usize) -> Vec<Vec<u8>> {
            let data: Vec<u8> = (0..total).map(|at| (at * 7 + at / 251) as u8).collect();
            data.chunks(size)
                .enumerate()
                .map(|(index, chunk)| {
                    let end = if (index + 1) * size >= total { PSH } else { 0 };
                    self.packet(index as u16, index * size, chunk, ACK | end)
                })
                .collect()
        }
    }

    /// The reference checksum of RFC 1071, one word at a time.
    fn slow_checksum(parts: &[&[u8]]) -> u16 {
        let mut total = 0u32;
        for part in parts {
            for pair in part.chunks(2) {
                total += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
                total = (total & 0xffff) + (total >> 16);
            }
        }
        !(total as u16)
    }

    fn tcp_checksum(packet: &[u8], ip_len: usize) -> u16 {
        let length = ((packet.len() - ip_len) as u32).to_be_bytes();
        let addresses = if ip_len == 40 { &packet[8..40] } else { &packet[12..20] };
        slow_checksum(&[addresses, &length, &[0, PROTOCOL_TCP], &packet[ip_len..]])
    }

    fn seal(packet: &mut [u8], ip_len: usize) {
        let total = packet.len();
        if ip_len == 40 {
            packet[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
        } else {
            packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            packet[10..12].fill(0);
            let checksum = slow_checksum(&[&packet[..20]]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        }
        packet[ip_len + 16..ip_len + 18].fill(0);
        let checksum = tcp_checksum(packet, ip_len);
        packet[ip_len + 16..ip_len + 18].copy_from_slice(&checksum.to_be_bytes());
    }

    fn split(header: FrameHeader, frame: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let packets = split_with_room(header, frame, ROOM)?;
        // Less room for the start changes nothing, not even for a packet that is longer.
        for room in [1, 100, 1400] {
            assert_eq!(split_with_room(header, frame, room)?, packets, "room {room}");
        }
        Ok(packets)
    }

    /// Splits like the device does: every packet into its own empty buffer, which stays empty behind it.
    fn split_with_room(header: FrameHeader, frame: &[u8], room: usize) -> io::Result<Vec<Vec<u8>>> {
        let mut splitter = Splitter::new();
        let mut out = vec![0u8; ROOM];
        let head = frame.len().min(room);
        out[..head].copy_from_slice(&frame[..head]);
        splitter.overflow(room)[..frame.len() - head].copy_from_slice(&frame[head..]);
        let mut packets = Vec::new();
        let mut len = splitter.accept(header, &mut out, room, frame.len())?;
        loop {
            assert!(out[len..].iter().all(|&byte| byte == 0), "bytes behind packet {len}");
            packets.push(out[..len].to_vec());
            out = vec![0u8; ROOM];
            match splitter.take(&mut out) {
                Some(next) => len = next,
                None => return Ok(packets),
            }
        }
    }

    /// What the writer does with a series of packets: the frames it sends.
    fn coalesce(packets: &[Vec<u8>]) -> Vec<(FrameHeader, Vec<u8>)> {
        let mut coalescer = Coalescer::default();
        let mut frames = Vec::new();
        for packet in packets {
            if coalescer.join(packet) {
                continue;
            }
            if let Some((header, frame)) = coalescer.finish() {
                frames.push((header, frame.to_vec()));
            }
            push_early(&mut coalescer, &mut frames);
            if !coalescer.open(packet) {
                frames.push((FrameHeader::default(), packet.clone()));
            }
        }
        if let Some((header, frame)) = coalescer.finish() {
            frames.push((header, frame.to_vec()));
        }
        push_early(&mut coalescer, &mut frames);
        assert!(coalescer.finish().is_none());
        frames
    }

    fn push_early(coalescer: &mut Coalescer, frames: &mut Vec<(FrameHeader, Vec<u8>)>) {
        let keep = |packet: &[u8]| {
            frames.push((FrameHeader::default(), packet.to_vec()));
            Ok(())
        };
        coalescer.take_early(keep).unwrap();
    }

    #[test]
    fn swapped_neighbours_come_back_in_order() {
        for stream in [V4, V6] {
            let packets = stream.packets(9500, 1000);
            for swaps in 0u32..1 << 5 {
                let mut swapped = packets.clone();
                for pair in (0..5).filter(|pair| swaps >> pair & 1 != 0) {
                    swapped.swap(pair * 2, pair * 2 + 1);
                }
                let frames = coalesce(&swapped);
                assert_eq!(frames.len(), 1, "swaps {swaps:05b}");
                assert_eq!(split(frames[0].0, &frames[0].1).unwrap(), packets);
            }
        }
    }

    /// Whatever arrives leaves, nothing twice, and only neighbours of one stream trade places.
    #[test]
    fn a_missing_neighbour_delays_nothing_but_its_successor() {
        let packets = V4.packets(6000, 1000);
        let other = V6.packets(1000, 1000).remove(0);
        let without = |lost: usize| {
            let mut left = packets.clone();
            left.remove(lost);
            left
        };
        for lost in 1..5 {
            let frames = coalesce(&without(lost));
            let again: Vec<_> =
                frames.iter().flat_map(|(header, frame)| split(*header, frame).unwrap()).collect();
            assert_eq!(again, without(lost), "packet {lost} is lost");
        }
        // The other stream arrives while packet 1 is still missing.
        let mixed = [packets[0].clone(), packets[2].clone(), other, packets[1].clone()];
        let sent: Vec<_> = coalesce(&mixed).into_iter().map(|(_, frame)| frame).collect();
        assert_eq!(sent, mixed);
        // A damaged successor stays visible and behind its predecessor.
        let mut damaged = [packets[0].clone(), packets[2].clone(), packets[1].clone()];
        damaged[1][100] ^= 1;
        let frames = coalesce(&damaged);
        assert_eq!(split(frames[0].0, &frames[0].1).unwrap(), packets[..2]);
        assert_eq!(frames[1].1, damaged[1]);
        assert_eq!(frames.len(), 2);
    }

    /// A device that keeps what it gets, as the packets that the kernel would see.
    struct Recorder {
        packets: Arc<parking_lot::Mutex<Vec<Vec<u8>>>>,
        frames: Arc<std::sync::atomic::AtomicUsize>,
        refuse: Option<i32>,
    }

    impl TunDevice for Recorder {
        fn name(&self) -> &str {
            "recorder"
        }
        fn mtu(&self) -> u16 {
            1500
        }
        fn read(&self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
        fn write(&self, packet: &[u8]) -> io::Result<usize> {
            self.packets.lock().push(packet.to_vec());
            Ok(packet.len())
        }
        fn segment_offload(&self) -> bool {
            true
        }
        fn write_segments(&self, header: &[u8; HEADER_LEN], frame: &[u8]) -> io::Result<usize> {
            if let Some(code) = self.refuse {
                return Err(io::Error::from_raw_os_error(code));
            }
            self.frames.fetch_add(1, Ordering::Relaxed);
            self.packets.lock().extend(split(FrameHeader::decode(header), frame)?);
            Ok(frame.len())
        }
    }

    #[test]
    fn a_burst_reaches_the_device_complete_and_in_order() {
        let mut other = V6.packets(4000, 1000);
        let acknowledgement = V4.packet(9, 0, &[], ACK);
        let mut burst = V4.packets(3000, 1000);
        burst.append(&mut other);
        burst.push(acknowledgement);
        burst.extend(V4.packets(700, 1000));
        for (refuse, joined) in [(None, 2), (Some(libc::EINVAL), 0)] {
            let (packets, frames) = (Arc::default(), Arc::default());
            let device =
                Recorder { packets: Arc::clone(&packets), frames: Arc::clone(&frames), refuse };
            let pool = Arc::new(MemoryPool::new(4, ROOM));
            let tun = TunInterface::from_device_for_test(Box::new(device), pool, false);
            let batch = TunWriteBatch::default();
            for packet in &burst {
                assert_eq!(batch.write(&tun, packet).unwrap(), packet.len());
            }
            batch.flush(&tun).unwrap();
            batch.flush(&tun).unwrap();
            assert_eq!(*packets.lock(), burst, "refusal {refuse:?}");
            assert_eq!(frames.load(Ordering::Relaxed), joined);
        }
    }

    #[test]
    fn a_broken_device_is_reported() {
        let device =
            Recorder { packets: Arc::default(), frames: Arc::default(), refuse: Some(libc::EBADF) };
        let tun = TunInterface::from_device_for_test(
            Box::new(device),
            Arc::new(MemoryPool::new(4, ROOM)),
            false,
        );
        let batch = TunWriteBatch::default();
        for packet in V4.packets(2000, 1000) {
            batch.write(&tun, &packet).unwrap();
        }
        assert_eq!(batch.flush(&tun).unwrap_err().raw_os_error(), Some(libc::EBADF));
        batch.flush(&tun).expect("the lost frame is gone, like a refused packet");
    }

    #[test]
    fn a_joined_frame_splits_into_exactly_the_same_packets() {
        for stream in [V4, V6] {
            for (total, size) in [(3000, 1000), (3001, 1000), (60_000, 1348), (2, 1), (1999, 999)] {
                let packets = stream.packets(total, size);
                let frames = coalesce(&packets);
                assert_eq!(frames.len(), 1, "{total} bytes in packets of {size}");
                let (header, frame) = &frames[0];
                assert_eq!(FrameHeader::decode(&header.encode()), *header);
                assert_eq!(split(*header, frame).unwrap(), packets);
            }
        }
    }

    #[test]
    fn the_kernel_can_finish_the_checksum_of_a_joined_frame() {
        for stream in [V4, V6] {
            let ip_len = if stream.v6 { 40 } else { 20 };
            let (header, mut frame) = coalesce(&stream.packets(5001, 1200)).remove(0);
            finish_checksum(header, &mut frame).unwrap();
            assert_eq!(tcp_checksum(&frame, ip_len), 0);
            assert!(checksums_match(&frame, ip_len));
        }
    }

    #[test]
    fn a_frame_never_exceeds_the_largest_packet() {
        let packets = V4.packets(200_000, 1300);
        let frames = coalesce(&packets);
        assert!(frames.len() > 3 && frames.iter().all(|(_, frame)| frame.len() <= FRAME_MAX));
        let again: Vec<_> =
            frames.iter().flat_map(|(header, frame)| split(*header, frame).unwrap()).collect();
        assert_eq!(again, packets);
    }

    #[test]
    fn packets_that_would_not_come_back_the_same_stay_alone() {
        type Change = fn(&mut Vec<u8>);
        let changes: [(&str, Change); 14] = [
            ("type of service", |packet| packet[1] = 4),
            ("identification", |packet| packet[5] ^= 1),
            ("may be fragmented", |packet| packet[6] = 0),
            ("fragment", |packet| packet[6] = 0x20),
            ("time to live", |packet| packet[8] = 63),
            ("source", |packet| packet[15] = 9),
            ("port", |packet| packet[23] = 9),
            ("gap", |packet| packet[27] ^= 1),
            ("acknowledgement", |packet| packet[31] ^= 1),
            ("end of the connection", |packet| packet[33] |= FIN),
            ("congestion mark", |packet| packet[33] |= 0x40),
            ("window", |packet| packet[35] ^= 1),
            ("urgent data", |packet| packet[39] = 1),
            ("options", |packet| packet[45] ^= 1),
        ];
        for (name, change) in changes {
            let mut packets = V4.packets(3000, 1000);
            packets[1][33] = ACK;
            change(&mut packets[1]);
            seal(&mut packets[1], 20);
            let frames = coalesce(&packets[..2]);
            assert_eq!(frames.len(), 2, "{name}");
            let sent: Vec<_> = frames.into_iter().map(|(_, frame)| frame).collect();
            assert_eq!(sent, packets[..2], "{name}");
        }
        // A longer packet, one after a short one and one after an end mark open a new frame.
        let longer = [V4.packet(0, 0, &[1; 500], ACK), V4.packet(1, 500, &[2; 501], ACK)];
        assert_eq!(coalesce(&longer).len(), 2);
        let after_short = [
            V4.packet(0, 0, &[1; 500], ACK),
            V4.packet(1, 500, &[2; 100], ACK),
            V4.packet(2, 600, &[3; 100], ACK),
        ];
        assert_eq!(coalesce(&after_short).len(), 2);
        let after_end = [
            V4.packet(0, 0, &[1; 500], ACK),
            V4.packet(1, 500, &[2; 500], ACK | PSH),
            V4.packet(2, 1000, &[3; 500], ACK),
        ];
        assert_eq!(coalesce(&after_end).len(), 2);
    }

    #[test]
    fn a_damaged_packet_is_never_hidden_in_a_frame() {
        for damaged in 0..2 {
            for at in [10, 36, 900] {
                let mut packets = V4.packets(3000, 1000);
                packets[damaged][at] ^= 0x10;
                let sent: Vec<_> =
                    coalesce(&packets[..2]).into_iter().map(|(_, frame)| frame).collect();
                assert_eq!(sent, packets[..2], "packet {damaged}, byte {at}");
            }
        }
    }

    #[test]
    fn other_packets_are_not_touched() {
        let mut udp = V4.packet(0, 0, &[1; 100], ACK);
        udp[9] = 17;
        let with_ip_options = {
            let mut packet = V4.packet(0, 0, &[1; 100], ACK);
            packet[0] = 0x46;
            packet
        };
        let padded = [V4.packet(0, 0, &[1; 100], ACK), vec![0; 4]].concat();
        for packet in [
            udp,
            with_ip_options,
            padded,
            V4.packet(0, 0, &[], ACK),
            V4.packet(0, 0, &[1; 100], ACK | 0x02),
            vec![],
            vec![0x45],
            vec![0x60; 45],
        ] {
            let packets = [packet.clone(), packet];
            let frames = coalesce(&packets);
            assert_eq!(frames.len(), 2);
            assert!(frames.iter().all(|(header, _)| *header == FrameHeader::default()));
            assert_eq!(frames[1].1, packets[1]);
        }
    }

    #[test]
    fn a_split_keeps_the_marks_of_the_kernel() {
        let mut frame = V4.packet(0, 0, &[5; 2500], ACK | PSH | FIN | CWR);
        let header = FrameHeader {
            flags: FLAG_NEEDS_CHECKSUM,
            gso_type: GSO_TCP4,
            header_len: 52,
            segment_size: 1000,
            checksum_start: 20,
            checksum_offset: 16,
        };
        frame[36..38].copy_from_slice(&[0xab, 0xcd]);
        let packets = split(header, &frame).unwrap();
        let flags: Vec<u8> = packets.iter().map(|packet| packet[33]).collect();
        assert_eq!(flags, [ACK | CWR, ACK, ACK | PSH | FIN]);
        assert_eq!(packets.iter().map(Vec::len).collect::<Vec<_>>(), [1052, 1052, 552]);
        assert!(packets.iter().all(|packet| checksums_match(packet, 20)));
        assert_eq!(
            packets.iter().map(|packet| word(packet, 4)).collect::<Vec<_>>(),
            [0xfffe, 0xffff, 0]
        );
    }

    #[test]
    fn an_unfinished_checksum_is_completed() {
        let mut packet = V4.packet(0, 0, &[9; 333], ACK);
        let expected = packet.clone();
        let pseudo = fold(pseudo_header(&packet, 20, packet.len() - 20));
        packet[36..38].copy_from_slice(&pseudo.to_be_bytes());
        let header = FrameHeader {
            flags: FLAG_NEEDS_CHECKSUM,
            checksum_start: 20,
            checksum_offset: 16,
            ..FrameHeader::default()
        };
        assert_eq!(split(header, &packet).unwrap(), [expected]);
        let outside = FrameHeader { checksum_start: 380, ..header };
        assert!(split(outside, &packet).is_err());
    }

    #[test]
    fn a_frame_that_cannot_be_split_is_an_error() {
        let frame = V4.packet(0, 0, &[1; 3000], ACK);
        let header = FrameHeader { gso_type: GSO_TCP4, segment_size: 1000, ..Default::default() };
        assert_eq!(split(header, &frame).unwrap().len(), 3);
        assert!(split(FrameHeader { segment_size: 0, ..header }, &frame).is_err());
        assert!(split(FrameHeader { segment_size: 5000, ..header }, &frame).is_err());
        assert!(split(FrameHeader { gso_type: GSO_TCP6, ..header }, &frame).is_err());
        assert!(split(header, &frame[..50]).is_err());
        assert!(split(header, &V4.packet(0, 0, &[], ACK)).is_err());
    }
}
