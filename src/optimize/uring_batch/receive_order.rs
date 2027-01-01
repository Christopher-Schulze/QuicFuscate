//! Puts completed receives back into the order in which the kernel took them from the socket.

/// Order of the buffers in a provided-buffer ring.
///
/// The kernel takes buffers from the ring strictly one after the other, but it may report a later
/// one first. Packets handed on in the order of the reports would overtake each other, and TCP in
/// the tunnel could take that for a loss.
pub(super) struct ReceiveOrder<T> {
    /// Place in the sequence of all offered buffers, by buffer id.
    places: Vec<u64>,
    offered: u64,
    /// Place of the next receive to hand on.
    next: u64,
    /// Receives behind one that the kernel has not reported yet.
    held: Vec<(u64, Option<T>)>,
    /// The missing report had a whole round to arrive.
    has_waited: bool,
}

impl<T> ReceiveOrder<T> {
    pub(super) fn new(buffers: u16) -> Self {
        Self {
            places: vec![0; usize::from(buffers)],
            offered: 0,
            next: 0,
            held: Vec::new(),
            has_waited: false,
        }
    }

    /// The buffer is the next one at the end of the ring.
    pub(super) fn offer(&mut self, buffer: u16) {
        self.places[usize::from(buffer)] = self.offered;
        self.offered += 1;
    }

    /// The kernel reports `buffer` as used. Without a `received` packet it only takes its place.
    pub(super) fn report(&mut self, buffer: u16, received: Option<T>, out: &mut Vec<T>) {
        let place = self.places[usize::from(buffer)];
        if place == self.next && self.held.is_empty() {
            self.next += 1;
            out.extend(received);
        } else {
            self.held.push((place, received));
        }
    }

    /// Ends a round of reports and hands on what is complete. Returns how many packets had been
    /// reported too early. A report that is still missing after one more round never comes.
    pub(super) fn settle(&mut self, out: &mut Vec<T>) -> usize {
        if self.held.is_empty() {
            return 0;
        }
        let early = self.held.windows(2).filter(|pair| pair[1].0 < pair[0].0).count();
        self.held.sort_unstable_by_key(|&(place, _)| place);
        let mut complete = 0;
        for &(place, _) in &self.held {
            if place > self.next && !self.has_waited {
                break;
            }
            self.next = self.next.max(place + 1);
            complete += 1;
        }
        out.extend(self.held.drain(..complete).filter_map(|(_, received)| received));
        self.has_waited = !self.held.is_empty();
        early
    }

    /// Gives up what still waits.
    pub(super) fn take_held(&mut self) -> impl Iterator<Item = T> + '_ {
        self.held.drain(..).filter_map(|(_, received)| received)
    }
}

#[cfg(test)]
mod tests {
    use super::ReceiveOrder;

    /// Reports the buffers of each round and returns what is handed on after it.
    fn rounds(rounds: &[&[u16]]) -> Vec<Vec<u16>> {
        let mut order = ReceiveOrder::new(8);
        (0..8).for_each(|buffer| order.offer(buffer));
        let round = |reports: &&[u16]| {
            let mut out = Vec::new();
            for &buffer in *reports {
                order.report(buffer, Some(buffer), &mut out);
            }
            order.settle(&mut out);
            out
        };
        rounds.iter().map(round).collect()
    }

    #[test]
    fn early_reports_are_put_back_in_order() {
        assert_eq!(rounds(&[&[0, 1], &[2, 3, 4]]), [vec![0, 1], vec![2, 3, 4]]);
        assert_eq!(rounds(&[&[0, 3, 1, 2, 4]]), [[0, 1, 2, 3, 4]]);
        assert_eq!(rounds(&[&[1, 0]]), [[0, 1]]);
    }

    #[test]
    fn a_receive_waits_one_round_for_the_one_before_it() {
        assert_eq!(rounds(&[&[0, 2], &[1, 3]]), [vec![0], vec![1, 2, 3]]);
        // The report never comes. Nothing is lost, and the next ones do not wait again.
        assert_eq!(rounds(&[&[1, 2], &[], &[3]]), [vec![], vec![1, 2], vec![3]]);
        // It comes after all: late is better than never.
        assert_eq!(rounds(&[&[1], &[2], &[0], &[3]]), [vec![], vec![1, 2], vec![0], vec![3]]);
    }

    #[test]
    fn places_follow_the_ring_and_not_the_buffer_ids() {
        let mut order = ReceiveOrder::new(2);
        let mut out = Vec::new();
        order.offer(0);
        order.offer(1);
        for (buffer, packet) in [(0, "a"), (1, "b")] {
            order.report(buffer, Some(packet), &mut out);
        }
        // An empty datagram takes its place as well.
        order.offer(1);
        order.offer(0);
        order.report(0, Some("d"), &mut out);
        order.report(1, None, &mut out);
        assert_eq!(out, ["a", "b"]);
        assert_eq!(order.settle(&mut out), 1);
        assert_eq!(out, ["a", "b", "d"]);
    }
}
