extern crate alloc;

use alloc::vec::Vec;

// A slot index always fits below END, since Rust's Vec length is bounded by
// `isize::MAX` (so `usize::MAX` is never a valid index). The head and every
// unqueued slot link to themselves as predecessors. A singleton also has
// no successor, so it needs no slot write to arrive or leave.
const END: usize = usize::MAX;

#[derive(Clone, Copy)]
struct Links {
    previous: usize,
    next: usize,
}

/// A queue of slot indices, each in it at most once. Any of them enters, leaves or moves to the
/// back in a few steps at any length.
pub struct ReadyQueue {
    links: Vec<Links>,
    first: usize,
    last: usize,
}

impl ReadyQueue {
    /// For the indices below `capacity`; fails without memory for them.
    #[allow(clippy::result_unit_err)]
    pub fn new(capacity: usize) -> Result<Self, ()> {
        let mut links = Vec::new();
        links.try_reserve_exact(capacity).map_err(|_| ())?;
        links.extend((0..capacity).map(|index| Links {
            previous: index,
            next: END,
        }));
        Ok(Self {
            links,
            first: END,
            last: END,
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        core::iter::successors(self.first(), |&index| self.next_of(index))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.first == END
    }

    pub fn first(&self) -> Option<usize> {
        (self.first != END).then_some(self.first)
    }

    pub(crate) fn sole(&self, index: usize) -> bool {
        self.first == index && self.last == index
    }

    pub(crate) fn next_of(&self, index: usize) -> Option<usize> {
        let next = self.links[index].next;
        (next != END).then_some(next)
    }

    pub fn contains(&self, index: usize) -> bool {
        self.first == index || self.first != END && self.links[index].previous != index
    }

    pub fn push(&mut self, index: usize) {
        debug_assert!(index < self.links.len());
        if self.first == END {
            self.first = index;
            self.last = index;
        } else if self.first != index && self.links[index].previous == index {
            self.links[self.last].next = index;
            self.links[index].previous = self.last;
            self.last = index;
        }
    }

    pub fn remove(&mut self, index: usize) {
        if self.first == index {
            self.pop();
            return;
        }
        if self.first == END {
            return;
        }
        let Links { previous, next } = self.links[index];
        if previous == index {
            return;
        }
        self.links[previous].next = next;
        if next == END {
            self.last = previous;
        } else {
            self.links[next].previous = previous;
        }
        self.links[index] = Links {
            previous: index,
            next: END,
        };
    }

    pub fn move_to_back(&mut self, index: usize) {
        if self.last != index {
            self.remove(index);
            self.push(index);
        }
    }

    pub(crate) fn pop(&mut self) -> Option<usize> {
        let index = self.first()?;
        if index == self.last {
            self.first = END;
            self.last = END;
        } else {
            let next = core::mem::replace(&mut self.links[index].next, END);
            self.links[next].previous = next;
            self.first = next;
        }
        Some(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_queue_deduplicates_removes_and_reuses_slots() {
        let mut queue = ReadyQueue::new(3).unwrap();
        queue.push(0);
        queue.push(1);
        queue.push(0);
        queue.push(2);
        queue.remove(1);
        queue.push(1);
        assert_eq!(queue.pop(), Some(0));
        assert_eq!(queue.pop(), Some(2));
        assert_eq!(queue.pop(), Some(1));
        assert!(queue.is_empty());
        queue.push(2);
        queue.remove(2);
        queue.remove(2);
        queue.push(2);
        assert_eq!(queue.pop(), Some(2));
        assert_eq!(queue.pop(), None);
    }

    #[test]
    fn ready_queue_matches_fifo_oracle() {
        let mut queue = ReadyQueue::new(19).unwrap();
        let mut oracle: Vec<usize> = Vec::new();
        let mut seed = 0x5eed_1234_u64;
        for _ in 0..10_000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let slot = (seed >> 32) as usize % 19;
            match (seed >> 16) % 4 {
                0 | 1 => {
                    queue.push(slot);
                    if !oracle.contains(&slot) {
                        oracle.push(slot);
                    }
                }
                2 => {
                    queue.remove(slot);
                    if let Some(pos) = oracle.iter().position(|&x| x == slot) {
                        oracle.remove(pos);
                    }
                }
                _ => {
                    let expected = if oracle.is_empty() {
                        None
                    } else {
                        Some(oracle.remove(0))
                    };
                    assert_eq!(queue.pop(), expected);
                }
            }
            assert_eq!(queue.is_empty(), oracle.is_empty());
            assert_eq!(queue.first(), oracle.first().copied());
            let items: Vec<usize> = queue.iter().collect();
            assert_eq!(items, oracle);
            for i in 0..19 {
                assert_eq!(queue.contains(i), oracle.contains(&i));
            }
        }
        while !oracle.is_empty() {
            assert_eq!(queue.pop(), Some(oracle.remove(0)));
        }
        assert!(queue.is_empty());
        assert_eq!(queue.pop(), None);
    }

    fn assert_ready_queue_invariants(
        queue: &ReadyQueue,
        model: &alloc::collections::VecDeque<usize>,
    ) {
        assert_eq!(queue.is_empty(), model.is_empty());
        assert_eq!(queue.first(), model.front().copied());
        if model.is_empty() {
            assert_eq!(queue.first, END);
            assert_eq!(queue.last, END);
        } else {
            let head = *model.front().unwrap();
            let tail = *model.back().unwrap();
            assert_eq!(queue.first, head);
            assert_eq!(queue.last, tail);
            assert_eq!(queue.links[head].previous, head);
            assert_eq!(queue.links[tail].next, END);
        }
        let items: Vec<usize> = queue.iter().collect();
        let expected: Vec<usize> = model.iter().copied().collect();
        assert_eq!(items, expected);
        for slot in 0..queue.links.len() {
            let present = model.contains(&slot);
            assert_eq!(queue.contains(slot), present, "contains({slot})");
            assert_eq!(
                queue.sole(slot),
                model.len() == 1 && model.front() == Some(&slot),
                "sole({slot})"
            );
            if !present {
                assert_eq!(queue.links[slot].previous, slot);
                assert_eq!(queue.links[slot].next, END);
            }
        }
    }

    #[test]
    fn ready_queue_differential_model_against_vecdeque() {
        use alloc::collections::VecDeque;

        // Deterministic edge cases: singleton, head, middle, tail, unqueued.
        let mut queue = ReadyQueue::new(5).unwrap();
        let mut model = VecDeque::new();
        assert_ready_queue_invariants(&queue, &model);

        // Remove from empty.
        queue.remove(0);
        assert_ready_queue_invariants(&queue, &model);

        // Singleton push, sole, duplicate push, move_to_back, remove, pop.
        queue.push(2);
        model.push_back(2);
        assert!(queue.sole(2));
        assert_ready_queue_invariants(&queue, &model);

        queue.push(2);
        assert_ready_queue_invariants(&queue, &model);

        queue.move_to_back(2);
        assert_ready_queue_invariants(&queue, &model);

        queue.remove(2);
        model.pop_front();
        assert_ready_queue_invariants(&queue, &model);

        // Build [0, 1, 2, 3]: remove head (0), middle (2), tail (3), singleton (1).
        for s in 0..4 {
            queue.push(s);
            model.push_back(s);
        }
        assert_ready_queue_invariants(&queue, &model);

        // Remove head.
        queue.remove(0);
        model.retain(|&x| x != 0);
        assert_ready_queue_invariants(&queue, &model);

        // Remove middle.
        queue.remove(2);
        model.retain(|&x| x != 2);
        assert_ready_queue_invariants(&queue, &model);

        // Remove tail.
        queue.remove(3);
        model.retain(|&x| x != 3);
        assert_ready_queue_invariants(&queue, &model);

        // Remaining singleton (1).
        assert!(queue.sole(1));
        assert_eq!(queue.pop(), model.pop_front());
        assert_ready_queue_invariants(&queue, &model);

        // Randomized differential test across small and medium capacities.
        for cap in [1usize, 2, 3, 7, 19] {
            let mut queue = ReadyQueue::new(cap).unwrap();
            let mut model = VecDeque::new();
            let mut seed = 0x1234_5678_9abc_def0u64 ^ (cap as u64);
            let mut next = || {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                seed
            };

            for _ in 0..4000 {
                let slot = (next() >> 32) as usize % cap;
                match (next() >> 16) % 5 {
                    0 | 1 => {
                        queue.push(slot);
                        if !model.contains(&slot) {
                            model.push_back(slot);
                        }
                    }
                    2 => {
                        queue.remove(slot);
                        if let Some(pos) = model.iter().position(|&x| x == slot) {
                            model.remove(pos);
                        }
                    }
                    3 => {
                        queue.move_to_back(slot);
                        if model.back() != Some(&slot) {
                            if let Some(pos) = model.iter().position(|&x| x == slot) {
                                model.remove(pos);
                            }
                            model.push_back(slot);
                        }
                    }
                    _ => {
                        assert_eq!(queue.pop(), model.pop_front());
                    }
                }
                assert_ready_queue_invariants(&queue, &model);
            }
            while let Some(expected) = model.pop_front() {
                assert_eq!(queue.pop(), Some(expected));
                assert_ready_queue_invariants(&queue, &model);
            }
            assert_eq!(queue.pop(), None);
        }
    }
}
