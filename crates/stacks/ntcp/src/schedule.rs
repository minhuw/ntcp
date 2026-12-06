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

pub(crate) struct ReadyQueue {
    links: Vec<Links>,
    first: usize,
    last: usize,
}

impl ReadyQueue {
    pub(crate) fn new(capacity: usize) -> Result<Self, ()> {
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

    pub(crate) fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        core::iter::successors(self.first(), |&index| self.next_of(index))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.first == END
    }

    pub(crate) fn first(&self) -> Option<usize> {
        (self.first != END).then_some(self.first)
    }

    pub(crate) fn sole(&self, index: usize) -> bool {
        self.first == index && self.last == index
    }

    pub(crate) fn next_of(&self, index: usize) -> Option<usize> {
        let next = self.links[index].next;
        (next != END).then_some(next)
    }

    pub(crate) fn contains(&self, index: usize) -> bool {
        self.first == index || self.first != END && self.links[index].previous != index
    }

    pub(crate) fn push(&mut self, index: usize) {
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

    pub(crate) fn remove(&mut self, index: usize) {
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

    pub(crate) fn move_to_back(&mut self, index: usize) {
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
}
