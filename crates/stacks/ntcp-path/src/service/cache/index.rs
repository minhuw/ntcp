//! Keyed hash chains and multi-level idle bitmap for O(1) path lookups and eviction.

use super::*;
use core::hash::Hasher;

const NONE: u32 = u32::MAX;

pub(in crate::service) struct PathIndex {
    key: [u8; 16],
    heads: Vec<u32>,
    next: Vec<u32>,
    used: usize,
    idle: Vec<Vec<u64>>,
}

impl PathIndex {
    fn buckets(paths: usize) -> Result<usize, Error> {
        paths.max(1).checked_next_power_of_two().ok_or(Error::Capacity)
    }

    fn levels(paths: usize) -> impl Iterator<Item = usize> {
        let mut words = Some(paths.div_ceil(64));
        core::iter::from_fn(move || {
            let current = words?;
            words = (current > 1).then(|| current.div_ceil(64));
            Some(current)
        })
    }

    pub(in crate::service) fn accounting(paths: usize) -> Result<[(usize, usize); 3], Error> {
        if paths >= NONE as usize {
            return Err(Error::Capacity);
        }
        Ok([
            (Self::buckets(paths)?, size_of::<u32>()),
            (paths, size_of::<u32>()),
            (Self::levels(paths).sum(), size_of::<u64>()),
        ])
    }

    pub(in crate::service) fn new(paths: usize, key: [u8; 16]) -> Result<Self, Error> {
        Self::accounting(paths)?;
        let mut idle = Vec::new();
        idle.try_reserve_exact(Self::levels(paths).count()).map_err(|_| Error::Allocation)?;
        for words in Self::levels(paths) {
            idle.push(vec_filled(words, 0)?);
        }
        Ok(Self {
            key,
            heads: vec_filled(Self::buckets(paths)?, NONE)?,
            next: vec_filled(paths, NONE)?,
            used: 0,
            idle,
        })
    }

    pub(super) fn bucket(&self, key: &PathKey) -> usize {
        let mut hash = siphasher::sip::SipHasher13::new_with_key(&self.key);
        for address in [key.destination(), key.forwarding_destination()] {
            match address.address {
                IpAddr::V4(ip) => {
                    hash.write_u8(4);
                    hash.write(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    hash.write_u8(6);
                    hash.write(&ip.octets());
                }
            }
            hash.write_u32(address.zone.map_or(NONE, |zone| zone.0.slot as u32));
        }
        hash.write_u32(key.source().0.slot as u32);
        hash.write_u32(key.route().0.slot as u32);
        hash.write_u8(key.dscp.value());
        hash.finish() as usize & (self.heads.len() - 1)
    }

    pub(super) fn chain(&self, bucket: usize) -> impl Iterator<Item = usize> + '_ {
        let mut at = self.heads[bucket];
        core::iter::from_fn(move || {
            let slot = (at != NONE).then_some(at as usize)?;
            at = self.next[slot];
            Some(slot)
        })
    }

    pub(super) fn link(&mut self, slot: usize, bucket: usize) {
        self.next[slot] = self.heads[bucket];
        self.heads[bucket] = slot as u32;
    }

    pub(super) fn unlink(&mut self, slot: usize, bucket: usize) {
        let after = self.next[slot];
        if self.heads[bucket] == slot as u32 {
            self.heads[bucket] = after;
            return;
        }
        let mut at = self.heads[bucket] as usize;
        while self.next[at] != slot as u32 {
            at = self.next[at] as usize;
        }
        self.next[at] = after;
    }

    pub(super) fn free(&self) -> Option<usize> {
        (self.used < self.next.len()).then_some(self.used)
    }

    pub(super) fn occupy(&mut self, slot: usize) {
        self.used = self.used.max(slot + 1);
    }

    pub(super) fn set_idle(&mut self, slot: usize, idle: bool) {
        let mut pos = slot;
        for level in &mut self.idle {
            let word = &mut level[pos / 64];
            let was = *word != 0;
            let bit = 1 << (pos % 64);
            if idle { *word |= bit; } else { *word &= !bit; }
            if was == (*word != 0) { return; }
            pos /= 64;
        }
    }

    pub(super) fn lowest_idle(&self) -> Option<usize> {
        let mut pos = 0;
        for level in self.idle.iter().rev() {
            let word = *level.get(pos)?;
            if word == 0 { return None; }
            pos = pos * 64 + word.trailing_zeros() as usize;
        }
        Some(pos)
    }

    #[cfg(test)]
    pub(super) fn lists_idle(&self, mut idle: impl FnMut(usize) -> bool) -> bool {
        let mut levels = self.idle.iter();
        let Some(bits) = levels.next() else { return true; };
        let mut below = bits;
        (0..self.next.len()).all(|slot| idle(slot) == ((bits[slot / 64] >> (slot % 64)) & 1 != 0))
            && levels.all(|level| {
                let ok = (0..below.len()).all(|w| (below[w] != 0) == ((level[w / 64] >> (w % 64)) & 1 != 0));
                below = level;
                ok
            })
    }

    #[cfg(test)]
    pub(super) fn collide(&mut self) {
        assert!(self.heads.iter().all(|&h| h == NONE));
        self.heads.truncate(1);
    }

    #[cfg(test)]
    pub(super) fn lists_chains(&self, bucket: impl Fn(usize) -> Option<usize>) -> bool {
        let mut seen = alloc::vec![false; self.next.len()];
        (0..self.heads.len()).all(|b| {
            self.chain(b)
                .take(self.next.len() + 1)
                .all(|slot| bucket(slot) == Some(b) && !core::mem::replace(&mut seen[slot], true))
        }) && (0..self.next.len()).all(|slot| seen[slot] == bucket(slot).is_some())
    }
}
