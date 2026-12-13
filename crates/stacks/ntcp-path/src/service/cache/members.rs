//! Intrusive doubly-linked per-path client lists with O(paths + clients) fixed memory.

use super::*;

const NONE: u32 = u32::MAX;

pub(in crate::service) struct PathClients {
    first: Vec<u32>,
    last: Vec<u32>,
    previous: Vec<u32>,
    next: Vec<u32>,
}

impl PathClients {
    pub(in crate::service) fn accounting(paths: usize, clients: usize) -> Result<[(usize, usize); 2], Error> {
        if clients >= NONE as usize {
            return Err(Error::Capacity);
        }
        Ok([(paths, 2 * size_of::<u32>()), (clients, 2 * size_of::<u32>())])
    }

    pub(in crate::service) fn new(paths: usize, clients: usize) -> Result<Self, Error> {
        Self::accounting(paths, clients)?;
        Ok(Self {
            first: vec_filled(paths, NONE)?,
            last: vec_filled(paths, NONE)?,
            previous: vec_filled(clients, NONE)?,
            next: vec_filled(clients, NONE)?,
        })
    }

    pub(super) fn join(&mut self, path: usize, client: usize) {
        let last = self.last[path];
        self.previous[client] = last;
        self.next[client] = NONE;
        match last {
            NONE => self.first[path] = client as u32,
            last => self.next[last as usize] = client as u32,
        }
        self.last[path] = client as u32;
    }

    pub(super) fn leave(&mut self, path: usize, client: usize) {
        let (previous, next) = (self.previous[client], self.next[client]);
        match previous {
            NONE => self.first[path] = next,
            previous => self.next[previous as usize] = next,
        }
        match next {
            NONE => self.last[path] = previous,
            next => self.previous[next as usize] = previous,
        }
    }

    pub(super) fn first(&self, path: usize) -> Option<usize> {
        (self.first[path] != NONE).then_some(self.first[path] as usize)
    }

    pub(super) fn after(&self, client: usize) -> Option<usize> {
        (self.next[client] != NONE).then_some(self.next[client] as usize)
    }
}
