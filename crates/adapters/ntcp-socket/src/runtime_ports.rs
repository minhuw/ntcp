// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;

// Direct getrandom syscall avoids libc interposition; blocking kernel entropy is required.
pub(super) fn fill(bytes: &mut [u8]) -> Result<()> {
    fill_with(bytes, |rem| {
        let n = unsafe { syscall(SYS_getrandom, rem.as_mut_ptr(), rem.len(), 0) };
        if n < 0 { Err(errno()) } else { Ok(n as usize) }
    })
}
pub(super) fn fill_with(mut bytes: &mut [u8], mut read: impl FnMut(&mut [u8]) -> Result<usize>) -> Result<()> {
    while !bytes.is_empty() {
        match read(bytes) {
            Err(EINTR) => continue,
            Err(error) => return Err(error),
            Ok(0) => return Err(EIO),
            Ok(n) if n <= bytes.len() => bytes = &mut bytes[n..],
            Ok(_) => return Err(EIO),
        }
    }
    Ok(())
}

// Linux default ip_local_port_range (exception in duvet/rfc6056-todos.toml).
pub(super) const RANGE: std::ops::RangeInclusive<u16> = 32768..=60999;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Binding {
    Bound,
    Ephemeral,
}

// Per-port user counts (sockets & connections by Binding) + deferred Fast Open tuples.
pub(super) struct PortIndex {
    users: Vec<[u16; 4]>,
    deferred: std::collections::HashMap<(SocketAddr, SocketAddr), u32>,
}
impl PortIndex {
    pub(super) fn new() -> Self {
        Self { users: vec![[0; 4]; usize::from(u16::MAX) + 1], deferred: Default::default() }
    }
    fn count(&mut self, port: u16, at: usize, add: bool) {
        let count = &mut self.users[usize::from(port)][at];
        *count = if add { *count + 1 } else { *count - 1 };
    }
    pub(super) fn socket(&mut self, port: u16, binding: Binding, add: bool) {
        self.count(port, binding as usize, add);
    }
    pub(super) fn connection(&mut self, port: u16, binding: Binding, add: bool) {
        self.count(port, 2 + binding as usize, add);
    }
    pub(super) fn defer(&mut self, tuple: (SocketAddr, SocketAddr), add: bool) {
        if add {
            *self.deferred.entry(tuple).or_default() += 1;
        } else if let Some(count) = self.deferred.get_mut(&tuple) {
            *count -= 1;
            if *count == 0 {
                self.deferred.remove(&tuple);
            }
        }
    }
    pub(super) fn bound(&self, port: u16) -> bool {
        let u = self.users[usize::from(port)];
        u[Binding::Bound as usize] != 0 || u[2 + Binding::Bound as usize] != 0
    }
    pub(super) fn used(&self, port: u16) -> bool { self.users[usize::from(port)] != [0; 4] }
    pub(super) fn deferred(&self, tuple: (SocketAddr, SocketAddr)) -> bool { self.deferred.contains_key(&tuple) }
    #[cfg(test)]
    pub(super) fn users(&self, port: u16) -> [u16; 4] { self.users[usize::from(port)] }
    #[cfg(test)]
    pub(super) fn deferred_tuples(&self) -> usize { self.deferred.values().map(|&n| n as usize).sum() }
}

#[cfg(test)]
#[path = "runtime_port_tests.rs"]
mod tests;
