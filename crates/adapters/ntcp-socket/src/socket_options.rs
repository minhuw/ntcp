// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
pub(crate) const EDGE_BITS: [i32; 5] = [1, 4, 8, 16, 0x2000]; // EPOLL{IN,OUT,ERR,HUP,RDHUP}

pub(crate) fn effective_notsent_lowat(value: u32, default: u32) -> u32 {
    if value == 0 { default } else { value }
}
pub(crate) fn edge_changed(ready: u32, seen: Option<[u64; 5]>, observed: [u64; 5]) -> bool {
    ready != 0
        && seen.is_none_or(|seen| {
            EDGE_BITS.into_iter().enumerate().any(|(i, bit)| {
                ready & bit as u32 != 0 && {
                    let d = observed[i].wrapping_sub(seen[i]);
                    d != 0 && d < (1 << 63)
                }
            })
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Linger {
    pub(crate) on: bool,
    pub(crate) seconds: Option<u32>,
}
impl Linger {
    pub(crate) const DEFAULT: Self = Self { on: false, seconds: Some(0) };
    pub(crate) fn set(self, onoff: i32, linger: i32) -> Self {
        if onoff == 0 {
            Self { on: false, ..self }
        } else {
            Self { on: true, seconds: u32::try_from(linger).ok() }
        }
    }
    pub(crate) fn get(self) -> [i32; 2] {
        const UNBOUNDED: i32 = (i64::MAX / 1000) as i32;
        [i32::from(self.on), self.seconds.map_or(UNBOUNDED, |s| s as i32)]
    }
    pub(crate) fn aborts(self) -> bool {
        self.on && self.seconds == Some(0)
    }
}

#[cfg(test)]
pub(crate) fn inq_control(capacity: usize, has_control: bool, inq: i32) -> (Vec<u8>, usize, bool) {
    cmsg_control(capacity, has_control, 6, 36, &inq.to_ne_bytes())
}

pub(crate) fn cmsg_control(
    capacity: usize,
    has_control: bool,
    level: i32,
    kind: i32,
    payload: &[u8],
) -> (Vec<u8>, usize, bool) {
    let header = std::mem::size_of::<usize>() + 8;
    let len = header + payload.len();
    let space = len.next_multiple_of(std::mem::align_of::<usize>());
    if !has_control || capacity < header {
        return (Vec::new(), 0, true);
    }
    let written = capacity.min(len);
    let mut control = vec![0; written];
    control[..std::mem::size_of::<usize>()].copy_from_slice(&written.to_ne_bytes());
    control[header - 8..header - 4].copy_from_slice(&level.to_ne_bytes());
    control[header - 4..header].copy_from_slice(&kind.to_ne_bytes());
    control[header..].copy_from_slice(&payload[..written - header]);
    (control, capacity.min(space), written < len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_edge_linger_and_inq_cmsg() {
        for (v, d, want) in [
            (0, u32::MAX, u32::MAX), ((-1i32) as u32, 4000, u32::MAX),
            (i32::MIN as u32, 4000, 1 << 31), (0, 4000, 4000), (0, 0, 0), (1, 0, 1),
        ] {
            assert_eq!(effective_notsent_lowat(v, d), want);
        }
        let obs = [1, 2, 0, 0, 0];
        for (ready, seen, cur, want) in [
            (5, None, obs, true), (5, Some(obs), obs, false), (5, Some(obs), [2, 2, 0, 0, 0], true),
            (4, Some(obs), [2, 2, 0, 0, 0], false), (4, Some(obs), [1, 3, 0, 0, 0], true),
            (0, None, obs, false), (1, Some([u64::MAX; 5]), [0; 5], true), (1, Some([2; 5]), [1; 5], false),
        ] {
            assert_eq!(edge_changed(ready, seen, cur), want);
        }
        let l0 = Linger::DEFAULT;
        let l1 = l0.set(1, 0);
        let l2 = l1.set(7, 5);
        let l3 = l2.set(0, 9);
        let unb = l3.set(1, -1);
        assert_eq!((l0.get(), l0.aborts()), ([0, 0], false));
        assert_eq!((l1.get(), l1.aborts()), ([1, 0], true));
        assert_eq!((l2.get(), l2.aborts()), ([1, 5], false));
        assert_eq!((l3.get(), l3.aborts()), ([0, 5], false));
        assert_eq!(l3.set(1, i32::MAX).get(), [1, i32::MAX]);
        assert_eq!((unb.seconds, unb.get(), unb.set(0, 3).get(), unb.aborts()),
            (None, [1, 0xA5E3_53F7u32 as i32], [0, 0xA5E3_53F7u32 as i32], false));
        for cap in 0..=32 {
            let (bytes, used, trunc) = inq_control(cap, true, 9000);
            if cap < 16 {
                assert_eq!((bytes.is_empty(), used, trunc), (true, 0, true));
            } else {
                assert_eq!((bytes.len(), used, trunc), (cap.min(20), cap.min(24), cap < 20));
                assert_eq!(usize::from_ne_bytes(bytes[..8].try_into().unwrap()), bytes.len());
                assert_eq!((&bytes[8..12], &bytes[12..16], &bytes[16..]),
                    (&6i32.to_ne_bytes()[..], &36i32.to_ne_bytes()[..], &9000i32.to_ne_bytes()[..bytes.len() - 16]));
            }
        }
        assert_eq!(inq_control(24, false, 1), (Vec::new(), 0, true));
    }
}
