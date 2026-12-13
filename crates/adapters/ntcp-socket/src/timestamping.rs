// SPDX-License-Identifier: GPL-2.0-or-later
// Linux v6.12 64-bit timestamping ABI (sock_set_timestamping / __sock_cmsg_send / sk_getsockopt).
pub(crate) const OLD: i32 = 37;
pub(crate) const NEW: i32 = 65;
pub(crate) const TX_HARDWARE: u32 = 1 << 0;
pub(crate) const TX_SOFTWARE: u32 = 1 << 1;
pub(crate) const RX_HARDWARE: u32 = 1 << 2;
pub(crate) const RX_SOFTWARE: u32 = 1 << 3;
pub(crate) const SOFTWARE: u32 = 1 << 4;
pub(crate) const SYS_HARDWARE: u32 = 1 << 5;
pub(crate) const RAW_HARDWARE: u32 = 1 << 6;
pub(crate) const OPT_ID: u32 = 1 << 7;
pub(crate) const TX_SCHED: u32 = 1 << 8;
pub(crate) const TX_ACK: u32 = 1 << 9;
pub(crate) const OPT_CMSG: u32 = 1 << 10;
pub(crate) const OPT_TSONLY: u32 = 1 << 11;
pub(crate) const OPT_STATS: u32 = 1 << 12;
pub(crate) const OPT_PKTINFO: u32 = 1 << 13;
pub(crate) const OPT_TX_SWHW: u32 = 1 << 14;
pub(crate) const BIND_PHC: u32 = 1 << 15;
pub(crate) const OPT_ID_TCP: u32 = 1 << 16;
pub(crate) const OPT_RX_FILTER: u32 = 1 << 17;
pub(crate) const MASK: u32 = ((1 << 18) - 1) | SYS_HARDWARE;
pub(crate) const TX_RECORD: u32 = TX_HARDWARE | TX_SOFTWARE | TX_SCHED | TX_ACK;
pub(crate) const UNSUPPORTED: u32 = OPT_CMSG | OPT_STATS | OPT_PKTINFO | BIND_PHC;
pub(crate) const EINVAL: i32 = 22;
pub(crate) const EOPNOTSUPP: i32 = 95;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) flags: u32,
    pub(crate) new_abi: bool,
}

impl Options {
    pub(crate) fn updated(self, name: i32, flags: u32, active: bool) -> Result<Self, i32> {
        if !matches!(name, OLD | NEW)
            || flags & !MASK != 0
            || (flags & OPT_ID_TCP != 0 && flags & OPT_ID == 0)
            || (flags & OPT_STATS != 0 && flags & OPT_TSONLY == 0)
            || (flags & OPT_ID != 0 && self.flags & OPT_ID == 0 && !active)
        {
            return Err(EINVAL);
        }
        if flags & UNSUPPORTED != 0 {
            return Err(EOPNOTSUPP);
        }
        Ok(Self { flags, new_abi: name == NEW })
    }

    pub(crate) fn get(self, name: i32) -> Result<[u8; 8], i32> {
        if !matches!(name, OLD | NEW) {
            return Err(EINVAL);
        }
        let mut value = [0; 8];
        if name == OLD || self.new_abi {
            value[..4].copy_from_slice(&self.flags.to_ne_bytes());
        }
        Ok(value)
    }

    pub(crate) fn per_send(self, override_flags: u32) -> Result<u32, i32> {
        if override_flags & !TX_RECORD != 0 {
            return Err(EINVAL);
        }
        Ok((self.flags & !TX_RECORD) | override_flags)
    }

    pub(crate) fn completion_id(self, sequence: u32, base: u32) -> u32 {
        if self.flags & OPT_ID != 0 { sequence.wrapping_sub(base) } else { 0 }
    }

    pub(crate) fn resets_id(self, next: Self) -> bool {
        self.flags & OPT_ID == 0 && next.flags & OPT_ID != 0
    }
}

pub(crate) fn timestamps(software_ns: Option<u64>, hardware_ns: Option<u64>) -> [u8; 48] {
    let mut bytes = [0; 48];
    for (slot, nanos) in [(0, software_ns), (2, hardware_ns)] {
        if let Some(nanos) = nanos {
            let at = slot * 16;
            bytes[at..at + 8].copy_from_slice(&((nanos / 1_000_000_000) as i64).to_ne_bytes());
            bytes[at + 8..at + 16].copy_from_slice(&((nanos % 1_000_000_000) as i64).to_ne_bytes());
        }
    }
    bytes
}

pub(crate) fn extended_error(stage: u32, id: u32) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..4].copy_from_slice(&42u32.to_ne_bytes()); // ENOMSG
    bytes[4] = 4; // SO_EE_ORIGIN_TIMESTAMPING
    bytes[8..12].copy_from_slice(&stage.to_ne_bytes());
    bytes[12..16].copy_from_slice(&id.to_ne_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_ids_per_send_and_wire_encoding() {
        let on = Options { flags: OPT_ID, new_abi: false };
        assert_eq!((on.completion_id(2, u32::MAX - 2), on.completion_id(4, 5), Options::default().completion_id(4, 5)), (5, u32::MAX, 0));

        let empty = Options::default();
        for (name, flags, active, err) in [
            (OLD, OPT_ID, false, EINVAL), (OLD, OPT_ID_TCP, true, EINVAL), (OLD, OPT_STATS, true, EINVAL),
            (OLD, OPT_STATS | OPT_TSONLY, true, EOPNOTSUPP), (OLD, OPT_CMSG, true, EOPNOTSUPP),
            (OLD, OPT_PKTINFO, true, EOPNOTSUPP), (OLD, BIND_PHC, true, EOPNOTSUPP),
            (OLD, 1 << 18, true, EINVAL), (OLD, 1 << 31, true, EINVAL), (OLD, u32::MAX, true, EINVAL),
            (66, 0, true, EINVAL),
        ] {
            assert_eq!(empty.updated(name, flags, active), Err(err));
        }
        assert_eq!(empty.get(66), Err(EINVAL));

        let all = TX_RECORD | RX_HARDWARE | RX_SOFTWARE | SOFTWARE | RAW_HARDWARE | SYS_HARDWARE
            | OPT_ID | OPT_TSONLY | OPT_TX_SWHW | OPT_ID_TCP | OPT_RX_FILTER;
        let old = empty.updated(OLD, all, true).unwrap();
        assert_eq!((&old.get(OLD).unwrap()[..4], old.get(NEW).unwrap()), (&all.to_ne_bytes()[..], [0; 8]));
        let new = old.updated(NEW, all, true).unwrap();
        assert_eq!((new.get(OLD), &new.get(NEW).unwrap()[4..], new.updated(NEW, 1 << 31, true), new.flags), (new.get(NEW), &[0; 4][..], Err(EINVAL), all));

        let enabled = empty.updated(OLD, TX_SOFTWARE | SOFTWARE | OPT_ID, true).unwrap();
        let changed = enabled.updated(NEW, SOFTWARE | OPT_ID | OPT_ID_TCP, true).unwrap();
        let off = changed.updated(NEW, SOFTWARE, true).unwrap();
        assert_eq!((empty.resets_id(enabled), enabled.resets_id(changed), off.resets_id(enabled)), (true, false, true));
        assert_eq!((enabled.per_send(0), enabled.per_send(TX_ACK)), (Ok(SOFTWARE | OPT_ID), Ok(SOFTWARE | OPT_ID | TX_ACK)));
        for invalid in [SOFTWARE, RX_SOFTWARE, OPT_ID, SYS_HARDWARE, 1 << 31] {
            assert_eq!(enabled.per_send(invalid), Err(EINVAL));
        }

        let (sw, hw) = (1_700_000_000_123_456_789, 123_987_654_321);
        let b = timestamps(Some(sw), Some(hw));
        for (at, v) in [(0, 1_700_000_000i64), (8, 123_456_789), (32, 123), (40, 987_654_321)] {
            assert_eq!(&b[at..at + 8], &v.to_ne_bytes());
        }
        assert_eq!((&b[16..32], &timestamps(None, Some(hw))[..32], &timestamps(Some(sw), None)[16..], timestamps(None, None)),
            (&[0; 16][..], &[0; 32][..], &[0; 32][..], [0; 48]));
        for stage in 0..=2 {
            let e = extended_error(stage, u32::MAX);
            assert_eq!((&e[..4], &e[4..8], &e[8..12], &e[12..16], &e[16..]),
                (&42u32.to_ne_bytes()[..], &[4, 0, 0, 0][..], &stage.to_ne_bytes()[..], &u32::MAX.to_ne_bytes()[..], &[0; 16][..]));
        }
    }

    #[test]
    fn two_cmsgs_truncate_at_every_boundary_for_both_abis() {
        use crate::socket_options::cmsg_control;
        for kind in [OLD, NEW] {
            for cap in 0..=120 {
                let (stamp, first, t1) = cmsg_control(cap, true, 1, kind, &timestamps(Some(123), None));
                let (error, second, t2) = cmsg_control(cap - first, true, 0, 11, &extended_error(2, 99));
                assert!(first + second <= cap);
                assert_eq!(t1 || t2, cap < 112);
                assert_eq!(stamp.len(), if cap < 16 { 0 } else { cap.min(64) });
                assert_eq!(error.len(), if cap < 80 { 0 } else { (cap - 64).min(48) });
                if !stamp.is_empty() { assert_eq!(&stamp[12..16], &kind.to_ne_bytes()); }
                if cap >= 112 { assert_eq!(&error[28..32], &99u32.to_ne_bytes()); }
            }
        }
    }
}
