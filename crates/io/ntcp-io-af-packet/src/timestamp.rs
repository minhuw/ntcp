use ntcp_io::{
    ClockDescriptor, ClockDomain, PacketTimestamp, PacketTimestamps, TimestampCapabilities,
    TimestampPoint, TimestampSource, TimestampUnit, TxTimestampCompletion, TxTimestampRequest,
};
use std::{collections::VecDeque, io, mem::size_of};

#[cfg(not(any(target_arch = "sparc", target_arch = "sparc64")))]
const SCM_TS_OPT_ID: libc::c_int = 81;
#[cfg(any(target_arch = "sparc", target_arch = "sparc64"))]
const SCM_TS_OPT_ID: libc::c_int = 0x005a;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TimestampConfig {
    pub rx_software: bool,
    pub rx_hardware: bool,
    pub tx_software: bool,
    pub tx_hardware: bool,
    pub device_clock: Option<u64>,
    pub tx_completion_capacity: usize,
}

pub(crate) fn invalid(msg: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, msg) }
pub(crate) fn unsupported() -> io::Error { io::Error::new(io::ErrorKind::Unsupported, "timestamp path unavailable") }

impl TimestampConfig {
    pub(crate) fn flags(self) -> io::Result<libc::c_int> {
        if ((self.rx_hardware || self.tx_hardware) && self.device_clock.is_none())
            || ((self.tx_software || self.tx_hardware) && self.tx_completion_capacity == 0)
        {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "missing device clock or TX capacity"));
        }
        let mut flags = 0;
        if self.rx_software || self.tx_software { flags |= libc::SOF_TIMESTAMPING_SOFTWARE; }
        if self.rx_hardware || self.tx_hardware { flags |= libc::SOF_TIMESTAMPING_RAW_HARDWARE; }
        if self.rx_software { flags |= libc::SOF_TIMESTAMPING_RX_SOFTWARE; }
        if self.rx_hardware { flags |= libc::SOF_TIMESTAMPING_RX_HARDWARE; }
        if self.tx_software || self.tx_hardware {
            flags |= libc::SOF_TIMESTAMPING_OPT_ID | libc::SOF_TIMESTAMPING_OPT_TSONLY | libc::SOF_TIMESTAMPING_OPT_TX_SWHW;
        }
        Ok(flags as libc::c_int)
    }

    pub(crate) fn capabilities(self) -> TimestampCapabilities {
        TimestampCapabilities {
            rx_software: self.rx_software,
            rx_hardware: self.rx_hardware,
            tx_software: self.tx_software,
            tx_hardware: self.tx_hardware,
            tx_completion_capacity: if self.tx_software || self.tx_hardware { self.tx_completion_capacity } else { 0 },
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Control(pub(crate) [usize; 64]);
impl Control {
    pub(crate) fn new() -> Self { Self([0; 64]) }
    pub(crate) fn attach(&mut self, msg: &mut libc::msghdr) {
        msg.msg_control = self.0.as_mut_ptr().cast();
        msg.msg_controllen = size_of::<Self>() as _;
    }

    pub(crate) fn append<T: Copy>(&mut self, used: &mut usize, level: i32, kind: i32, value: T) {
        unsafe {
            let space = libc::CMSG_SPACE(size_of::<T>() as u32) as usize;
            assert!(used.checked_add(space).is_some_and(|end| end <= size_of::<Self>()));
            assert!(used.is_multiple_of(std::mem::align_of::<libc::cmsghdr>()));
            let hdr = self.0.as_mut_ptr().cast::<u8>().add(*used).cast::<libc::cmsghdr>();
            (*hdr).cmsg_len = libc::CMSG_LEN(size_of::<T>() as u32) as _;
            (*hdr).cmsg_level = level;
            (*hdr).cmsg_type = kind;
            libc::CMSG_DATA(hdr).cast::<T>().write_unaligned(value);
            *used += space;
        }
    }

    pub(crate) fn tx(req: TxTimestampRequest, id: u32) -> (Self, usize) {
        let (mut ctrl, mut used) = (Self::new(), 0);
        let flags = if req.software { libc::SOF_TIMESTAMPING_TX_SOFTWARE } else { 0 }
            | if req.hardware { libc::SOF_TIMESTAMPING_TX_HARDWARE } else { 0 };
        ctrl.append(&mut used, libc::SOL_SOCKET, libc::SO_TIMESTAMPING, flags);
        ctrl.append(&mut used, libc::SOL_SOCKET, SCM_TS_OPT_ID, id);
        (ctrl, used)
    }

    pub(crate) fn parse(&self, len: usize, flags: i32, device: Option<u64>, tx: bool) -> io::Result<Metadata> {
        if len > size_of::<Self>() || flags & libc::MSG_CTRUNC != 0 {
            return Err(invalid("truncated ancillary data"));
        }
        let (mut result, mut offset, mut has_ts) = (Metadata::default(), 0, false);
        unsafe {
            let base = libc::CMSG_LEN(0) as usize;
            while offset < len {
                if len - offset < base { return Err(invalid("short ancillary header")); }
                let ptr = self.0.as_ptr().cast::<u8>().add(offset);
                let hdr = ptr.cast::<libc::cmsghdr>().read_unaligned();
                #[allow(clippy::unnecessary_cast)]
                let length = hdr.cmsg_len as usize;
                if length < base || length > len - offset { return Err(invalid("invalid ancillary length")); }
                let (data, payload) = (ptr.add(base), length - base);
                match (hdr.cmsg_level, hdr.cmsg_type) {
                    (libc::SOL_PACKET, libc::PACKET_AUXDATA) => {
                        if payload < size_of::<libc::tpacket_auxdata>() { return Err(invalid("short PACKET_AUXDATA")); }
                        let aux = data.cast::<libc::tpacket_auxdata>().read_unaligned();
                        if aux.tp_status & libc::TP_STATUS_VLAN_VALID != 0 {
                            return Err(io::Error::new(io::ErrorKind::Unsupported, "VLAN-stripped packet discarded"));
                        }
                    }
                    (libc::SOL_SOCKET, libc::SCM_TIMESTAMPING) => {
                        if has_ts || payload != size_of::<[libc::timespec; 3]>() { return Err(invalid("invalid SCM_TIMESTAMPING")); }
                        has_ts = true;
                        let times = data.cast::<[libc::timespec; 3]>().read_unaligned();
                        result.timestamps.software = stamp(times[0], TimestampSource::Software, device, tx)?;
                        result.timestamps.hardware = stamp(times[2], TimestampSource::Hardware, device, tx)?;
                    }
                    (libc::SOL_PACKET, libc::PACKET_TX_TIMESTAMP) => {
                        if result.error.is_some() || payload < size_of::<libc::sock_extended_err>() {
                            return Err(invalid("invalid PACKET_TX_TIMESTAMP"));
                        }
                        result.error = Some(data.cast::<libc::sock_extended_err>().read_unaligned());
                    }
                    _ => {}
                }
                if length == len - offset { break; }
                let aligned = libc::CMSG_SPACE(payload as u32) as usize;
                if aligned > len - offset { return Err(invalid("truncated ancillary padding")); }
                offset += aligned;
            }
        }
        Ok(result)
    }
}

#[derive(Default)]
pub(crate) struct Metadata {
    pub(crate) timestamps: PacketTimestamps,
    pub(crate) error: Option<libc::sock_extended_err>,
}

fn stamp(time: libc::timespec, source: TimestampSource, device: Option<u64>, tx: bool) -> io::Result<Option<PacketTimestamp>> {
    if time.tv_sec < 0 || !(0..1_000_000_000).contains(&time.tv_nsec) {
        return Err(invalid("invalid timestamp timespec"));
    }
    let value = (time.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(time.tv_nsec as u64))
        .ok_or_else(|| invalid("timestamp overflow"))?;
    if value == 0 { return Ok(None); }
    let (point, domain) = match source {
        TimestampSource::Software => (
            if tx { TimestampPoint::KernelTransmit } else { TimestampPoint::KernelReceive },
            ClockDomain::Realtime,
        ),
        TimestampSource::Hardware => {
            let Some(dev) = device else { return Ok(None); };
            (if tx { TimestampPoint::DeviceTransmit } else { TimestampPoint::DeviceReceive }, ClockDomain::Device(dev))
        }
    };
    Ok(Some(PacketTimestamp {
        value, source, point,
        clock: ClockDescriptor { domain, unit: TimestampUnit::Nanoseconds },
    }))
}

struct Pending { id: u32, request: TxTimestampRequest }
pub(crate) struct State {
    pub(crate) config: TimestampConfig,
    next_id: u64,
    pending: Vec<Pending>,
    events: VecDeque<TxTimestampCompletion>,
}
impl State {
    pub(crate) fn new(config: TimestampConfig) -> io::Result<Self> {
        config.flags()?;
        let (mut pending, mut events) = (Vec::new(), VecDeque::new());
        pending.try_reserve_exact(config.tx_completion_capacity).map_err(io::Error::other)?;
        events.try_reserve_exact(config.tx_completion_capacity).map_err(io::Error::other)?;
        Ok(Self { config, next_id: 1, pending, events })
    }

    pub(crate) fn prepare(&self, req: TxTimestampRequest) -> io::Result<Option<u32>> {
        if !req.software && !req.hardware {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty timestamp request"));
        }
        if (req.software && !self.config.tx_software) || (req.hardware && !self.config.tx_hardware) {
            return Err(unsupported());
        }
        if self.pending.iter().any(|p| p.request.cookie == req.cookie) || self.events.iter().any(|e| e.cookie == req.cookie) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "duplicate timestamp cookie"));
        }
        if self.next_id > u32::MAX as u64 {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "timestamp IDs exhausted; reopen socket"));
        }
        let reserved = self.events.len()
            + self.pending.iter().map(|p| usize::from(p.request.software) + usize::from(p.request.hardware)).sum::<usize>();
        if usize::from(req.software) + usize::from(req.hardware) > self.config.tx_completion_capacity - reserved {
            return Ok(None);
        }
        Ok(Some(self.next_id as u32))
    }

    pub(crate) fn submitted(&mut self, id: u32, request: TxTimestampRequest) {
        self.pending.push(Pending { id, request });
        self.next_id += 1;
    }

    pub(crate) fn complete(&mut self, meta: Metadata) {
        let Some(err) = meta.error else { return; };
        if err.ee_errno != libc::ENOMSG as u32 || err.ee_origin != libc::SO_EE_ORIGIN_TIMESTAMPING || err.ee_info != 0 {
            return;
        }
        let Some(idx) = self.pending.iter().position(|p| p.id == err.ee_data) else { return; };
        let pending = &mut self.pending[idx];
        for (wanted, ts) in [(&mut pending.request.software, meta.timestamps.software), (&mut pending.request.hardware, meta.timestamps.hardware)] {
            if *wanted && let Some(timestamp) = ts {
                self.events.push_back(TxTimestampCompletion { cookie: pending.request.cookie, timestamp });
                *wanted = false;
            }
        }
        if !pending.request.software && !pending.request.hardware { self.pending.swap_remove(idx); }
    }

    pub(crate) fn pop(&mut self) -> Option<TxTimestampCompletion> { self.events.pop_front() }

    pub(crate) fn cancel(&mut self, cookie: u64) -> bool {
        let before = self.pending.len() + self.events.len();
        self.pending.retain(|p| p.request.cookie != cookie);
        self.events.retain(|e| e.cookie != cookie);
        before != self.pending.len() + self.events.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn times() -> [libc::timespec; 3] {
        [libc::timespec { tv_sec: 2, tv_nsec: 3 }, libc::timespec { tv_sec: 0, tv_nsec: 0 }, libc::timespec { tv_sec: 4, tv_nsec: 5 }]
    }
    fn err_of(id: u32) -> libc::sock_extended_err {
        libc::sock_extended_err { ee_errno: libc::ENOMSG as u32, ee_origin: libc::SO_EE_ORIGIN_TIMESTAMPING, ee_type: 0, ee_code: 0, ee_pad: 0, ee_info: 0, ee_data: id }
    }
    fn event(id: u32, sw: bool, hw: bool) -> Metadata {
        let (mut ctrl, mut used, mut ts) = (Control::new(), 0, times());
        ctrl.append(&mut used, libc::SOL_PACKET, libc::PACKET_TX_TIMESTAMP, err_of(id));
        if !sw { ts[0] = ts[1]; }
        if !hw { ts[2] = ts[1]; }
        ctrl.append(&mut used, libc::SOL_SOCKET, libc::SCM_TIMESTAMPING, ts);
        ctrl.parse(used, 0, Some(99), true).unwrap()
    }
    fn cfg(cap: usize) -> TimestampConfig {
        TimestampConfig { rx_software: true, rx_hardware: true, tx_software: true, tx_hardware: true, device_clock: Some(99), tx_completion_capacity: cap }
    }
    fn req(cookie: u64, sw: bool, hw: bool) -> TxTimestampRequest { TxTimestampRequest { cookie, software: sw, hardware: hw } }

    #[test]
    fn ancillary_and_timespec_validation() {
        let mut ctrl = Control::new();
        assert_eq!(ctrl.parse(0, 0, None, false).unwrap().timestamps, PacketTimestamps::default());
        assert!(ctrl.parse(0, libc::MSG_CTRUNC, None, false).is_err() && ctrl.parse(size_of::<Control>() + 1, 0, None, false).is_err());

        let mut used = 0;
        ctrl.append(&mut used, libc::SOL_SOCKET, -1, [123u8; 3]);
        let aux_off = used;
        let mut aux: libc::tpacket_auxdata = unsafe { std::mem::zeroed() };
        ctrl.append(&mut used, libc::SOL_PACKET, libc::PACKET_AUXDATA, aux);
        ctrl.append(&mut used, libc::SOL_SOCKET, libc::SCM_TIMESTAMPING, times());
        let parsed = ctrl.parse(used, 0, Some(99), false).unwrap();
        let (sw, hw) = (parsed.timestamps.software.unwrap(), parsed.timestamps.hardware.unwrap());
        assert_eq!((sw.value, sw.source, sw.point, sw.clock.domain), (2_000_000_003, TimestampSource::Software, TimestampPoint::KernelReceive, ClockDomain::Realtime));
        assert_eq!((hw.value, hw.point, hw.clock.domain, hw.clock.unit), (4_000_000_005, TimestampPoint::DeviceReceive, ClockDomain::Device(99), TimestampUnit::Nanoseconds));
        for len in [1, used - 1, used + 1] { assert!(ctrl.parse(len, 0, Some(99), false).is_err()); }

        aux.tp_status = libc::TP_STATUS_VLAN_VALID;
        ctrl.append(&mut { aux_off }, libc::SOL_PACKET, libc::PACKET_AUXDATA, aux);
        assert_eq!(ctrl.parse(used, 0, Some(99), false).err().unwrap().kind(), io::ErrorKind::Unsupported);
        for length in [0, size_of::<Control>() + 1] {
            unsafe { (*ctrl.0.as_mut_ptr().cast::<libc::cmsghdr>()).cmsg_len = length; }
            assert!(ctrl.parse(used, 0, None, false).is_err());
        }
        for (lvl, ty, dup) in [(libc::SOL_PACKET, libc::PACKET_AUXDATA, false), (libc::SOL_PACKET, libc::PACKET_TX_TIMESTAMP, false), (libc::SOL_SOCKET, libc::SCM_TIMESTAMPING, true)] {
            let (mut c, mut u) = (Control::new(), 0);
            if dup {
                c.append(&mut u, lvl, ty, times());
                c.append(&mut u, lvl, ty, times());
            } else {
                c.append(&mut u, lvl, ty, 0u8);
            }
            assert!(c.parse(u, 0, None, ty == libc::PACKET_TX_TIMESTAMP).is_err());
        }

        let mut c = Control::new();
        for bad in [
            libc::timespec { tv_sec: -1, tv_nsec: 0 },
            libc::timespec { tv_sec: 1, tv_nsec: -1 },
            libc::timespec { tv_sec: 1, tv_nsec: 1_000_000_000 },
        ] {
            for idx in [0, 2] {
                let (mut ts, mut u) = (times(), 0);
                ts[idx] = bad;
                c.append(&mut u, libc::SOL_SOCKET, libc::SCM_TIMESTAMPING, ts);
                assert!(c.parse(u, 0, Some(1), false).is_err());
            }
        }
        #[cfg(target_pointer_width = "64")]
        assert!(stamp(libc::timespec { tv_sec: i64::MAX, tv_nsec: 0 }, TimestampSource::Software, None, false).is_err());
        let mut u = 0;
        c.append(&mut u, libc::SOL_SOCKET, libc::SCM_TIMESTAMPING, [times()[1]; 3]);
        assert_eq!(c.parse(u, 0, Some(1), false).unwrap().timestamps, PacketTimestamps::default());
        assert!(stamp(times()[2], TimestampSource::Hardware, None, true).unwrap().is_none());
    }

    #[test]
    fn correlation_ordering_cancel_and_prepare() {
        let mut st = State::new(cfg(2)).unwrap();
        let r = req(u64::MAX, true, true);
        let id = st.prepare(r).unwrap().unwrap();
        st.submitted(id, r);
        assert!(st.prepare(r).is_err() && st.prepare(req(8, true, false)).unwrap().is_none());
        for field in 0..4 {
            let mut ev = event(id, true, true);
            match field {
                0 => ev.error = None,
                1 => ev.error.as_mut().unwrap().ee_errno = libc::EIO as u32,
                2 => ev.error.as_mut().unwrap().ee_origin = libc::SO_EE_ORIGIN_LOCAL,
                _ => ev.error.as_mut().unwrap().ee_info = 1,
            }
            st.complete(ev);
            assert!(st.pop().is_none());
        }
        st.complete(event(id + 1, true, true));
        assert!(st.pop().is_none());
        st.complete(event(id, true, false));
        st.complete(event(id, true, false));
        assert!(st.events.len() == 1 && st.prepare(req(8, true, false)).unwrap().is_none());
        let sw = st.pop().unwrap();
        assert_eq!((sw.cookie, sw.timestamp.point), (u64::MAX, TimestampPoint::KernelTransmit));
        assert!(st.pop().is_none());
        let r2 = req(8, true, false);
        let id2 = st.prepare(r2).unwrap().unwrap();
        st.submitted(id2, r2);
        st.complete(event(id2, false, true));
        assert!(st.pop().is_none());
        st.complete(event(id, false, true));
        let hw = st.pop().unwrap();
        assert_eq!((hw.cookie, hw.timestamp.point), (u64::MAX, TimestampPoint::DeviceTransmit));
        st.complete(event(id, true, true));
        assert!(st.pop().is_none() && st.cancel(8) && !st.cancel(8));
        let id3 = st.prepare(r2).unwrap().unwrap();
        assert_ne!(id2, id3);
        st.submitted(id3, r2);
        st.complete(event(id2, true, false));
        assert!(st.pop().is_none());
        st.complete(event(id3, true, false));
        assert!(st.cancel(8) && st.pop().is_none());
        st.next_id = u32::MAX as u64;
        let id = st.prepare(r2).unwrap().unwrap();
        st.submitted(id, r2);
        st.cancel(8);
        assert_eq!(st.prepare(r2).unwrap_err().kind(), io::ErrorKind::Unsupported);

        for combined in [false, true] {
            let mut st = State::new(cfg(2)).unwrap();
            let r = req(19, true, true);
            let id = st.prepare(r).unwrap().unwrap();
            st.submitted(id, r);
            st.complete(event(id, combined, true));
            if !combined {
                st.complete(event(id, false, true));
                st.complete(event(id, true, false));
            }
            assert!(st.events.len() == 2 && st.pending.is_empty());
            let (a, b) = (st.pop().unwrap(), st.pop().unwrap());
            assert!(a.cookie == 19 && b.cookie == 19 && a.timestamp.source != b.timestamp.source && st.pop().is_none());
        }

        assert!(State::new(TimestampConfig { tx_software: true, ..Default::default() }).is_err());
        assert!(State::new(TimestampConfig { rx_hardware: true, ..Default::default() }).is_err());
        let st = State::new(TimestampConfig { tx_software: true, tx_completion_capacity: 1, ..Default::default() }).unwrap();
        for (sw, hw, kind) in [(false, false, io::ErrorKind::InvalidInput), (false, true, io::ErrorKind::Unsupported), (true, true, io::ErrorKind::Unsupported)] {
            assert_eq!(st.prepare(req(1, sw, hw)).unwrap_err().kind(), kind);
        }
        let r4 = req(4, true, false);
        assert!(st.prepare(r4).unwrap() == st.prepare(r4).unwrap() && st.pending.is_empty() && st.next_id == 1);
        let mut st = State::new(cfg(1)).unwrap();
        assert!(st.prepare(req(1, true, true)).unwrap().is_none());
        let id = st.prepare(r4).unwrap().unwrap();
        st.submitted(id, r4);
        assert!(st.prepare(req(1, true, false)).unwrap().is_none() && st.cancel(4) && st.prepare(r4).unwrap().is_some());
    }
}
