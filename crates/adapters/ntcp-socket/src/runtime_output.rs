// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;

pub(super) struct MtuRefresh {
    request: SyncSender<()>,
    result: Receiver<std::io::Result<Option<u32>>>,
    outstanding: bool,
}
impl MtuRefresh {
    #[cfg(test)]
    pub(super) fn fixture() -> (Self, Receiver<()>, SyncSender<std::io::Result<Option<u32>>>) {
        let ((request, requests), (results, result)) = (mpsc::sync_channel(1), mpsc::sync_channel(1));
        (Self { request, result, outstanding: false }, requests, results)
    }

    fn spawn(mut query: impl FnMut() -> std::io::Result<Option<u32>> + Send + 'static) -> Result<Self> {
        let ((request, requests), (results, result)) = (mpsc::sync_channel(1), mpsc::sync_channel(1));
        // One persistent worker per port; never joined on shutdown (kernel calls may stall).
        std::thread::Builder::new()
            .name("ntcp-mtu".into())
            .spawn(move || {
                set_internal(true);
                while requests.recv().is_ok() {
                    if results.send(query()).is_err() { break; }
                }
            })
            .map_err(|_| EAGAIN)?;
        Ok(Self { request, result, outstanding: false })
    }
    pub(super) fn request(&mut self) {
        if !self.outstanding && self.request.try_send(()).is_ok() {
            self.outstanding = true;
        }
    }
}

impl Owner {
    pub(super) fn enable_reservations(&mut self, config: &crate::IoConfig) -> Result<()> {
        self.enable_egress(config.egress_capacity, config.gso)?;
        for port in &mut self.ports {
            let index = port.index;
            port.mtu_refresh = Some(MtuRefresh::spawn(move || ntcp_io::linux::local_ip_mtu(index))?);
        }
        self.reservation_timeout_us = u64::from(config.output_reservation_timeout_ms) * 1000;
        Ok(())
    }

    pub(super) fn poll_mtu_refresh(&mut self) {
        for port in 0..self.ports.len() {
            self.poll_port_mtu_refresh(port);
        }
    }
    pub(super) fn request_mtu_refresh(&mut self) {
        for port in &mut self.ports {
            if let Some(refresh) = &mut port.mtu_refresh {
                refresh.request();
            }
        }
    }
    fn poll_port_mtu_refresh(&mut self, port: usize) {
        let Some(refresh) = &mut self.ports[port].mtu_refresh else { return };
        let result = match refresh.result.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Disconnected) => { refresh.outstanding = false; return; }
            Err(mpsc::TryRecvError::Empty) => return,
        };
        refresh.outstanding = false;
        let Ok(Some(mtu)) = result else { return };
        let Ok(now) = self.clock() else { return };
        let changed = self.ports[port].ingress.is_some_and(|ingress| {
            let host = self.host.as_mut().expect("host attached");
            let differs = host.paths().link(ingress.link()).is_ok_and(|link| link.mtu != mtu);
            if differs && host.set_link_mtu(ingress.link(), mtu).is_ok() {
                let _ = host.service_changes(&mut self.endpoint, now);
                true
            } else {
                false
            }
        });
        if changed {
            if let Some(policy) = self.defaults.connection.pmtud.as_mut().filter(|_| port == 0) {
                policy.first_hop_mtu = mtu;
            }
            if let Some(egress) = &mut self.egress {
                egress.mtu_refreshed();
            }
        }
    }

    pub(super) fn output_wait(&mut self) -> std::time::Duration {
        let Ok(now) = self.clock() else { return std::time::Duration::ZERO };
        self.egress.as_ref().unwrap().wait(now, self.endpoint.next_deadline())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn reserved_refresh_worker_keeps_namespace_and_one_stalled_query() {
        let namespace = std::fs::metadata("/proc/thread-self/ns/net").unwrap().ino();
        let ((entered, entries), (release, released), (done, finished)) =
            (mpsc::sync_channel(1), mpsc::sync_channel(1), mpsc::sync_channel(1));
        let mut refresh = MtuRefresh::spawn(move || {
            entered.send(std::fs::metadata("/proc/thread-self/ns/net").unwrap().ino()).unwrap();
            released.recv().unwrap();
            done.send(()).unwrap();
            Ok(Some(1400))
        }).unwrap();
        refresh.request();
        assert_eq!(entries.recv_timeout(std::time::Duration::from_secs(2)).unwrap(), namespace);
        for _ in 0..1000 { refresh.request(); }
        assert!(refresh.outstanding && refresh.result.try_recv().is_err() && entries.try_recv().is_err());
        drop(refresh);
        release.send(()).unwrap();
        finished.recv_timeout(std::time::Duration::from_secs(2)).unwrap();
    }
}
