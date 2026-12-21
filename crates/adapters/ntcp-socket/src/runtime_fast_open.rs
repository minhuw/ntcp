// SPDX-License-Identifier: MIT AND GPL-2.0-or-later
use super::*;

impl Owner {
    // True starts a new open; false completes Linux SS_CONNECTING on existing transport.
    pub(super) fn check_connect(&mut self, id: u64) -> Result<bool> {
        let s = self.sockets.get(&id).ok_or(EBADF)?;
        if s.deferred_peer.is_some() {
            return Err(EISCONN);
        }
        match s.handle {
            Handle::Fresh => Ok(true),
            Handle::Listener(_) => Err(EINVAL),
            Handle::Connection(_) if !s.connect_pending => Err(EISCONN),
            Handle::Connection(_) => self
                .complete_connect(id)
                .map(|()| false)
                .map_err(|e| if e == EAGAIN { EALREADY } else { e }),
        }
    }

    //= https://www.rfc-editor.org/rfc/rfc7413#appendix-A.1
    //= reason=Shared active startup and consumable completion preserve ordinary connect errno semantics for MSG_FASTOPEN and deferred first writes. Paired IPv4/IPv6 packet and Owner tests cover validated refusal, R2/application/SYN-budget timeout, local abort, unsubmitted reservation abandonment, normal cancellation and every supported hard ICMP code; all soft/time/parameter/quench codes remain notifications through successful completion and stream delivery. Blocking/nonblocking completion, consumed SO_ERROR fallback, readiness generations, public descriptor aliases/poll/epoll, retry, terminal TCP_INFO prefixes and authorized receive drain retain their distinct channels. Initial admission returns and pre-start address/copy/resource/allocation/entropy rejections are separate stages, not universal send-buffer errno claims or Linux-kernel equivalence.
    //# On errors, it returns the same errno as connect() if the handshake fails.
    pub(super) fn complete_connect(&mut self, id: u64) -> Result<()> {
        let s = self.sockets.get_mut(&id).ok_or(EBADF)?;
        let Handle::Connection(cid) = s.handle else { return Err(ENOTCONN) };
        match self.endpoint.state(cid).map_err(engine)? {
            State::SynSent | State::SynReceived => return Err(EAGAIN),
            State::Closed => {
                // Snapshot before cleanup/release can invalidate the core view.
                s.terminal_transport = Some(self.endpoint.transport_info(cid).map_err(engine));
                let error = if s.error != 0 { s.error } else { ECONNABORTED };
                (s.error, s.connect_pending, s.connected) = (0, false, false);
                if self.endpoint.terminal_readable_bytes(cid).map_err(engine)? == 0 {
                    self.release_failed_connect(id, cid);
                }
                return Err(error);
            }
            _ => {}
        }
        s.connect_pending = false;
        Ok(())
    }

    // Called after failed completion (immediately or after final read); keeps terminal snapshot.
    pub(super) fn release_failed_connect(&mut self, id: u64, cid: ConnectionId) {
        self.set_handle(id, Handle::Fresh);
        self.stamping.remove(&id);
        let s = self.sockets.get_mut(&id).unwrap();
        (s.peer_fin, s.write_shutdown, s.read_shutdown) = (false, false, false);
        let options = s.timestamps.options;
        s.timestamps = TimestampState::default();
        s.timestamps.options = options;
        s.settle_timestamp_charge(&mut self.timestamp_total);
        self.rollback_connection(cid);
    }

    pub(super) fn connect_local(
        &mut self,
        id: u64,
        remote: SocketAddr,
        zone: Option<address_policy::Zone>,
    ) -> Result<(SocketAddr, ports::Binding)> {
        self.collect_paths()?;
        self.collect_connection_options();
        if self.connection_options.len() == self.options_limit() {
            return Err(ENOBUFS);
        }
        let source = self.source_for(remote, zone);
        let socket = &self.sockets[&id];
        let (mut local, binding) = match socket.local {
            Some(local) => (local, socket.binding),
            None => (
                SocketAddr::new(source, self.connect_port(source, remote, zone)?),
                ports::Binding::Ephemeral,
            ),
        };
        if local.ip().is_unspecified() {
            local.set_ip(source);
        }
        Ok((local, binding))
    }

    fn source_for(&self, remote: SocketAddr, zone: Option<address_policy::Zone>) -> IpAddr {
        let port = match zone {
            Some(zone) => self.ports.iter().find(|p| p.link() == Some(zone.link)),
            None => self
                .ports
                .iter()
                .filter_map(|p| {
                    let own = (!crate::ip::link_local(p.address)
                        && crate::ip::network(remote.ip(), p.subnet.1)
                            == crate::ip::network(p.subnet.0, p.subnet.1))
                    .then_some(p.subnet.1);
                    let gw = p
                        .gateways
                        .iter()
                        .filter(|(prefix, _)| prefix.contains(remote.ip()))
                        .map(|(prefix, _)| prefix.length())
                        .max();
                    Some((own.max(gw)?, p))
                })
                .max_by_key(|&(len, _)| len)
                .map(|(_, p)| p),
        };
        port.map_or(self.local, |p| p.address)
    }

    // Shared active-open admission, pre-output options, and rollback.
    pub(super) fn start_connection(
        &mut self,
        id: u64,
        local: SocketAddr,
        binding: ports::Binding,
        remote: SocketAddr,
        zone: Option<address_policy::Zone>,
        initial: Option<&[u8]>,
    ) -> Result<usize> {
        self.check_address(remote)?;
        if remote.port() == 0 {
            return Err(EINVAL);
        }
        if zone.is_some_and(|z| !self.zones().any(|live| live == z)) {
            return Err(ENODEV);
        }
        let scoped = ntcp::ScopedTuple::new(ntcp::Tuple { local, remote }, zone.map(|z| z.link))
            .ok_or(EINVAL)?;
        let (receive_authority, send_capacity, receive_capacity, user_mss, wire_tos, wire_discover, zerocopy, cookie, policy, deferred_local, deferred_peer) = {
            let s = &self.sockets[&id];
            (
                s.receive_authority, s.send_capacity, s.receive_capacity, s.user_mss,
                s.wire_tos(self.local), s.wire_discover(self.local), s.zerocopy,
                s.server_cookie_for(remote),
                s.client_policy_for(remote, self.socket_policy.fast_open_client_policy),
                s.local, s.deferred_peer,
            )
        };
        if let Some(authority) = receive_authority {
            self.endpoint
                .validate_fast_open_receive_authority(authority, local.ip())
                .map_err(engine)?;
        }
        self.collect_paths()?;
        let now = self.clock()?;
        let managed = ntcp::ManagedOpenOptions {
            transport: ntcp::ActiveOpenOptions { send_capacity, receive_capacity, user_mss },
            dscp: wire_tos >> 2,
            ipv4_options: ntcp::OutgoingIpv4Options::default(),
            registration: None,
            receive_authority,
        };
        let host = self.host.as_mut().expect("host attached");
        let (cid, accepted) = if let Some(initial) = initial {
            self.endpoint.enable_fast_open().map_err(engine)?;
            self.endpoint
                .connect_fast_open_scoped_with_path_provider(
                    now, scoped, initial, managed, cookie, policy, host,
                )
                .map_err(managed_error)?
        } else {
            let cid = self
                .endpoint
                .connect_scoped_with_path_provider(now, scoped, managed, host)
                .map_err(managed_error)?;
            (cid, 0)
        };
        let apply = {
            let s = &self.sockets[&id];
            lock_buffers(&mut self.endpoint, cid, s)
                .and_then(|()| apply_options(&mut self.endpoint, self.local, self.defaults.hop_limit, cid, s))
        }
        .and_then(|()| self.sync_ipv6_mtu_discover(cid, wire_discover, Some(now)));
        if let Err(e) = apply {
            self.endpoint.cancel_unsubmitted_open(cid).map_err(engine)?;
            self.collect_paths()?;
            return Err(e);
        }
        let s = self.sockets.get_mut(&id).unwrap();
        (s.terminal_transport, s.soft_error) = (None, 0);
        self.push_connection_options(cid, (wire_tos, wire_discover, Some(zerocopy), local, binding));
        if let (Some(deferred), Some(peer)) = (deferred_local, deferred_peer) {
            self.port_index.defer((deferred, peer), false);
        }
        self.set_local(id, local, binding);
        self.set_handle(id, Handle::Connection(cid));
        let s = self.sockets.get_mut(&id).unwrap();
        (s.connect_pending, s.deferred_peer, s.deferred_client_policy, s.zone) =
            (true, None, None, zone);
        Ok(accepted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_transport_queries_preserve_validity_and_unavailability() {
        let (mut owner, _peer, client, _, _) = crate::runtime::tests::pair();
        let Handle::Connection(cid) = owner.sockets[&client].handle else { panic!() };
        owner.endpoint.abort(cid).unwrap();
        owner.events();
        assert_eq!(owner.complete_connect(client), Err(ECONNABORTED));
        let info = owner.sockets[&client].terminal_transport.unwrap().unwrap();
        assert_eq!(info.state, State::Closed);
        let actual = owner.execute(client, Op::Transport(1)).unwrap().bytes;
        assert_eq!(&actual[148..152], &(info.min_rtt_us.unwrap_or(u32::MAX as u64).min(u32::MAX as u64) as u32).to_ne_bytes());
        assert_eq!(&actual[220..224], &(info.reordering_events.min(u32::MAX as u64) as u32).to_ne_bytes());
        let unsupported = unsupported_option("test");
        for (ledger_valid, delivered_segments_valid, available) in
            [(false, false, 24), (false, true, 24), (true, false, 192), (true, true, 280)]
        {
            owner.sockets.get_mut(&client).unwrap().terminal_transport = Some(Ok(ntcp::TransportInfo {
                ledger_valid, delivered_segments_valid, min_rtt_us: Some(12_000), reordering_events: 7, ..info
            }));
            for req in [0, 1, 7, 148, 151, 152, 192, 193, 220, 223, 224, 280, 512] {
                let bytes = owner.execute(client, Op::TransportPrefix(1, req)).unwrap().bytes;
                assert_eq!(bytes.len(), req.min(available));
                if req > 0 { assert_eq!(bytes[0], 7); }
                if bytes.len() >= 152 { assert_eq!(&bytes[148..152], &12_000u32.to_ne_bytes()); }
                if bytes.len() >= 224 { assert_eq!(&bytes[220..224], &7u32.to_ne_bytes()); }
            }
            assert!(owner.execute(client, Op::Transport(1)).is_ok());
            assert!(owner.execute(client, Op::Transport(2)).unwrap().bytes.is_empty());
            assert_eq!(owner.execute(client, Op::Transport(99)).unwrap_err(), unsupported);
        }
        owner.sockets.get_mut(&client).unwrap().terminal_transport = Some(Err(EIO));
        for op in [Op::Transport(1), Op::TransportPrefix(1, 0), Op::TransportPrefix(1, 192)] {
            assert_eq!(owner.execute(client, op).unwrap_err(), EIO);
        }
        let fresh = owner.execute(0, Op::New(0)).unwrap().value as u64;
        let snapshot = owner.execute(fresh, Op::Transport(1)).unwrap().bytes;
        assert_eq!((snapshot.len(), snapshot[0]), (280, 7));
        assert_eq!((&snapshot[148..152], &snapshot[220..224]), (&u32::MAX.to_ne_bytes()[..], &0u32.to_ne_bytes()[..]));
        owner.execute(fresh, Op::Bind("10.73.0.2:10090".parse().unwrap())).unwrap();
        assert_eq!(owner.execute(fresh, Op::Transport(1)).unwrap().bytes, snapshot);
        owner.execute(fresh, Op::Listen(1)).unwrap();
        let listening = owner.execute(fresh, Op::Transport(1)).unwrap().bytes;
        assert_eq!((listening[0], &listening[148..152], &listening[220..224]), (10, &0u32.to_ne_bytes()[..], &0u32.to_ne_bytes()[..]));
    }

    #[test]
    fn fast_open_enable_budget_failure_is_atomic_on_fresh_and_listener() {
        let local = Ipv4Addr::new(192, 0, 2, 1);
        let config = EndpointConfig { max_buffer_bytes: 0, ..EndpointConfig::default() };
        let mut owner = Owner::with_config(local, (local, 32), [1; 32], None, config).unwrap();
        let id = owner.execute(0, Op::New(SOCK_NONBLOCK)).unwrap().value as u64;
        for listening in [false, true] {
            if listening { owner.execute(id, Op::Listen(1)).unwrap(); }
            assert_eq!(owner.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 1)).unwrap_err(), ENOMEM);
            assert_eq!(owner.execute(id, Op::Get(IPPROTO_TCP, TCP_FASTOPEN)).unwrap().value, 0);
            assert_eq!(owner.endpoint.buffer_bytes(), 0);
            owner.execute(id, Op::Set(IPPROTO_TCP, TCP_FASTOPEN, 0)).unwrap();
        }
    }
}
