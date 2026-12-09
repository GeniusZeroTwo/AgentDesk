//! MagicSocket-style UDP multiplexer implementing `quinn::AsyncUdpSocket`.
//!
//! Multiplexes three protocols on a **single UDP port**:
//! 1. `ZT02PING` / `ZT02PONG` simultaneous NAT hole-punching probes
//! 2. RFC 5389 STUN Binding requests & responses (even while `quinn::Endpoint` owns the socket!)
//! 3. `quinn` QUIC TLS 1.3 streams + unreliable media/input datagrams

use std::collections::HashMap;
use std::fmt::Debug;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use futures::StreamExt;
use futures::task::AtomicWaker;
use parking_lot::Mutex;
use pin_project_lite::pin_project;
use quinn::{AsyncUdpSocket, UdpPoller, udp};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::sync::{Notify, oneshot};
use zerotwo_proto::{CandidateAddr, CandidateKind, PUNCH_MAGIC_PING, PUNCH_MAGIC_PONG};

use crate::overlay::is_builtin_virtual_ipv4;
use crate::stun::{
    StunProbeReport, encode_binding_request, is_stun_packet, parse_binding_response,
    summarize_stun_observations,
};
use crate::virtual_net::VirtualPortEndpoint;

/// Expand direct candidate addresses with a sequential CGNAT port prediction window
/// (`[port + 1 ..= port + 36]` and `[port - 6 .. port]`) for IPv4 `StunReflexive` candidates.
///
/// Domestic carrier CGNATs (e.g. China Mobile / Telecom / Unicom home broadband) commonly allocate
/// sequential external UDP ports (`+1..+24` per new destination 5-tuple). Probing this lightweight
/// 42-port window (~1 KB total per `ZT02PING` burst) opens Port-Restricted Cone / stateful firewall
/// pinholes for the freshly allocated port so `100.126.x.y` upgrades cleanly to <25ms Direct P2P.
pub fn expand_punch_targets_with_port_prediction(candidates: &[CandidateAddr]) -> Vec<SocketAddr> {
    const FORWARD_WINDOW: u16 = 36;
    const BACKWARD_WINDOW: u16 = 6;
    const MAX_EXTRA_PORTS: usize = 64;

    let mut targets: Vec<SocketAddr> = Vec::with_capacity(candidates.len() + 44);
    for cand in candidates {
        let addr = normalize_socket_addr(cand.addr);
        if is_builtin_virtual_ipv4(addr.ip()) {
            continue;
        }
        if !targets.contains(&addr) {
            targets.push(addr);
        }
    }

    let mut added_extra = 0usize;
    for cand in candidates {
        if !matches!(cand.kind, CandidateKind::StunReflexive { .. }) {
            continue;
        }
        let addr = normalize_socket_addr(cand.addr);
        let IpAddr::V4(v4) = addr.ip() else {
            continue;
        };
        let base_port = addr.port();
        if base_port == 0 {
            continue;
        }

        for p in base_port.saturating_add(1)..=base_port.saturating_add(FORWARD_WINDOW) {
            if added_extra >= MAX_EXTRA_PORTS {
                return targets;
            }
            let predicted = SocketAddr::new(IpAddr::V4(v4), p);
            if !targets.contains(&predicted) {
                targets.push(predicted);
                added_extra += 1;
            }
        }
        let back_start = base_port.saturating_sub(BACKWARD_WINDOW).max(1);
        for p in (back_start..base_port).rev() {
            if added_extra >= MAX_EXTRA_PORTS {
                return targets;
            }
            let predicted = SocketAddr::new(IpAddr::V4(v4), p);
            if !targets.contains(&predicted) {
                targets.push(predicted);
                added_extra += 1;
            }
        }
    }
    targets
}

/// Normalize `[::ffff:a.b.c.d]:port` back to `a.b.c.d:port` for consistent address comparison.
pub fn normalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => SocketAddr::V6(v6),
        },
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
    }
}

/// Format destination `SocketAddr` to match the underlying BSD/Winsock socket family.
fn to_wire_dest(dest: SocketAddr, socket_is_ipv6: bool) -> SocketAddr {
    if socket_is_ipv6 {
        match dest {
            SocketAddr::V6(v6) => SocketAddr::V6(v6),
            SocketAddr::V4(v4) => {
                SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
            }
        }
    } else {
        normalize_socket_addr(dest)
    }
}

pub struct PunchingUdpSocket {
    io: tokio::net::UdpSocket,
    inner: udp::UdpSocketState,
    is_ipv6: bool,
    pending_stun: Mutex<HashMap<[u8; 12], oneshot::Sender<SocketAddr>>>,
    stun_cache: Mutex<Option<(std::time::Instant, StunProbeReport)>>,
    punched_peers: Mutex<HashMap<SocketAddr, u64>>,
    punch_notify: Notify,
    virtual_port: Mutex<Option<Arc<VirtualPortEndpoint>>>,
    virtual_recv_waker: Arc<AtomicWaker>,
}

impl Debug for PunchingUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PunchingUdpSocket")
            .field("local_addr", &self.io.local_addr().ok())
            .field("is_ipv6", &self.is_ipv6)
            .finish()
    }
}

impl PunchingUdpSocket {
    /// Bind a single dual-stack `[::]:port` UDP socket (gracefully falling back to `0.0.0.0:port`
    /// if IPv6 or dual-stack is disabled on the host OS).
    pub fn bind_dual_stack_or_ipv4(port: u16) -> io::Result<Arc<Self>> {
        if let Ok(sock) = Self::try_bind(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            true,
        ) {
            return Ok(sock);
        }
        Self::try_bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
            false,
        )
    }

    /// Bind an explicit local `SocketAddr` (e.g. `127.0.0.1:0` in deterministic tests).
    pub fn bind_addr(addr: SocketAddr) -> io::Result<Arc<Self>> {
        Self::try_bind(addr, addr.is_ipv6() && addr.ip().is_unspecified())
    }

    fn try_bind(addr: SocketAddr, dual_stack: bool) -> io::Result<Arc<Self>> {
        let domain = Domain::for_address(addr);
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() && dual_stack {
            // Require true dual-stack when binding `[::]:port` so IPv4 LAN/Virtual/STUN traffic works
            sock.set_only_v6(false)?;
        }
        let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
        let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
        sock.set_nonblocking(true)?;
        sock.bind(&addr.into())?;

        let std_sock: std::net::UdpSocket = sock.into();
        let is_ipv6 = std_sock.local_addr()?.is_ipv6();
        let inner = udp::UdpSocketState::new((&std_sock).into())?;
        let io = tokio::net::UdpSocket::from_std(std_sock)?;

        Ok(Arc::new(Self {
            io,
            inner,
            is_ipv6,
            pending_stun: Mutex::new(HashMap::new()),
            stun_cache: Mutex::new(None),
            punched_peers: Mutex::new(HashMap::new()),
            punch_notify: Notify::new(),
            virtual_port: Mutex::new(None),
            virtual_recv_waker: Arc::new(AtomicWaker::new()),
        }))
    }

    pub fn attach_virtual_port(&self, vp: Arc<VirtualPortEndpoint>) {
        vp.bind_socket_waker(self.virtual_recv_waker.clone());
        *self.virtual_port.lock() = Some(vp);
        self.virtual_recv_waker.wake();
    }

    pub fn virtual_addr(&self) -> Option<SocketAddr> {
        self.virtual_port
            .lock()
            .as_ref()
            .map(|vp| vp.local_virtual_addr)
    }

    pub fn virtual_mesh_config(&self) -> Option<crate::virtual_net::VirtualMeshConfig> {
        self.virtual_port
            .lock()
            .as_ref()
            .and_then(|vp| vp.mesh_config().cloned())
    }

    pub fn is_virtual_network_relay(&self) -> bool {
        self.virtual_port
            .lock()
            .as_ref()
            .is_some_and(|vp| vp.is_network_relay())
    }

    pub fn is_dual_stack_ipv6(&self) -> bool {
        self.is_ipv6
    }

    pub fn bound_port(&self) -> io::Result<u16> {
        Ok(self.io.local_addr()?.port())
    }

    /// Send an out-of-band UDP datagram (hole-punch probe or STUN query) from the exact same local port.
    pub async fn send_oob(&self, payload: &[u8], dest: SocketAddr) -> io::Result<()> {
        if is_builtin_virtual_ipv4(dest.ip()) {
            return Ok(());
        }
        if !self.is_ipv6 && dest.is_ipv6() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "cannot send IPv6 packet from IPv4-only socket",
            ));
        }
        let wire_dest = to_wire_dest(dest, self.is_ipv6);
        self.io.send_to(payload, wire_dest).await?;
        Ok(())
    }

    /// Send a burst of `ZT02PING` UDP hole-punching packets to open local & remote NAT state tables.
    pub async fn send_hole_punch_burst(
        &self,
        targets: &[SocketAddr],
        rounds: usize,
        spacing: Duration,
    ) {
        if rounds == 0 || targets.iter().all(|t| is_builtin_virtual_ipv4(t.ip())) {
            return;
        }
        let nonce: [u8; 16] = rand::random();
        let mut pkt = [0u8; 24];
        pkt[0..8].copy_from_slice(PUNCH_MAGIC_PING);
        pkt[8..24].copy_from_slice(&nonce);

        for round in 0..rounds {
            for &target in targets {
                if !is_builtin_virtual_ipv4(target.ip()) {
                    let _ = self.send_oob(&pkt, target).await;
                }
            }
            if round + 1 < rounds && !spacing.is_zero() {
                tokio::time::sleep(spacing).await;
            }
        }
    }

    /// Wait up to `timeout` for a `ZT02PONG` (or incoming `ZT02PING`) from any of `targets`.
    pub async fn wait_for_punch(
        &self,
        targets: &[SocketAddr],
        timeout: Duration,
    ) -> Option<SocketAddr> {
        let normalized_targets: Vec<SocketAddr> =
            targets.iter().copied().map(normalize_socket_addr).collect();
        let deadline = tokio::time::Instant::now() + timeout;

        loop {
            {
                let map = self.punched_peers.lock();
                for &t in &normalized_targets {
                    if map.contains_key(&t) {
                        return Some(t);
                    }
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return None;
            }
            let notified = self.punch_notify.notified();
            if tokio::time::timeout(deadline - now, notified)
                .await
                .is_err()
            {
                return None;
            }
        }
    }

    pub fn has_punched_peer(&self, peer: SocketAddr) -> bool {
        self.punched_peers
            .lock()
            .contains_key(&normalize_socket_addr(peer))
    }

    /// Wait up to `timeout` for a `ZT02PING` or `ZT02PONG` arriving from any IP in `stun_ips`
    /// whose mapped port shifted away from the STUN-advertised `known_exact` addresses (Sequential CGNAT).
    pub async fn wait_for_shifted_punched_ip(
        &self,
        stun_ips: &[IpAddr],
        known_exact: &[SocketAddr],
        timeout: Duration,
    ) -> Option<SocketAddr> {
        if stun_ips.is_empty() {
            return None;
        }
        let normalized_known: Vec<SocketAddr> = known_exact
            .iter()
            .copied()
            .map(normalize_socket_addr)
            .collect();
        let deadline = tokio::time::Instant::now() + timeout;

        loop {
            {
                let map = self.punched_peers.lock();
                if let Some((&addr, _)) = map
                    .iter()
                    .filter(|(addr, _)| {
                        stun_ips.contains(&addr.ip()) && !normalized_known.contains(addr)
                    })
                    .max_by_key(|(_, ts)| **ts)
                {
                    return Some(addr);
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return None;
            }
            let notified = self.punch_notify.notified();
            if tokio::time::timeout(deadline - now, notified)
                .await
                .is_err()
            {
                return None;
            }
        }
    }

    /// Query multiple STUN servers concurrently over this live multiplexed UDP socket
    /// (safe even after `quinn::Endpoint` starts!).
    ///
    /// Both DNS resolution (`lookup_host`) and the UDP STUN round-trip are strictly bounded by
    /// `per_server_timeout`, so a single blocked or blackholed STUN server can never stall dialing.
    pub async fn probe_stun_servers(
        &self,
        servers: &[&str],
        per_server_timeout: Duration,
    ) -> StunProbeReport {
        let mut unordered = futures::stream::FuturesUnordered::new();
        for &server in servers {
            unordered.push(async move {
                let fut = async {
                    let mut resolved = tokio::net::lookup_host(server).await.ok()?;
                    // Prefer IPv4 STUN server addresses because STUN NAT traversal is specifically for IPv4 NATs
                    let server_addr = resolved.find(|a| a.is_ipv4())?;
                    self.probe_single_stun(server_addr, per_server_timeout)
                        .await
                };
                tokio::time::timeout(per_server_timeout, fut)
                    .await
                    .ok()
                    .flatten()
            });
        }

        let mut observations: Vec<SocketAddr> = Vec::with_capacity(servers.len());
        while let Some(res) = unordered.next().await {
            if let Some(addr) = res {
                observations.push(addr);
                // Return as soon as 2 STUN nodes reply (~80ms on domestic China links) with a tiny
                // 35ms grace window instead of blocking 900ms on any unreachable server.
                if observations.len() >= 2 {
                    while let Ok(Some(extra)) =
                        tokio::time::timeout(Duration::from_millis(35), unordered.next()).await
                    {
                        if let Some(a) = extra {
                            observations.push(a);
                        }
                    }
                    break;
                }
            }
        }
        let report = summarize_stun_observations(observations);
        if !report.reflexive_addrs.is_empty() {
            *self.stun_cache.lock() = Some((std::time::Instant::now(), report.clone()));
        }
        report
    }

    /// Return cached STUN reflexive observations if probed within `max_age`, otherwise run a fresh
    /// concurrent STUN probe and cache the result. Eliminates 100-750ms DNS + STUN round-trip delay
    /// during live `ExchangeP2pCandidates` / `DialOffer` NAT traversal synchronization.
    pub async fn probe_stun_servers_cached(
        &self,
        servers: &[&str],
        per_server_timeout: Duration,
        max_age: Duration,
    ) -> StunProbeReport {
        {
            let guard = self.stun_cache.lock();
            if let Some((at, cached)) = guard.as_ref()
                && at.elapsed() < max_age
                && !cached.reflexive_addrs.is_empty()
            {
                return cached.clone();
            }
        }
        self.probe_stun_servers(servers, per_server_timeout).await
    }

    /// Query a single STUN server `SocketAddr` over this live multiplexed UDP socket.
    pub async fn probe_single_stun(
        &self,
        server_addr: SocketAddr,
        timeout: Duration,
    ) -> Option<SocketAddr> {
        let tx_id: [u8; 12] = rand::random();
        let req = encode_binding_request(tx_id);
        let (tx, rx) = oneshot::channel();
        self.pending_stun.lock().insert(tx_id, tx);

        if self.send_oob(&req, server_addr).await.is_err() {
            self.pending_stun.lock().remove(&tx_id);
            return None;
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(addr)) => Some(normalize_socket_addr(addr)),
            _ => {
                self.pending_stun.lock().remove(&tx_id);
                None
            }
        }
    }

    fn record_punched_peer(&self, peer: SocketAddr) {
        const MAX_PUNCHED_PEERS: usize = 512;
        const PEER_TTL_MS: u64 = 60_000;

        let now = zerotwo_proto::now_unix_ms();
        let mut map = self.punched_peers.lock();
        if map.len() >= MAX_PUNCHED_PEERS {
            map.retain(|_, ts| now.saturating_sub(*ts) < PEER_TTL_MS);
            if map.len() >= MAX_PUNCHED_PEERS
                && let Some((&oldest_addr, _)) = map.iter().min_by_key(|(_, ts)| **ts)
            {
                map.remove(&oldest_addr);
            }
        }
        map.insert(peer, now);
    }

    fn intercept_non_quic_datagram(&self, data: &[u8], remote_wire_addr: SocketAddr) -> bool {
        let peer = normalize_socket_addr(remote_wire_addr);

        // 1. Intercept ZT02PING -> auto-reply ZT02PONG and mark peer punched
        if data.len() >= 8 && &data[0..8] == PUNCH_MAGIC_PING {
            let mut pong = [0u8; 24];
            pong[0..8].copy_from_slice(PUNCH_MAGIC_PONG);
            let nonce_len = (data.len() - 8).min(16);
            pong[8..8 + nonce_len].copy_from_slice(&data[8..8 + nonce_len]);
            let wire_dest = to_wire_dest(peer, self.is_ipv6);
            let _ = self.io.try_send_to(&pong, wire_dest);

            self.record_punched_peer(peer);
            self.punch_notify.notify_waiters();
            return true;
        }

        // 2. Intercept ZT02PONG -> mark peer punched
        if data.len() >= 8 && &data[0..8] == PUNCH_MAGIC_PONG {
            self.record_punched_peer(peer);
            self.punch_notify.notify_waiters();
            return true;
        }

        // 3. Intercept RFC 5389 STUN Binding Responses
        if is_stun_packet(data) {
            if let Some((tx_id, reflexive_addr)) = parse_binding_response(data, None)
                && let Some(waiter) = self.pending_stun.lock().remove(&tx_id)
            {
                let _ = waiter.send(reflexive_addr);
            }
            return true;
        }

        false
    }
}

pin_project! {
    struct UdpWritablePoller<MakeFut, Fut> {
        make_fut: MakeFut,
        #[pin]
        fut: Option<Fut>,
    }
}

impl<MakeFut, Fut> UdpWritablePoller<MakeFut, Fut> {
    fn new(make_fut: MakeFut) -> Self {
        Self {
            make_fut,
            fut: None,
        }
    }
}

impl<MakeFut, Fut> Debug for UdpWritablePoller<MakeFut, Fut> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpWritablePoller").finish_non_exhaustive()
    }
}

impl<MakeFut, Fut> UdpPoller for UdpWritablePoller<MakeFut, Fut>
where
    MakeFut: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = io::Result<()>> + Send + Sync + 'static,
{
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let mut this = self.project();
        if this.fut.is_none() {
            this.fut.set(Some((this.make_fut)()));
        }
        let res = this.fut.as_mut().as_pin_mut().unwrap().poll(cx);
        if res.is_ready() {
            this.fut.set(None);
        }
        res
    }
}

impl AsyncUdpSocket for PunchingUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(UdpWritablePoller::new(move || {
            let sock = self.clone();
            async move { sock.io.writable().await }
        }))
    }

    fn try_send(&self, transmit: &udp::Transmit) -> io::Result<()> {
        let norm_dest = normalize_socket_addr(transmit.destination);
        if is_builtin_virtual_ipv4(norm_dest.ip()) {
            if let Some(vp) = self.virtual_port.lock().clone() {
                let seg_size = transmit
                    .segment_size
                    .unwrap_or(transmit.contents.len())
                    .max(1);
                for chunk in transmit.contents.chunks(seg_size) {
                    vp.send_virtual_packet(norm_dest, chunk);
                }
                return Ok(());
            }
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "built-in virtual IPv4 switch is not mounted on this socket",
            ));
        }

        self.io.try_io(Interest::WRITABLE, || {
            self.inner.send((&self.io).into(), transmit)
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            // Always register `cx.waker()` BEFORE inspecting `virtual_port` so that even if
            // `enable_builtin_virtual_ipv4` attaches `virtual_port` asynchronously after `quinn`
            // has already parked `poll_recv`, incoming virtual packets wake `quinn` immediately.
            self.virtual_recv_waker.register(cx.waker());
            if let Some(vp) = self.virtual_port.lock().clone() {
                vp.register_waker(cx.waker());
                let max_batch = bufs.len().min(meta.len());
                let mut count = 0usize;
                while count < max_batch {
                    let Some((src_addr, pkt)) = vp.pop_inbound() else {
                        break;
                    };
                    let copy_len = pkt.len().min(bufs[count].len());
                    bufs[count][..copy_len].copy_from_slice(&pkt[..copy_len]);
                    meta[count] = udp::RecvMeta {
                        addr: to_wire_dest(src_addr, self.is_ipv6),
                        len: copy_len,
                        stride: copy_len,
                        ecn: None,
                        dst_ip: None,
                    };
                    count += 1;
                }
                if count > 0 {
                    return Poll::Ready(Ok(count));
                }
            }

            ready!(self.io.poll_recv_ready(cx))?;
            let Ok(count) = self.io.try_io(Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            }) else {
                continue;
            };

            // Filter out intercepted hole-punch and STUN packets in-place so `quinn` only sees QUIC packets.
            let mut keep = 0usize;
            for i in 0..count {
                let len = meta[i].len.min(bufs[i].len());
                let intercepted = self.intercept_non_quic_datagram(&bufs[i][..len], meta[i].addr);
                if !intercepted {
                    if keep != i {
                        let copy_len = len.min(bufs[keep].len());
                        let tmp = bufs[i][..copy_len].to_vec();
                        bufs[keep][..copy_len].copy_from_slice(&tmp);
                        meta[keep] = meta[i];
                        meta[keep].len = copy_len;
                    }
                    keep += 1;
                }
            }

            if keep > 0 {
                return Poll::Ready(Ok(keep));
            }
            // All received packets in this batch were hole-punch/STUN probes; loop to check for more or register waker!
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }
}
