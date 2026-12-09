//! High-level ZeroTwo P2P QUIC Endpoint, Parallel Candidate Racer, Simultaneous UDP Hole Puncher,
//! and Authenticated Client Session.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use futures::stream::{FuturesUnordered, StreamExt};
use parking_lot::Mutex;
use quinn::{Connection, Endpoint, EndpointConfig, TokioRuntime};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zerotwo_proto::{
    CandidateAddr, CandidateKind, ConnectionTicket, EncryptedRendezvousEnvelope,
    FastPointerDatagram, OverlayProvider, RendezvousMessage, RpcRequest, RpcResponse, SystemInfo,
    now_unix_ms, read_frame, write_frame,
};

use crate::overlay::{classify_direct_addr, discover_local_candidates, is_builtin_virtual_ipv4};
use crate::punch_socket::{
    PunchingUdpSocket, expand_punch_targets_with_port_prediction, normalize_socket_addr,
};
use crate::rendezvous::{
    DEFAULT_PUBLIC_MQTT_BROKER, RendezvousTransport, answer_topic, decrypt_rendezvous_message,
    encrypt_rendezvous_message, offer_topic,
};
use crate::stun::{DEFAULT_PUBLIC_STUN_SERVERS, StunProbeReport};
use crate::tls::{NodeIdentity, ZEROTWO_SNI, build_quinn_client_config_with_identity};
use crate::virtual_net::{InMemoryVirtualSwitch, MqttVirtualSwitchFabric};

/// Unified P2P QUIC Endpoint capable of acting simultaneously as an Agent (server) and Controller (client)
/// on a single multiplexed UDP port.
#[derive(Clone)]
pub struct ZeroTwoEndpoint {
    socket: Arc<PunchingUdpSocket>,
    endpoint: Endpoint,
    identity: NodeIdentity,
}

impl ZeroTwoEndpoint {
    /// Bind a dual-stack (or IPv4 fallback) multiplexed UDP/QUIC endpoint on `port` (`0` = OS-assigned).
    pub fn bind(port: u16, identity: NodeIdentity) -> Result<Self> {
        let socket = PunchingUdpSocket::bind_dual_stack_or_ipv4(port)
            .with_context(|| format!("failed binding UDP socket on port {port}"))?;
        Self::from_punch_socket(socket, identity)
    }

    /// Bind a strictly outbound-only Controller UDP/QUIC endpoint (`server_config = None`).
    ///
    /// Physically rejects all inbound QUIC Initial handshake packets on the punched NAT socket so a
    /// compromised remote peer can never reverse-dial the controller through the NAT pinhole.
    pub fn bind_client_only(port: u16, identity: NodeIdentity) -> Result<Self> {
        let socket = PunchingUdpSocket::bind_dual_stack_or_ipv4(port)
            .with_context(|| format!("failed binding client-only UDP socket on port {port}"))?;
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            socket.clone(),
            Arc::new(TokioRuntime),
        )
        .context("failed initializing client-only quinn Endpoint")?;
        Ok(Self {
            socket,
            endpoint,
            identity,
        })
    }

    /// Bind an explicit `SocketAddr` (e.g. `127.0.0.1:0` in local unit/integration tests).
    pub fn bind_addr(addr: SocketAddr, identity: NodeIdentity) -> Result<Self> {
        let socket = PunchingUdpSocket::bind_addr(addr)
            .with_context(|| format!("failed binding UDP socket on {addr}"))?;
        Self::from_punch_socket(socket, identity)
    }

    pub fn from_punch_socket(
        socket: Arc<PunchingUdpSocket>,
        identity: NodeIdentity,
    ) -> Result<Self> {
        let server_cfg = identity.build_quinn_server_config()?;
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_cfg),
            socket.clone(),
            Arc::new(TokioRuntime),
        )
        .context("failed initializing quinn Endpoint")?;
        Ok(Self {
            socket,
            endpoint,
            identity,
        })
    }

    pub fn identity(&self) -> &NodeIdentity {
        &self.identity
    }

    pub fn punch_socket(&self) -> &Arc<PunchingUdpSocket> {
        &self.socket
    }

    pub fn quinn_endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    pub fn bound_port(&self) -> Result<u16> {
        Ok(self.socket.bound_port()?)
    }

    /// Return this endpoint's deterministic built-in Virtual IPv4 socket address (`100.126.x.y:<bound_port>`).
    pub fn virtual_socket_addr(&self) -> Result<SocketAddr> {
        Ok(SocketAddr::new(
            IpAddr::V4(self.identity.virtual_ipv4()),
            self.bound_port()?,
        ))
    }

    /// Automatically mount ZeroTwo's built-in zero-admin userspace Virtual IPv4 (`100.126.x.y:<bound_port>`)
    /// onto this multiplexed QUIC socket.
    pub async fn enable_builtin_virtual_ipv4(&self, broker_host_port: &str) -> Result<SocketAddr> {
        if let Some(existing) = self.socket.virtual_addr() {
            return Ok(existing);
        }
        let vaddr = self.virtual_socket_addr()?;
        let vp = MqttVirtualSwitchFabric::connect_and_bind(broker_host_port, vaddr).await?;
        self.socket.attach_virtual_port(vp);
        Ok(vaddr)
    }

    /// Attach an in-memory virtual IPv4 switch for deterministic offline unit & integration testing.
    pub fn attach_in_memory_virtual_switch(
        &self,
        switch: &Arc<InMemoryVirtualSwitch>,
    ) -> Result<SocketAddr> {
        let vaddr = self.virtual_socket_addr()?;
        let vp = switch.bind_port(vaddr);
        self.socket.attach_virtual_port(vp);
        Ok(vaddr)
    }

    /// Accept the next incoming QUIC connection.
    pub async fn accept(&self) -> Option<quinn::Incoming> {
        self.endpoint.accept().await
    }

    /// Gather all reachable P2P candidates (LAN, Virtual Overlay IPs, Public IPv6, and optional STUN IPv4).
    pub async fn gather_candidates(
        &self,
        enable_stun: bool,
        stun_servers: Option<&[&str]>,
    ) -> Result<(Vec<CandidateAddr>, StunProbeReport)> {
        let port = self.bound_port()?;
        let mut candidates = discover_local_candidates(port, self.socket.is_dual_stack_ipv6());

        let stun_report = if enable_stun {
            if let Some(custom_servers) = stun_servers {
                self.socket
                    .probe_stun_servers(custom_servers, Duration::from_millis(750))
                    .await
            } else {
                self.socket
                    .probe_stun_servers_cached(
                        DEFAULT_PUBLIC_STUN_SERVERS,
                        Duration::from_millis(700),
                        Duration::from_secs(45),
                    )
                    .await
            }
        } else {
            StunProbeReport::default()
        };

        for &reflexive in &stun_report.reflexive_addrs {
            if !candidates.iter().any(|c| c.addr == reflexive) {
                candidates.push(CandidateAddr {
                    addr: reflexive,
                    kind: CandidateKind::StunReflexive {
                        symmetric_nat_hint: stun_report.symmetric_nat_hint,
                    },
                    interface_name: None,
                });
            }
        }

        if let Some(vaddr) = self.socket.virtual_addr()
            && !candidates.iter().any(|c| c.addr == vaddr)
        {
            candidates.push(CandidateAddr {
                addr: vaddr,
                kind: CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::ZeroTwoMesh,
                },
                interface_name: Some("zt-vnet0".to_string()),
            });
        }

        candidates.sort_by_key(|c| c.kind.priority_rank());
        Ok((candidates, stun_report))
    }

    /// Build a shareable `ConnectionTicket` (`zt1_...`) advertising all discovered candidates.
    pub fn build_ticket(
        &self,
        device_name: impl Into<String>,
        pairing_token: impl Into<String>,
        candidates: Vec<CandidateAddr>,
    ) -> ConnectionTicket {
        ConnectionTicket {
            version: 1,
            device_name: device_name.into(),
            cert_fingerprint: Some(self.identity.fingerprint_hex.clone()),
            pairing_token: pairing_token.into(),
            x25519_pubkey: Some(self.identity.x25519_pubkey),
            rendezvous_room: Some(self.identity.rendezvous_room.clone()),
            candidates,
            issued_at_unix_ms: now_unix_ms(),
        }
    }

    /// Spawn a background serverless rendezvous responder so controllers can trigger simultaneous
    /// bidirectional UDP hole punching across Cone NATs without any dedicated server.
    pub async fn spawn_rendezvous_responder(
        &self,
        transport: Arc<dyn RendezvousTransport>,
        device_name: String,
        enable_stun: bool,
    ) -> Result<tokio::task::JoinHandle<()>> {
        let topic = offer_topic(&self.identity.rendezvous_room);
        let mut rx = transport.subscribe(&topic).await?;
        let this = self.clone();

        let handle = tokio::spawn(async move {
            while let Some(raw) = rx.recv().await {
                let Ok(env) = serde_json::from_slice::<EncryptedRendezvousEnvelope>(&raw) else {
                    continue;
                };
                let Ok(msg) = decrypt_rendezvous_message(&this.identity.x25519_secret, &env) else {
                    continue;
                };
                if let RendezvousMessage::DialOffer {
                    session_nonce,
                    controller_ephemeral_pubkey,
                    controller_candidates,
                } = msg
                {
                    let (agent_candidates, _) = this
                        .gather_candidates(enable_stun, None)
                        .await
                        .unwrap_or_default();

                    let answer = RendezvousMessage::DialAnswer {
                        session_nonce: session_nonce.clone(),
                        device_name: device_name.clone(),
                        cert_fingerprint: this.identity.fingerprint_hex.clone(),
                        agent_candidates,
                    };

                    if let Ok(enc_ans) =
                        encrypt_rendezvous_message(&controller_ephemeral_pubkey, &answer)
                        && let Ok(ans_bytes) = serde_json::to_vec(&enc_ans)
                    {
                        let ans_topic =
                            answer_topic(&this.identity.rendezvous_room, &session_nonce);
                        let _ = transport.publish(&ans_topic, ans_bytes).await;
                    }

                    // Immediately fire sustained simultaneous UDP hole-punch probes (2.4s window)
                    // across exact + sequential CGNAT predicted ports toward controller candidates!
                    let punch_addrs =
                        expand_punch_targets_with_port_prediction(&controller_candidates);
                    let sock = this.socket.clone();
                    tokio::spawn(async move {
                        sock.send_hole_punch_burst(&punch_addrs, 30, Duration::from_millis(80))
                            .await;
                    });
                }
            }
        });

        Ok(handle)
    }

    /// Connect directly to a Virtual Overlay IP (`100.x.y.z:19020`, ZeroTier, EasyTier, WireGuard)
    /// or LAN `IP:Port` with a pairing token (and optional pinned certificate fingerprint).
    ///
    /// When `addr` is a built-in Virtual IPv4 (`100.126.x.y`), automatically uses the authenticated
    /// virtual tunnel to exchange fresh LAN/IPv6/STUN UDP candidates and seamlessly upgrades to a
    /// <30ms native Direct UDP P2P connection whenever NAT traversal succeeds!
    pub async fn connect_direct(
        &self,
        addr: SocketAddr,
        pairing_token: &str,
        expected_fingerprint: Option<String>,
        client_name: &str,
        timeout: Duration,
    ) -> Result<ZeroTwoClientSession> {
        let kind = classify_direct_addr(addr);
        let ticket = ConnectionTicket::from_direct_addr(
            addr,
            kind,
            pairing_token.to_string(),
            expected_fingerprint,
        );

        if !is_builtin_virtual_ipv4(addr.ip()) {
            return self.connect_ticket(&ticket, client_name, timeout).await;
        }

        if self.socket.virtual_addr().is_none() {
            self.enable_builtin_virtual_ipv4(DEFAULT_PUBLIC_MQTT_BROKER)
                .await
                .context("无法挂载内置虚拟组网 IPv4 交换通道")?;
        }
        let use_real_stun = self.socket.is_virtual_network_relay();

        let (relay_res, local_direct_cands) = tokio::join!(
            self.connect_ticket(&ticket, client_name, timeout),
            self.gather_direct_upgrade_candidates(use_real_stun),
        );
        let relay_session = relay_res?;

        if let Some(direct_session) = self
            .try_upgrade_virtual_session_to_direct_p2p(
                &relay_session,
                local_direct_cands,
                pairing_token,
                client_name,
            )
            .await
        {
            tracing::info!(
                "Upgraded Virtual IPv4 {} -> Direct P2P {} ({})",
                addr,
                direct_session.remote_addr(),
                direct_session.winning_candidate().kind.display_label()
            );
            relay_session.close("upgraded_to_direct_p2p");
            return Ok(direct_session);
        }

        Ok(relay_session)
    }

    /// Establish an authenticated `100.126.x.y` Virtual IPv4 session immediately without waiting
    /// for STUN or hole-punch timeouts so interactive GUIs can render Frame 0 in <350ms and then
    /// hot-upgrade to Direct UDP P2P seamlessly in the background via
    /// [`Self::try_upgrade_virtual_session_to_direct_p2p`].
    pub async fn connect_virtual_relay_fast(
        &self,
        addr: SocketAddr,
        pairing_token: &str,
        expected_fingerprint: Option<String>,
        client_name: &str,
        timeout: Duration,
    ) -> Result<ZeroTwoClientSession> {
        let kind = classify_direct_addr(addr);
        let ticket = ConnectionTicket::from_direct_addr(
            addr,
            kind,
            pairing_token.to_string(),
            expected_fingerprint,
        );
        if is_builtin_virtual_ipv4(addr.ip()) && self.socket.virtual_addr().is_none() {
            self.enable_builtin_virtual_ipv4(DEFAULT_PUBLIC_MQTT_BROKER)
                .await
                .context("无法挂载内置虚拟组网 IPv4 交换通道")?;
        }
        self.connect_ticket(&ticket, client_name, timeout).await
    }

    /// Gather non-`100.126.*` direct UDP candidates (`LAN`, `Tailscale`/`ZeroTier`, `PublicIpv6`,
    /// `STUN`, plus loopback when bound to `127.0.0.1` in local tests) for in-band P2P upgrade.
    pub async fn gather_direct_upgrade_candidates(&self, enable_stun: bool) -> Vec<CandidateAddr> {
        let mut list: Vec<CandidateAddr> = self
            .gather_candidates(enable_stun, None)
            .await
            .map(|(cands, _)| {
                cands
                    .into_iter()
                    .filter(|c| !is_builtin_virtual_ipv4(c.addr.ip()))
                    .collect()
            })
            .unwrap_or_default();

        if let Ok(local_addr) = self.local_addr()
            && local_addr.ip().is_loopback()
            && !list.iter().any(|c| c.addr == local_addr)
        {
            list.push(CandidateAddr {
                addr: local_addr,
                kind: CandidateKind::Lan,
                interface_name: Some("lo0".to_string()),
            });
        }
        list
    }

    pub async fn try_upgrade_virtual_session_to_direct_p2p(
        &self,
        relay_session: &ZeroTwoClientSession,
        local_direct_cands: Vec<CandidateAddr>,
        pairing_token: &str,
        client_name: &str,
    ) -> Option<ZeroTwoClientSession> {
        if local_direct_cands.is_empty() {
            return None;
        }
        let resp = tokio::time::timeout(
            Duration::from_millis(2600),
            relay_session.rpc(RpcRequest::ExchangeP2pCandidates {
                controller_candidates: local_direct_cands,
            }),
        )
        .await
        .ok()?
        .ok()?;

        let RpcResponse::P2pCandidates { agent_candidates } = resp else {
            return None;
        };
        let direct_agent_cands: Vec<CandidateAddr> = agent_candidates
            .into_iter()
            .filter(|c| !is_builtin_virtual_ipv4(c.addr.ip()))
            .collect();
        if direct_agent_cands.is_empty() {
            return None;
        }

        let upgrade_ticket = ConnectionTicket {
            version: 1,
            device_name: relay_session.device_name().to_string(),
            cert_fingerprint: Some(relay_session.peer_cert_fingerprint().to_string()),
            pairing_token: pairing_token.to_string(),
            x25519_pubkey: None,
            rendezvous_room: None,
            candidates: direct_agent_cands,
            issued_at_unix_ms: now_unix_ms(),
        };

        self.connect_ticket(&upgrade_ticket, client_name, Duration::from_millis(2800))
            .await
            .ok()
    }

    /// Connect using serverless X25519-encrypted rendezvous signaling + simultaneous UDP hole punching,
    /// then seamlessly upgrade the winning punched path to TLS 1.3 QUIC.
    pub async fn connect_via_rendezvous(
        &self,
        ticket: &ConnectionTicket,
        transport: &dyn RendezvousTransport,
        enable_stun: bool,
        client_name: &str,
        timeout: Duration,
    ) -> Result<ZeroTwoClientSession> {
        let agent_x25519 = ticket
            .x25519_pubkey
            .ok_or_else(|| anyhow!("ticket does not include an x25519_pubkey for rendezvous"))?;
        let room = ticket
            .rendezvous_room
            .as_deref()
            .ok_or_else(|| anyhow!("ticket does not include a rendezvous_room"))?;

        let (my_candidates, _) = self.gather_candidates(enable_stun, None).await?;
        let eph_secret_bytes: [u8; 32] = rand::random();
        let eph_secret = X25519StaticSecret::from(eph_secret_bytes);
        let eph_pub = X25519PublicKey::from(&eph_secret).to_bytes();
        let nonce_num: u64 = rand::random();
        let session_nonce = format!("{nonce_num:016x}");

        let ans_topic = answer_topic(room, &session_nonce);
        let mut ans_rx = transport.subscribe(&ans_topic).await?;

        let offer = RendezvousMessage::DialOffer {
            session_nonce: session_nonce.clone(),
            controller_ephemeral_pubkey: eph_pub,
            controller_candidates: my_candidates,
        };
        let enc_offer = encrypt_rendezvous_message(&agent_x25519, &offer)?;
        transport
            .publish(&offer_topic(room), serde_json::to_vec(&enc_offer)?)
            .await?;

        let ans_raw = tokio::time::timeout(Duration::from_secs(6), ans_rx.recv())
            .await
            .context("timed out waiting for serverless rendezvous answer")?
            .ok_or_else(|| anyhow!("rendezvous answer channel closed"))?;
        let ans_env: EncryptedRendezvousEnvelope = serde_json::from_slice(&ans_raw)?;
        let ans_msg = decrypt_rendezvous_message(&eph_secret_bytes, &ans_env)?;

        let mut merged_ticket = ticket.clone();
        if let RendezvousMessage::DialAnswer {
            session_nonce: got_nonce,
            device_name,
            cert_fingerprint,
            agent_candidates,
        } = ans_msg
        {
            if got_nonce != session_nonce {
                return Err(anyhow!("rendezvous session_nonce mismatch"));
            }
            // Pin fingerprint from ticket if already specified; otherwise pin the X25519-authenticated fingerprint!
            if let Some(expected_fp) = &merged_ticket.cert_fingerprint {
                if !expected_fp.eq_ignore_ascii_case(&cert_fingerprint) {
                    return Err(anyhow!(
                        "rendezvous cert fingerprint mismatch against ticket"
                    ));
                }
            } else {
                merged_ticket.cert_fingerprint = Some(cert_fingerprint);
            }
            merged_ticket.device_name = device_name;
            // Prioritize fresh live candidates from `DialAnswer` ahead of potentially stale ticket candidates!
            let fallback_candidates = std::mem::take(&mut merged_ticket.candidates);
            merged_ticket.candidates = agent_candidates;
            for c in fallback_candidates {
                if !merged_ticket.candidates.iter().any(|e| e.addr == c.addr) {
                    merged_ticket.candidates.push(c);
                }
            }
        }

        self.connect_ticket(&merged_ticket, client_name, timeout)
            .await
    }

    /// Connect to a target agent using parallel Happy-Eyeballs P2P candidate racing:
    /// 1. Fires UDP hole-punch probes (`ZT02PING`) across all candidates on the multiplexed socket
    /// 2. Races QUIC handshakes in priority order (`LAN` -> `VirtualOverlay` -> `PublicIpv6` -> `STUN`)
    /// 3. Authenticates over the first established QUIC connection via `RpcRequest::Authenticate`
    pub async fn connect_ticket(
        &self,
        ticket: &ConnectionTicket,
        client_name: &str,
        timeout: Duration,
    ) -> Result<ZeroTwoClientSession> {
        let candidates = ticket.sorted_candidates();
        if candidates.is_empty() {
            return Err(anyhow!(
                "connection ticket contains zero candidate addresses"
            ));
        }

        // Filter candidates compatible with our local socket family
        let compatible: Vec<CandidateAddr> = candidates
            .into_iter()
            .filter(|c| self.socket.is_dual_stack_ipv6() || c.addr.is_ipv4())
            .collect();
        if compatible.is_empty() {
            return Err(anyhow!(
                "no candidates compatible with local UDP socket address family"
            ));
        }

        // Automatically mount local built-in Virtual IPv4 port (`100.126.x.y`) whenever dialing a virtual mesh candidate!
        let has_virtual = compatible
            .iter()
            .any(|c| is_builtin_virtual_ipv4(c.addr.ip()));
        let all_virtual = compatible
            .iter()
            .all(|c| is_builtin_virtual_ipv4(c.addr.ip()));
        if has_virtual
            && self.socket.virtual_addr().is_none()
            && let Err(e) = self
                .enable_builtin_virtual_ipv4(DEFAULT_PUBLIC_MQTT_BROKER)
                .await
        {
            if all_virtual {
                return Err(e.context("无法挂载内置虚拟组网 IPv4 交换通道"));
            }
            tracing::warn!("Built-in Virtual IPv4 switch unavailable: {e:#}");
        }

        // Pre-warm NAT state tables with simultaneous hole-punch probes (including sequential CGNAT
        // port prediction `[port - 6 ..= port + 36]`) on the exact same multiplexed UDP port!
        let punch_targets = expand_punch_targets_with_port_prediction(&compatible);
        self.socket
            .send_hole_punch_burst(&punch_targets, 3, Duration::from_millis(12))
            .await;

        // Keep sending background hole-punch pings for STUN + sequential neighbor ports while QUIC races
        let stun_cands: Vec<CandidateAddr> = compatible
            .iter()
            .filter(|c| matches!(c.kind, CandidateKind::StunReflexive { .. }))
            .cloned()
            .collect();
        let stun_targets = expand_punch_targets_with_port_prediction(&stun_cands);
        let bg_punch = if !stun_targets.is_empty() {
            let sock = self.socket.clone();
            Some(tokio::spawn(async move {
                sock.send_hole_punch_burst(&stun_targets, 25, Duration::from_millis(70))
                    .await;
            }))
        } else {
            None
        };

        let exact_addrs: Vec<SocketAddr> = compatible
            .iter()
            .map(|c| normalize_socket_addr(c.addr))
            .collect();
        let stun_ips: Vec<IpAddr> = stun_cands
            .iter()
            .map(|c| normalize_socket_addr(c.addr).ip())
            .collect();

        // Stagger lower-priority candidates slightly (Happy Eyeballs style) so LAN / VirtualOverlay
        // wins cleanly when both LAN/Tailscale and STUN reflexive addresses are reachable.
        let mut attempts = FuturesUnordered::new();
        for (idx, cand) in compatible.into_iter().enumerate() {
            let ep = self.endpoint.clone();
            let client_id = self.identity.clone();
            let expected_fp = ticket.cert_fingerprint.clone();
            let head_start = Duration::from_millis((idx as u64) * 35);

            attempts.push(futures::future::Either::Left(async move {
                if !head_start.is_zero() {
                    tokio::time::sleep(head_start).await;
                }
                let observed_fp = Arc::new(Mutex::new(None));
                let client_cfg = build_quinn_client_config_with_identity(
                    expected_fp,
                    observed_fp.clone(),
                    Some(&client_id),
                )?;
                let connecting = ep
                    .connect_with(client_cfg, cand.addr, ZEROTWO_SNI)
                    .with_context(|| format!("connect_with({}) failed", cand.addr))?;
                let conn = tokio::time::timeout(timeout, connecting)
                    .await
                    .with_context(|| format!("QUIC handshake to {} timed out", cand.addr))?
                    .with_context(|| format!("QUIC handshake to {} failed", cand.addr))?;
                let fp = observed_fp.lock().clone().unwrap_or_default();
                Ok::<(Connection, CandidateAddr, String), anyhow::Error>((conn, cand, fp))
            }));
        }

        // Dynamic Sequential-Delta CGNAT lock-on: if our port-window `ZT02PING` burst hits a shifted
        // NAT port on a `StunReflexive` IP and receives `ZT02PONG` (or incoming `ZT02PING`), dial
        // that exact live punched `(IP, Port)` immediately!
        if !stun_ips.is_empty() {
            let sock = self.socket.clone();
            let ep = self.endpoint.clone();
            let client_id = self.identity.clone();
            let expected_fp = ticket.cert_fingerprint.clone();
            let watch_window = timeout.min(Duration::from_millis(1600));

            attempts.push(futures::future::Either::Right(async move {
                let discovered = sock
                    .wait_for_shifted_punched_ip(&stun_ips, &exact_addrs, watch_window)
                    .await
                    .ok_or_else(|| anyhow!("no shifted sequential CGNAT port observed"))?;
                let observed_fp = Arc::new(Mutex::new(None));
                let client_cfg = build_quinn_client_config_with_identity(
                    expected_fp,
                    observed_fp.clone(),
                    Some(&client_id),
                )?;
                let connecting = ep
                    .connect_with(client_cfg, discovered, ZEROTWO_SNI)
                    .with_context(|| format!("connect_with(shifted {discovered}) failed"))?;
                let conn = tokio::time::timeout(timeout, connecting)
                    .await
                    .with_context(|| format!("QUIC handshake to shifted {discovered} timed out"))?
                    .with_context(|| format!("QUIC handshake to shifted {discovered} failed"))?;
                let fp = observed_fp.lock().clone().unwrap_or_default();
                let cand = CandidateAddr {
                    addr: discovered,
                    kind: CandidateKind::StunReflexive {
                        symmetric_nat_hint: true,
                    },
                    interface_name: None,
                };
                Ok::<(Connection, CandidateAddr, String), anyhow::Error>((conn, cand, fp))
            }));
        }

        let mut errors = Vec::new();
        let mut winner = None;
        while let Some(res) = attempts.next().await {
            match res {
                Ok(ok) => {
                    winner = Some(ok);
                    break;
                }
                Err(e) => errors.push(format!("{e:#}")),
            }
        }
        if let Some(bg) = bg_punch {
            bg.abort();
        }

        let (connection, winning_candidate, peer_fp) = winner.ok_or_else(|| {
            anyhow!(
                "all P2P candidate paths failed:\n - {}",
                errors.join("\n - ")
            )
        })?;

        let mut session = ZeroTwoClientSession {
            _endpoint: self.endpoint.clone(),
            connection,
            winning_candidate,
            peer_cert_fingerprint: peer_fp,
            device_name: ticket.device_name.clone(),
            initial_system_info: None,
        };

        let auth_resp = session
            .rpc(RpcRequest::Authenticate {
                pairing_token: ticket.pairing_token.clone(),
                client_name: client_name.to_string(),
            })
            .await
            .context("Authenticate RPC transport failure")?;

        match auth_resp {
            RpcResponse::AuthOk { system } => {
                session.device_name = system.hostname.clone();
                session.initial_system_info = Some(system);
                Ok(session)
            }
            RpcResponse::Error { code, message } => {
                session.close("auth_failed");
                Err(anyhow!("authentication rejected [{code}]: {message}"))
            }
            other => {
                session.close("unexpected_auth_response");
                Err(anyhow!("unexpected Authenticate response: {other:?}"))
            }
        }
    }
}

/// Active authenticated P2P QUIC client session supporting concurrent Bi-Stream RPCs
/// and low-latency QUIC Datagrams (60fps desktop media chunks & fast human pointer updates).
#[derive(Clone)]
pub struct ZeroTwoClientSession {
    _endpoint: Endpoint,
    connection: Connection,
    winning_candidate: CandidateAddr,
    peer_cert_fingerprint: String,
    device_name: String,
    initial_system_info: Option<SystemInfo>,
}

impl ZeroTwoClientSession {
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    pub fn remote_addr(&self) -> SocketAddr {
        normalize_socket_addr(self.connection.remote_address())
    }

    pub fn winning_candidate(&self) -> &CandidateAddr {
        &self.winning_candidate
    }

    pub fn peer_cert_fingerprint(&self) -> &str {
        &self.peer_cert_fingerprint
    }

    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    pub fn initial_system_info(&self) -> Option<&SystemInfo> {
        self.initial_system_info.as_ref()
    }

    pub fn rtt(&self) -> Duration {
        self.connection.rtt()
    }

    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    /// Execute a single request/response RPC on its own dedicated reliable QUIC bidirectional stream
    /// (zero head-of-line blocking across concurrent MCP & GUI calls).
    pub async fn rpc(&self, req: RpcRequest) -> Result<RpcResponse> {
        let (mut send, mut recv) = self
            .connection
            .open_bi()
            .await
            .context("failed opening QUIC bidirectional stream")?;
        // Prioritize interactive control/input/PLI RPC streams ahead of background video uni-streams (`-1`).
        let _ = send.set_priority(10);
        write_frame(&mut send, &req)
            .await
            .context("failed writing RPC request frame")?;
        send.finish().context("failed finishing QUIC send stream")?;
        let resp: RpcResponse = read_frame(&mut recv)
            .await
            .context("failed reading RPC response frame")?;
        Ok(resp)
    }

    /// Send an unreliable ultra-low-latency mouse movement over a QUIC Datagram.
    pub fn send_fast_pointer(&self, ptr: FastPointerDatagram) -> Result<()> {
        self.connection
            .send_datagram(ptr.encode())
            .context("failed sending QUIC pointer datagram")
    }

    /// Receive the next incoming QUIC Datagram (e.g. chunked live desktop media frame).
    pub async fn read_datagram(&self) -> Result<Bytes> {
        self.connection
            .read_datagram()
            .await
            .context("QUIC datagram stream closed")
    }

    /// Accept the next incoming QUIC Unidirectional Stream (used for zero-drop 60fps `ZTM2` media frames).
    pub async fn accept_uni_stream(&self) -> Result<quinn::RecvStream> {
        self.connection
            .accept_uni()
            .await
            .context("QUIC unidirectional stream closed")
    }

    pub fn close(&self, reason: &str) {
        self.connection.close(0u32.into(), reason.as_bytes());
    }
}
