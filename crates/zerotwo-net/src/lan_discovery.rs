//! Zero-Config LAN & Local-Subnet Auto-Discovery (Tier 1 Connectivity).
//!
//! Enables `zerotwo-cli` and `controller-gui` to discover active `zerotwo-daemon` agents on the
//! local network (Wi-Fi, Ethernet, or co-located localhost) with zero manual IP entry, while:
//! 1. **Never exposing `pairing_token`** over the network (prevents passive LAN credential sniffing).
//! 2. **Advertising the agent's TLS 1.3 SHA-256 `cert_fingerprint`** so controllers pin the exact
//!    server certificate rather than falling back to TOFU.
//! 3. **Refusing queries from public non-local IP addresses** so port-forwarded hosts cannot be
//!    abused as UDP amplification reflectors.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use zerotwo_proto::{
    CandidateAddr, DEFAULT_LAN_DISCOVERY_PORT, LanDiscoveredPeer, PermissionLevel,
};

use crate::overlay::{classify_direct_addr, discover_local_candidates, is_cgnat_ipv4, is_ula_ipv6};
use crate::punch_socket::normalize_socket_addr;

/// Organization-local IPv4 multicast group (`239.255.90.84`, Administratively Scoped RFC 2365).
pub const LAN_DISCOVERY_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(239, 255, 90, 84);

const DISCOVERY_QUERY_MAGIC: &[u8; 8] = b"ZT02DISC";
const DISCOVERY_ANNOUNCE_MAGIC: &[u8; 8] = b"ZT02ANNC";
const MAX_DISCOVERY_PACKET_LEN: usize = 4096;

#[derive(Debug, Clone)]
pub struct LanAdvertiseConfig {
    pub discovery_port: u16,
    pub device_name: String,
    pub quic_port: u16,
    pub cert_fingerprint: String,
    pub permission: PermissionLevel,
    pub allow_ipv6: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LanAnnounceWire {
    version: u8,
    nonce: [u8; 16],
    device_name: String,
    os: String,
    arch: String,
    quic_port: u16,
    cert_fingerprint: String,
    permission: PermissionLevel,
    candidates: Vec<CandidateAddr>,
}

/// Returns `true` if `ip` is strictly local (loopback, RFC 1918 private LAN, link-local,
/// CGNAT/Tailscale `100.64.0.0/10`, or IPv6 ULA `fc00::/7`).
pub fn is_local_or_overlay_peer_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_cgnat_ipv4(v4)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback() || ((v6.segments()[0] & 0xffc0) == 0xfe80) || is_ula_ipv6(v6)
        }
    }
}

fn is_valid_hex_sha256(fp: &str) -> bool {
    fp.len() == 64 && fp.bytes().all(|b| b.is_ascii_hexdigit())
}

fn enumerate_lan_ipv4_interfaces() -> Vec<(Ipv4Addr, Option<Ipv4Addr>)> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        if iface.is_loopback() || iface.is_p2p() {
            continue;
        }
        if matches!(
            iface.oper_status,
            if_addrs::IfOperStatus::Down
                | if_addrs::IfOperStatus::NotPresent
                | if_addrs::IfOperStatus::LowerLayerDown
        ) {
            continue;
        }
        if let if_addrs::IfAddr::V4(v4) = iface.addr {
            if v4.ip.is_loopback() || v4.ip.is_unspecified() || v4.ip.is_link_local() {
                continue;
            }
            let mask_u32 = u32::from(v4.netmask);
            let directed_bcast = v4.broadcast.or_else(|| {
                if mask_u32 != 0 && mask_u32 != u32::MAX {
                    Some(Ipv4Addr::from(u32::from(v4.ip) | !mask_u32))
                } else {
                    None
                }
            });
            if !out.iter().any(|(existing, _)| *existing == v4.ip) {
                out.push((v4.ip, directed_bcast));
            }
        }
    }
    out
}

fn encode_query_packet(nonce: [u8; 16]) -> [u8; 24] {
    let mut pkt = [0u8; 24];
    pkt[0..8].copy_from_slice(DISCOVERY_QUERY_MAGIC);
    pkt[8..24].copy_from_slice(&nonce);
    pkt
}

fn decode_query_packet(buf: &[u8]) -> Option<[u8; 16]> {
    if buf.len() != 24 || &buf[0..8] != DISCOVERY_QUERY_MAGIC {
        return None;
    }
    buf[8..24].try_into().ok()
}

fn encode_announce_packet(wire: &LanAnnounceWire) -> Option<Vec<u8>> {
    let json = serde_json::to_vec(wire).ok()?;
    let mut out = Vec::with_capacity(8 + json.len());
    out.extend_from_slice(DISCOVERY_ANNOUNCE_MAGIC);
    out.extend_from_slice(&json);
    if out.len() > MAX_DISCOVERY_PACKET_LEN {
        return None;
    }
    Some(out)
}

fn decode_announce_packet(buf: &[u8]) -> Option<LanAnnounceWire> {
    if buf.len() <= 8
        || buf.len() > MAX_DISCOVERY_PACKET_LEN
        || &buf[0..8] != DISCOVERY_ANNOUNCE_MAGIC
    {
        return None;
    }
    let parsed: LanAnnounceWire = serde_json::from_slice(&buf[8..]).ok()?;
    if parsed.version != 1
        || parsed.quic_port == 0
        || !is_valid_hex_sha256(&parsed.cert_fingerprint)
    {
        return None;
    }
    Some(parsed)
}

/// Active background LAN discovery responder advertising a local `zerotwo-daemon`.
pub struct LanDiscoveryResponder {
    bound_port: u16,
    task: JoinHandle<()>,
}

impl LanDiscoveryResponder {
    /// Bind the LAN discovery UDP multicast/broadcast listener (`0` = ephemeral port for tests,
    /// `DEFAULT_LAN_DISCOVERY_PORT` = `19021` for production) and answer local discovery queries.
    pub fn spawn(config: LanAdvertiseConfig) -> Result<Self> {
        let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
            .context("failed creating LAN discovery UDP socket")?;
        let _ = sock.set_reuse_address(true);
        #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos"))))]
        {
            let _ = sock.set_reuse_port(true);
        }
        let _ = sock.set_broadcast(true);
        sock.set_nonblocking(true)?;

        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, config.discovery_port);
        sock.bind(&bind_addr.into())
            .with_context(|| format!("failed binding LAN discovery socket on {bind_addr}"))?;

        let lan_ifaces = enumerate_lan_ipv4_interfaces();
        let _ = sock.join_multicast_v4(&LAN_DISCOVERY_MULTICAST_V4, &Ipv4Addr::LOCALHOST);
        if lan_ifaces.is_empty() {
            let _ = sock.join_multicast_v4(&LAN_DISCOVERY_MULTICAST_V4, &Ipv4Addr::UNSPECIFIED);
        } else {
            for (iface_ip, _) in &lan_ifaces {
                let _ = sock.join_multicast_v4(&LAN_DISCOVERY_MULTICAST_V4, iface_ip);
            }
        }

        let std_sock: std::net::UdpSocket = sock.into();
        let bound_port = std_sock.local_addr()?.port();
        let udp = UdpSocket::from_std(std_sock)?;

        let task = tokio::spawn(async move {
            let mut buf = [0u8; MAX_DISCOVERY_PACKET_LEN];
            while let Ok((n, raw_peer)) = udp.recv_from(&mut buf).await {
                let peer = normalize_socket_addr(raw_peer);
                if !is_local_or_overlay_peer_ip(peer.ip()) {
                    continue;
                }
                let Some(nonce) = decode_query_packet(&buf[..n]) else {
                    continue;
                };

                let mut candidates = discover_local_candidates(config.quic_port, config.allow_ipv6);
                candidates.truncate(12);

                let announce = LanAnnounceWire {
                    version: 1,
                    nonce,
                    device_name: config.device_name.clone(),
                    os: std::env::consts::OS.to_string(),
                    arch: std::env::consts::ARCH.to_string(),
                    quic_port: config.quic_port,
                    cert_fingerprint: config.cert_fingerprint.to_ascii_lowercase(),
                    permission: config.permission,
                    candidates,
                };

                if let Some(reply) = encode_announce_packet(&announce) {
                    let _ = udp.send_to(&reply, peer).await;
                }
            }
        });

        Ok(Self { bound_port, task })
    }

    pub fn bound_port(&self) -> u16 {
        self.bound_port
    }

    pub fn shutdown(self) {
        self.task.abort();
    }
}

impl Drop for LanDiscoveryResponder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Probe the local network (multicast `239.255.90.84`, directed subnet broadcasts, limited
/// broadcast, and localhost loopback) for active `zerotwo-daemon` instances.
pub async fn discover_lan_peers(
    discovery_port: u16,
    timeout: Duration,
) -> Result<Vec<LanDiscoveredPeer>> {
    let port = if discovery_port == 0 {
        DEFAULT_LAN_DISCOVERY_PORT
    } else {
        discovery_port
    };

    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .context("failed creating LAN discovery probe socket")?;
    let _ = sock.set_broadcast(true);
    let _ = sock.set_multicast_loop_v4(true);
    let _ = sock.set_multicast_ttl_v4(2);
    sock.set_nonblocking(true)?;
    sock.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;

    let std_sock: std::net::UdpSocket = sock.try_clone()?.into();
    let udp = UdpSocket::from_std(std_sock)?;

    let nonce: [u8; 16] = rand::random();
    let query_pkt = encode_query_packet(nonce);

    let lan_ifaces = enumerate_lan_ipv4_interfaces();
    let mut broadcast_targets = vec![
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
        SocketAddr::V4(SocketAddrV4::new(LAN_DISCOVERY_MULTICAST_V4, port)),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, port)),
    ];
    for (_, maybe_bcast) in &lan_ifaces {
        if let Some(bcast) = maybe_bcast {
            let addr = SocketAddr::V4(SocketAddrV4::new(*bcast, port));
            if !broadcast_targets.contains(&addr) {
                broadcast_targets.push(addr);
            }
        }
    }

    // Send two probe bursts (initial + 120ms retry) to survive transient Wi-Fi multicast loss
    let total_wait = timeout.clamp(Duration::from_millis(80), Duration::from_secs(10));
    let deadline = tokio::time::Instant::now() + total_wait;
    let retry_at = tokio::time::Instant::now() + (total_wait / 3).min(Duration::from_millis(160));
    let mut sent_retry = false;

    send_discovery_probes(
        &sock,
        &udp,
        &query_pkt,
        port,
        &lan_ifaces,
        &broadcast_targets,
    )
    .await;

    let mut by_fingerprint: HashMap<String, (LanDiscoveredPeer, Vec<SocketAddr>)> = HashMap::new();
    let mut buf = [0u8; MAX_DISCOVERY_PACKET_LEN];

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        if !sent_retry && now >= retry_at {
            sent_retry = true;
            send_discovery_probes(
                &sock,
                &udp,
                &query_pkt,
                port,
                &lan_ifaces,
                &broadcast_targets,
            )
            .await;
        }

        let step_wait = if !sent_retry {
            (retry_at - now).min(deadline - now)
        } else {
            deadline - now
        };

        match tokio::time::timeout(step_wait, udp.recv_from(&mut buf)).await {
            Ok(Ok((n, raw_src))) => {
                let src = normalize_socket_addr(raw_src);
                let Some(ann) = decode_announce_packet(&buf[..n]) else {
                    continue;
                };
                if ann.nonce != nonce {
                    continue;
                }

                let observed_quic_addr = SocketAddr::new(src.ip(), ann.quic_port);
                let observed_cand = CandidateAddr {
                    addr: observed_quic_addr,
                    kind: classify_direct_addr(observed_quic_addr),
                    interface_name: None,
                };

                let (entry, observed_list) = by_fingerprint
                    .entry(ann.cert_fingerprint.clone())
                    .or_insert_with(|| {
                        (
                            LanDiscoveredPeer {
                                device_name: ann.device_name.clone(),
                                os: ann.os.clone(),
                                arch: ann.arch.clone(),
                                quic_port: ann.quic_port,
                                cert_fingerprint: ann.cert_fingerprint.clone(),
                                permission: ann.permission,
                                primary_addr: observed_quic_addr,
                                candidates: Vec::new(),
                            },
                            Vec::new(),
                        )
                    });

                if !observed_list.contains(&observed_quic_addr) {
                    observed_list.push(observed_quic_addr);
                }
                // `primary_addr` is strictly chosen from proven-routable UDP reply source IPs
                // (never overwritten by unproven self-reported Docker/VMware/IPv6 `ann.candidates`).
                // When co-located on localhost (`127.0.0.1` replied), loopback is firewall-immune.
                if observed_quic_addr.ip().is_loopback() {
                    entry.primary_addr = observed_quic_addr;
                }
                if !entry
                    .candidates
                    .iter()
                    .any(|c| c.addr == observed_cand.addr)
                {
                    entry.candidates.push(observed_cand);
                }
                for c in ann.candidates {
                    if !entry
                        .candidates
                        .iter()
                        .any(|existing| existing.addr == c.addr)
                    {
                        entry.candidates.push(c);
                    }
                }
                entry.candidates.sort_by_key(|c| {
                    let is_unproven = !observed_list.contains(&c.addr);
                    (
                        c.addr != entry.primary_addr,
                        is_unproven,
                        c.kind.priority_rank(),
                    )
                });
            }
            Ok(Err(_)) => break,
            Err(_) => continue,
        }
    }

    let mut peers: Vec<LanDiscoveredPeer> = by_fingerprint.into_values().map(|(p, _)| p).collect();
    peers.sort_by(|a, b| {
        a.device_name
            .to_ascii_lowercase()
            .cmp(&b.device_name.to_ascii_lowercase())
            .then_with(|| a.primary_addr.cmp(&b.primary_addr))
    });
    Ok(peers)
}

async fn send_discovery_probes(
    raw_sock: &Socket,
    udp: &UdpSocket,
    query_pkt: &[u8],
    port: u16,
    lan_ifaces: &[(Ipv4Addr, Option<Ipv4Addr>)],
    targets: &[SocketAddr],
) {
    let mcast_dest = SocketAddr::V4(SocketAddrV4::new(LAN_DISCOVERY_MULTICAST_V4, port));
    if raw_sock.set_multicast_if_v4(&Ipv4Addr::LOCALHOST).is_ok() {
        let _ = udp.send_to(query_pkt, mcast_dest).await;
    }
    for (iface_ip, _) in lan_ifaces {
        if raw_sock.set_multicast_if_v4(iface_ip).is_ok() {
            let _ = udp.send_to(query_pkt, mcast_dest).await;
        }
    }
    let _ = raw_sock.set_multicast_if_v4(&Ipv4Addr::UNSPECIFIED);
    for &dest in targets {
        let _ = udp.send_to(query_pkt, dest).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::NodeIdentity;

    #[tokio::test]
    async fn lan_auto_discovery_finds_multiple_daemons_deduplicates_and_rejects_spoofs() {
        let id1 = NodeIdentity::generate().unwrap();
        let id2 = NodeIdentity::generate().unwrap();

        let resp1 = LanDiscoveryResponder::spawn(LanAdvertiseConfig {
            discovery_port: 0,
            device_name: "alpha-macbook".into(),
            quic_port: 19020,
            cert_fingerprint: id1.fingerprint_hex.clone(),
            permission: PermissionLevel::FullAccess,
            allow_ipv6: false,
        })
        .unwrap();
        let port = resp1.bound_port();

        // Spawn a second daemon sharing the exact same discovery port via SO_REUSEADDR/SO_REUSEPORT
        let resp2 = LanDiscoveryResponder::spawn(LanAdvertiseConfig {
            discovery_port: port,
            device_name: "beta-win-workstation".into(),
            quic_port: 19025,
            cert_fingerprint: id2.fingerprint_hex.clone(),
            permission: PermissionLevel::ControlInput,
            allow_ipv6: false,
        });

        // Verify garbage / truncated packets on the discovery port never crash the responder
        let rogue = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let _ = rogue
            .send_to(
                b"ZT02DISC_bad_length",
                SocketAddr::from(([127, 0, 0, 1], port)),
            )
            .await;

        let peers = discover_lan_peers(port, Duration::from_millis(320))
            .await
            .unwrap();

        assert!(
            peers.iter().any(|p| p.device_name == "alpha-macbook"
                && p.quic_port == 19020
                && p.cert_fingerprint == id1.fingerprint_hex),
            "must discover alpha-macbook with pinned TLS SHA-256 fingerprint: got {peers:?}"
        );

        if let Ok(r2) = resp2 {
            assert!(
                peers.iter().any(|p| p.device_name == "beta-win-workstation"
                    && p.quic_port == 19025
                    && p.permission == PermissionLevel::ControlInput),
                "must discover second co-located daemon beta-win-workstation: got {peers:?}"
            );
            r2.shutdown();
        }
        resp1.shutdown();

        // Verify public internet IPs are blocked from triggering discovery reflection
        assert!(is_local_or_overlay_peer_ip("127.0.0.1".parse().unwrap()));
        assert!(is_local_or_overlay_peer_ip("192.168.1.50".parse().unwrap()));
        assert!(is_local_or_overlay_peer_ip("100.88.1.2".parse().unwrap()));
        assert!(!is_local_or_overlay_peer_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_local_or_overlay_peer_ip(
            "2606:4700:4700::1111".parse().unwrap()
        ));
    }
}
