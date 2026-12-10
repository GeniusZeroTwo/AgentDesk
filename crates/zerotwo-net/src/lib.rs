//! `zerotwo-net`: Multiplexed UDP hole punching, Virtual Overlay IP discovery, RFC 5389 STUN,
//! X25519 serverless signaling, and `quinn` QUIC TLS 1.3 transport.

pub mod endpoint;
pub mod lan_discovery;
pub mod overlay;
pub mod portmap;
pub mod punch_socket;
pub mod rendezvous;
pub mod stun;
pub mod tls;
pub mod virtual_net;

pub use endpoint::{ZeroTwoClientSession, ZeroTwoEndpoint};
pub use lan_discovery::{
    LAN_DISCOVERY_MULTICAST_V4, LanAdvertiseConfig, LanDiscoveryResponder, discover_lan_peers,
};
pub use overlay::{
    classify_direct_addr, classify_interface_ip, discover_local_candidates, is_builtin_virtual_ipv4,
    is_local_virtual_overlay_ip,
};
pub use portmap::{
    ActivePortMapping, DEFAULT_PORTMAP_LEASE_SECS, DEFAULT_PORTMAP_RENEW_INTERVAL,
    NAT_PMP_PCP_PORT, PhysicalLanIface, PortMapHandle, PortMapProtocol, PortMapStatus,
    acquire_best_lan_port_mapping, derive_candidate_gateways, discover_physical_lan_interfaces,
    is_globally_routable_public_ipv4, map_upnp_igd_from_location, probe_pcp_or_natpmp_gateway,
    release_port_mapping,
};
pub use punch_socket::{
    DEFAULT_BIRTHDAY_SPRAY_DURATION, DEFAULT_BIRTHDAY_SPRAY_PORTS, ObservedReflexivePeer,
    PunchingUdpSocket, ZTP_ACK_MAGIC, ZTP_PACKET_LEN, ZTP_PROBE_MAGIC,
    build_birthday_spray_targets, encode_ztp_packet, endpoint_tag_from_fingerprint,
    expand_punch_targets_with_port_prediction, normalize_socket_addr,
};
pub use rendezvous::{
    CN_PUBLIC_MQTT_BROKER, DEFAULT_PUBLIC_MQTT_BROKER, GLOBAL_PUBLIC_MQTT_BROKER,
    InMemoryRendezvousBroker, MqttRendezvousTransport, ParsedMqttBroker, RendezvousTransport,
    derive_mesh_namespace_id, parse_mqtt_broker_endpoint, probe_mqtt_broker_rtt_ms,
};
pub use stun::{
    DEFAULT_PUBLIC_STUN_SERVERS, STUN_STRIDE_TAG_PREFIX, StunProbeReport, parse_stun_stride_tag,
};
pub use tls::{NodeIdentity, TransportPathProfile, constant_time_eq_hex, sha256_hex};
pub use virtual_net::{
    AQM_PRIORITY_QUIC_MAX_BYTES, InMemoryVirtualSwitch, MAX_AQM_BULK_QUEUE, MAX_AQM_PRIORITY_QUEUE,
    MqttVirtualSwitchFabric, PersistedMeshSettings, VirtualMeshConfig, VirtualPortEndpoint,
    VirtualSwitchAqmQueue, VirtualSwitchFabric, legacy_zerotwo_mesh_settings_path,
    load_mesh_settings_from, load_persisted_mesh_settings, mesh_settings_path,
    save_mesh_settings_to, save_persisted_mesh_settings,
};

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use tokio::net::UdpSocket;

    use super::*;
    use crate::stun::{encode_binding_response, is_stun_packet};

    #[tokio::test]
    async fn live_punch_socket_multiplexes_stun_and_udp_hole_punching_with_quic() {
        // 1. Spin up a local RFC 5389 STUN responder
        let stun_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_addr = stun_sock.local_addr().unwrap();
        let simulated_public: SocketAddr = "198.51.100.77:59020".parse().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((n, peer)) = stun_sock.recv_from(&mut buf).await {
                assert!(is_stun_packet(&buf[..n]));
                let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                let resp = encode_binding_response(tx_id, simulated_public);
                let _ = stun_sock.send_to(&resp, peer).await;
            }
        });

        // 2. Bind two full ZeroTwoEndpoints (quinn::Endpoint already actively polling both sockets!)
        let ep_a = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let ep_b = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();

        // 3. Prove STUN works transparently through PunchingUdpSocket while quinn owns the socket
        let reflexive = ep_a
            .punch_socket()
            .probe_single_stun(stun_addr, Duration::from_secs(2))
            .await
            .expect("STUN response intercepted cleanly");
        assert_eq!(reflexive, simulated_public);

        // 4. Prove ZT02PING -> ZT02PONG UDP hole punching works between ep_a and ep_b while quinn owns both sockets!
        let addr_b = ep_b.local_addr().unwrap();
        ep_a.punch_socket()
            .send_hole_punch_burst(&[addr_b], 2, Duration::from_millis(10))
            .await;
        let punched = ep_a
            .punch_socket()
            .wait_for_punch(&[addr_b], Duration::from_secs(2))
            .await
            .expect("received ZT02PONG from ep_b");
        assert_eq!(punched, addr_b);
        assert!(
            ep_b.punch_socket()
                .has_punched_peer(ep_a.local_addr().unwrap())
        );
    }

    #[tokio::test]
    async fn builtin_userspace_virtual_ipv4_completes_quinn_mtls_handshake_and_streams() {
        let vswitch = InMemoryVirtualSwitch::new();

        // Bind dual-stack `[::]:0` sockets AND yield first so `quinn`'s EndpointDriver parks
        // `poll_recv` BEFORE `virtual_port` is attached (reproducing real async MQTT mount order!).
        let server_id = NodeIdentity::generate().unwrap();
        let expected_fp = server_id.fingerprint_hex.clone();
        let server_ep = ZeroTwoEndpoint::bind(0, server_id).expect("bind dual-stack server");
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(15)).await;

        let server_vaddr = server_ep
            .attach_in_memory_virtual_switch(&vswitch)
            .expect("mount server virtual IPv4");
        assert!(is_builtin_virtual_ipv4(server_vaddr.ip()));

        let server_ep_accept = server_ep.clone();
        let accept_task = tokio::spawn(async move {
            let incoming = server_ep_accept.accept().await.expect("incoming QUIC");
            let conn = incoming.await.expect("server QUIC mTLS handshake");
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept bi-stream");
            let msg = recv.read_to_end(1024).await.expect("read stream");
            assert_eq!(msg, b"PING_OVER_BUILTIN_100_126_VIP");
            send.write_all(b"PONG_OVER_BUILTIN_100_126_VIP")
                .await
                .expect("write reply");
            send.finish().unwrap();
            let dgram = conn.read_datagram().await.expect("read QUIC datagram");
            assert_eq!(&dgram[..], b"DGRAM_60FPS_OVER_VIP");
        });

        let client_ep =
            ZeroTwoEndpoint::bind(0, NodeIdentity::generate().unwrap()).expect("bind client");
        tokio::task::yield_now().await;
        let _client_vaddr = client_ep
            .attach_in_memory_virtual_switch(&vswitch)
            .expect("mount client virtual IPv4");

        let obs_fp = std::sync::Arc::new(parking_lot::Mutex::new(None));
        let client_cfg = crate::tls::build_quinn_client_config_with_identity(
            Some(expected_fp),
            obs_fp,
            Some(client_ep.identity()),
        )
        .unwrap();

        // Dial strictly by built-in Virtual IPv4 `100.126.x.y:<port>` over dual-stack socket!
        let conn = client_ep
            .quinn_endpoint()
            .connect_with(client_cfg, server_vaddr, crate::tls::ZEROTWO_SNI)
            .unwrap()
            .await
            .expect("client QUIC mTLS handshake over 100.126.x.y");

        let (mut send, mut recv) = conn.open_bi().await.expect("open bi-stream");
        send.write_all(b"PING_OVER_BUILTIN_100_126_VIP")
            .await
            .unwrap();
        send.finish().unwrap();
        let reply = recv.read_to_end(1024).await.unwrap();
        assert_eq!(reply, b"PONG_OVER_BUILTIN_100_126_VIP");

        conn.send_datagram(bytes::Bytes::from_static(b"DGRAM_60FPS_OVER_VIP"))
            .expect("send datagram over VIP");
        accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn sequential_cgnat_port_prediction_expands_stun_window_and_locks_shifted_port() {
        use zerotwo_proto::{CandidateAddr, CandidateKind, OverlayProvider};

        let cands = vec![
            CandidateAddr {
                addr: "192.168.1.20:19020".parse().unwrap(),
                kind: CandidateKind::Lan,
                interface_name: None,
            },
            CandidateAddr {
                addr: "100.126.254.126:19020".parse().unwrap(),
                kind: CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::ZeroTwoMesh,
                },
                interface_name: None,
            },
            CandidateAddr {
                addr: "223.116.224.218:37900".parse().unwrap(),
                kind: CandidateKind::StunReflexive {
                    symmetric_nat_hint: true,
                },
                interface_name: None,
            },
        ];

        let expanded = expand_punch_targets_with_port_prediction(&cands);
        // Built-in virtual IP `100.126.*` must be excluded from raw UDP OOB hole-punching
        assert!(!expanded.iter().any(|a| is_builtin_virtual_ipv4(a.ip())));
        // Exact LAN + exact STUN ports come first, followed by `+1..=+36` and `-6..-1`
        assert_eq!(expanded[0], "192.168.1.20:19020".parse().unwrap());
        assert_eq!(expanded[1], "223.116.224.218:37900".parse().unwrap());
        assert!(expanded.contains(&"223.116.224.218:37908".parse().unwrap()));
        assert!(expanded.contains(&"223.116.224.218:37936".parse().unwrap()));
        assert!(expanded.contains(&"223.116.224.218:37894".parse().unwrap()));

        // Simulate a peer behind a Sequential CGNAT whose STUN port was `:19999`, while its real
        // outbound port toward us is `ep_b.local_addr()` (shifted port on `127.0.0.1`)!
        let ep_a = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let ep_b = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let real_shifted_b = ep_b.local_addr().unwrap();
        let stale_stun_b: SocketAddr =
            format!("127.0.0.1:{}", real_shifted_b.port().wrapping_add(5))
                .parse()
                .unwrap();

        ep_b.punch_socket()
            .send_hole_punch_burst(&[ep_a.local_addr().unwrap()], 1, Duration::ZERO)
            .await;

        let locked = ep_a
            .punch_socket()
            .wait_for_shifted_punched_ip(
                &[real_shifted_b.ip()],
                &[stale_stun_b],
                Duration::from_secs(1),
            )
            .await
            .expect("detected shifted CGNAT port from incoming ZT02PING");
        assert_eq!(locked, real_shifted_b);
    }

    #[tokio::test]
    async fn client_only_endpoint_blocks_reverse_quic_bidi_streams_and_reverse_dials() {
        let server_id = NodeIdentity::generate().unwrap();
        let server_fp = server_id.fingerprint_hex.clone();
        let server_ep =
            ZeroTwoEndpoint::bind_addr("127.0.0.1:0".parse().unwrap(), server_id).unwrap();
        let server_addr = server_ep.local_addr().unwrap();

        let (rev_bi_res_tx, rev_bi_res_rx) = tokio::sync::oneshot::channel();
        let srv_ep_clone = server_ep.clone();
        let accept_task = tokio::spawn(async move {
            let incoming = srv_ep_clone.accept().await.unwrap();
            let srv_conn = incoming.await.unwrap();
            // Remote host tries to open a reverse bidirectional RPC stream back to Controller:
            // RFC 9000 `max_concurrent_bidi_streams = 0` MUST block it!
            let rev_bi = tokio::time::timeout(Duration::from_millis(90), srv_conn.open_bi()).await;
            // Meanwhile unidirectional server->client media streams (`ZTM2`) must still open!
            let uni_ok = srv_conn.open_uni().await.is_ok();
            let _ = rev_bi_res_tx.send((rev_bi.is_err(), uni_ok));
        });

        let client_ep =
            ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate().unwrap()).unwrap();
        let client_port = client_ep.bound_port().unwrap();
        let client_cfg = crate::tls::build_quinn_client_config_with_identity(
            Some(server_fp),
            std::sync::Arc::new(parking_lot::Mutex::new(None)),
            Some(client_ep.identity()),
        )
        .unwrap();
        let client_conn = client_ep
            .quinn_endpoint()
            .connect_with(client_cfg, server_addr, crate::tls::ZEROTWO_SNI)
            .unwrap()
            .await
            .expect("outbound client handshake succeeds");

        let (reverse_bidi_blocked, media_uni_allowed) = rev_bi_res_rx.await.unwrap();
        assert!(
            reverse_bidi_blocked,
            "compromised remote host must not be granted reverse bidirectional streams"
        );
        assert!(
            media_uni_allowed,
            "server->client unidirectional ZTM2 media streams remain functional"
        );

        // Remote server also attempts to reverse-dial the controller's client-only UDP port:
        let rev_cfg = crate::tls::build_quinn_client_config_with_identity(
            None,
            std::sync::Arc::new(parking_lot::Mutex::new(None)),
            Some(server_ep.identity()),
        )
        .unwrap();
        let rev_target: SocketAddr = format!("127.0.0.1:{client_port}").parse().unwrap();
        let rev_dial = tokio::time::timeout(
            Duration::from_millis(160),
            server_ep
                .quinn_endpoint()
                .connect_with(rev_cfg, rev_target, crate::tls::ZEROTWO_SNI)
                .unwrap(),
        )
        .await;
        assert!(
            rev_dial.is_err() || rev_dial.unwrap().is_err(),
            "bind_client_only endpoint must reject inbound reverse QUIC handshakes"
        );

        client_conn.close(0u32.into(), b"done");
        accept_task.abort();
    }

    #[tokio::test]
    async fn stun_cache_serves_instant_reflexive_hits_and_expires_cleanly() {
        let stun_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_addr = stun_sock.local_addr().unwrap();
        let simulated_public: SocketAddr = "198.51.100.123:45120".parse().unwrap();

        // Responder serves ONLY ONE STUN request and then exits!
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((n, peer)) = stun_sock.recv_from(&mut buf).await {
                assert!(is_stun_packet(&buf[..n]));
                let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                let resp = encode_binding_response(tx_id, simulated_public);
                let _ = stun_sock.send_to(&resp, peer).await;
            }
        });

        let ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let server_str = stun_addr.to_string();
        let servers = [server_str.as_str()];

        // 1. Cold probe populates cache
        let r1 = ep
            .punch_socket()
            .probe_stun_servers_cached(
                &servers,
                Duration::from_millis(400),
                Duration::from_secs(30),
            )
            .await;
        assert_eq!(r1.primary_addr, Some(simulated_public));

        // 2. Warm cached probe returns immediately (<5ms) even though the responder is already gone!
        let t0 = tokio::time::Instant::now();
        let r2 = ep
            .punch_socket()
            .probe_stun_servers_cached(
                &servers,
                Duration::from_millis(400),
                Duration::from_secs(30),
            )
            .await;
        assert!(t0.elapsed() < Duration::from_millis(20));
        assert_eq!(r2.primary_addr, Some(simulated_public));

        // 3. Expired TTL (`Duration::ZERO`) re-probes and gracefully returns empty when server is gone
        let r3 = ep
            .punch_socket()
            .probe_stun_servers_cached(&servers, Duration::from_millis(60), Duration::ZERO)
            .await;
        assert!(r3.reflexive_addrs.is_empty());
    }

    #[tokio::test]
    async fn multi_stun_stride_profiling_birthday_spray_and_ztp1_ztpa_symmetric_to_cone_quic_lock_on() {
        use std::net::Ipv4Addr;
        use zerotwo_proto::{
            CandidateAddr, CandidateKind, ConnectionTicket, RpcRequest, RpcResponse, now_unix_ms,
            read_frame, write_frame,
        };

        // -----------------------------------------------------------------------
        // 1. Multi-STUN Cone vs Sequential Symmetric classification + fast 2-of-3 completion
        // -----------------------------------------------------------------------
        let stun_1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_blackhole = UdpSocket::bind("127.0.0.1:0").await.unwrap(); // never replies!
        let s1_str = stun_1.local_addr().unwrap().to_string();
        let s2_str = stun_2.local_addr().unwrap().to_string();
        let s3_str = stun_blackhole.local_addr().unwrap().to_string();

        // First round: Cone NAT (both STUN servers observe exact same mapped port `:41000`)
        // Second round: Sequential Symmetric NAT (STUN 1 observes `:42010`, STUN 2 observes `:42014` -> delta = +4)
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            for port in [41000u16, 42010u16] {
                if let Ok((n, peer)) = stun_1.recv_from(&mut buf).await {
                    assert!(is_stun_packet(&buf[..n]));
                    let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                    let mapped = SocketAddr::from(([203, 0, 113, 55], port));
                    let _ = stun_1
                        .send_to(&encode_binding_response(tx_id, mapped), peer)
                        .await;
                }
            }
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            for port in [41000u16, 42014u16] {
                if let Ok((n, peer)) = stun_2.recv_from(&mut buf).await {
                    assert!(is_stun_packet(&buf[..n]));
                    let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                    let mapped = SocketAddr::from(([203, 0, 113, 55], port));
                    let _ = stun_2
                        .send_to(&encode_binding_response(tx_id, mapped), peer)
                        .await;
                }
            }
        });

        let probe_ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let stun_list = [s1_str.as_str(), s2_str.as_str(), s3_str.as_str()];

        let t0 = tokio::time::Instant::now();
        let cone_rep = probe_ep
            .punch_socket()
            .probe_stun_servers(&stun_list, Duration::from_millis(750))
            .await;
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "must finish immediately once fastest 2 STUN servers reply without waiting 750ms for blackholed 3rd server"
        );
        assert!(!cone_rep.symmetric_nat_hint);
        assert_eq!(cone_rep.port_delta, None);
        assert_eq!(cone_rep.reflexive_addrs.len(), 1);

        // Attach a verified public NAT-PMP mapping matching STUN IP `203.0.113.55:19020` and verify
        // `gather_candidates` advertises it with `symmetric_nat_hint: false` EVEN when STUN is symmetric!
        probe_ep.attach_port_mapper(Some(PortMapHandle::from_mapping(ActivePortMapping {
            protocol: PortMapProtocol::NatPmp,
            local_ip: Ipv4Addr::new(192, 168, 1, 50),
            internal_port: probe_ep.bound_port().unwrap(),
            external_ip: Ipv4Addr::new(203, 0, 113, 55),
            external_port: 19020,
            lease_seconds: 3600,
            gateway_addr: "127.0.0.1:9".parse().unwrap(),
            release_meta: crate::portmap::PortMapReleaseMeta::NatPmp,
        })));

        let (gathered_cands, sym_rep) = probe_ep
            .gather_candidates(true, Some(&stun_list))
            .await
            .unwrap();
        assert!(sym_rep.symmetric_nat_hint);
        assert_eq!(sym_rep.port_delta, Some(4));

        // Verified NAT-PMP port forward MUST be advertised as `symmetric_nat_hint: false`!
        assert!(gathered_cands.iter().any(|c| {
            c.addr == "203.0.113.55:19020".parse::<SocketAddr>().unwrap()
                && c.kind
                    == CandidateKind::StunReflexive {
                        symmetric_nat_hint: false,
                    }
        }));

        // Stride prediction + dense `[port - 16 ..= port + 80]` expansion + Birthday-Attack port spray
        let sym_only: Vec<CandidateAddr> = gathered_cands
            .iter()
            .filter(|c| {
                matches!(
                    c.kind,
                    CandidateKind::StunReflexive {
                        symmetric_nat_hint: true
                    }
                )
            })
            .cloned()
            .collect();
        let stride_expanded = expand_punch_targets_with_port_prediction(&sym_only);
        assert!(stride_expanded.contains(&"203.0.113.55:42018".parse().unwrap())); // +1 * 4 stride
        assert!(stride_expanded.contains(&"203.0.113.55:42038".parse().unwrap())); // +7 * 4 stride
        assert!(stride_expanded.contains(&"203.0.113.55:42090".parse().unwrap())); // +80 forward dense
        assert!(stride_expanded.contains(&"203.0.113.55:41994".parse().unwrap())); // -16 backward dense

        let birthday_spray =
            build_birthday_spray_targets(&sym_only, false, DEFAULT_BIRTHDAY_SPRAY_PORTS);
        assert_eq!(birthday_spray.len(), DEFAULT_BIRTHDAY_SPRAY_PORTS);
        assert!(birthday_spray.iter().all(|a| a.port() >= 1024));

        // -----------------------------------------------------------------------
        // 2. E2E QUIC mTLS Connection over Dynamic Random-Port Symmetric-to-Cone `ZTP1`/`ZTPA` Lock-On
        // -----------------------------------------------------------------------
        // Agent (`agent_ep`) sits behind a simulated Random-Port Symmetric NAT:
        // - Its real live translated socket is `agent_ep.local_addr()` (random OS ephemeral port).
        // - The Ticket given to `ctrl_ep` ONLY lists dead/unreachable stale STUN ports (`127.0.0.1:65011`
        //   and `127.0.0.1:65019`, which are >1000 ports away from `agent_real_addr` and have nothing listening!).
        let agent_id = NodeIdentity::generate().unwrap();
        let agent_fp = agent_id.fingerprint_hex.clone();
        let agent_ep =
            ZeroTwoEndpoint::bind_addr("127.0.0.1:0".parse().unwrap(), agent_id).unwrap();
        let agent_real_addr = agent_ep.local_addr().unwrap();

        // Spawn minimal QUIC RPC responder on `agent_ep` answering `Authenticate` and `Ping`
        let agent_ep_srv = agent_ep.clone();
        let srv_task = tokio::spawn(async move {
            let incoming = agent_ep_srv.accept().await.expect("incoming QUIC");
            let conn = incoming.await.expect("QUIC mTLS handshake");
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let Ok(req) = read_frame::<_, RpcRequest>(&mut recv).await else {
                    break;
                };
                let resp = match req {
                    RpcRequest::Authenticate { pairing_token, .. } if pairing_token == "sym-tok-99" => {
                        RpcResponse::AuthOk {
                            system: zerotwo_proto::SystemInfo {
                                hostname: "symmetric-nat-agent".into(),
                                os: "macos".into(),
                                arch: "aarch64".into(),
                                monitors: vec![],
                                virtual_ips: vec![],
                                permission: zerotwo_proto::PermissionLevel::FullAccess,
                                kill_switch_tripped: false,
                                kill_switch_reason: None,
                                screen_recording_granted: true,
                                accessibility_granted: true,
                            },
                        }
                    }
                    RpcRequest::Ping { client_time_ms } => RpcResponse::Pong {
                        client_time_ms,
                        agent_time_ms: now_unix_ms(),
                    },
                    _ => break,
                };
                write_frame(&mut send, &resp).await.unwrap();
                send.finish().unwrap();
            }
        });

        let ctrl_ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let ctrl_cone_addr = ctrl_ep.local_addr().unwrap();

        // Construct dead stale STUN ports guaranteed NOT to equal `agent_real_addr.port()`
        let stale_p1 = if agent_real_addr.port() < 30_000 {
            61_111
        } else {
            11_111
        };
        let stale_p2 = stale_p1 + 17;
        let stale_ticket = ConnectionTicket {
            version: 1,
            device_name: "symmetric-nat-agent".into(),
            cert_fingerprint: Some(agent_fp.clone()),
            pairing_token: "sym-tok-99".into(),
            x25519_pubkey: None,
            rendezvous_room: None,
            candidates: vec![
                CandidateAddr {
                    addr: SocketAddr::from(([127, 0, 0, 1], stale_p1)),
                    kind: CandidateKind::StunReflexive {
                        symmetric_nat_hint: true,
                    },
                    interface_name: None,
                },
                CandidateAddr {
                    addr: SocketAddr::from(([127, 0, 0, 1], stale_p2)),
                    kind: CandidateKind::StunReflexive {
                        symmetric_nat_hint: true,
                    },
                    interface_name: None,
                },
            ],
            issued_at_unix_ms: now_unix_ms(),
        };

        // 45ms after Controller begins dialing, Agent's Symmetric NAT punches a 20-byte `ZTP1` probe
        // from its completely random live translated port `agent_real_addr` to `ctrl_cone_addr`!
        let agent_punch_sock = agent_ep.punch_socket().clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(45)).await;
            agent_punch_sock
                .send_ztp_probe(ctrl_cone_addr)
                .await
                .expect("send ZTP1 probe from random translated Symmetric NAT port");
        });

        let session = ctrl_ep
            .connect_ticket(&stale_ticket, "cone-controller", Duration::from_millis(1800))
            .await
            .expect("Controller dynamically locks onto incoming ZTP1 random Symmetric NAT port and completes QUIC mTLS!");

        assert_eq!(session.remote_addr(), agent_real_addr);
        assert_eq!(session.device_name(), "symmetric-nat-agent");
        assert_eq!(
            session.winning_candidate().interface_name.as_deref(),
            Some("ztp-reflexive")
        );

        // Verify Agent ALSO received the automatic `ZTPA` punch-ack back from Controller!
        let agent_obs = agent_ep.punch_socket().observed_reflexive_peers_snapshot();
        assert!(
            agent_obs
                .iter()
                .any(|o| o.addr == ctrl_cone_addr && o.is_ack),
            "Controller PunchingUdpSocket must immediately reply ZTPA back to Agent's translated port: got {agent_obs:?}"
        );

        // Verify steady-state QUIC Bi-Stream RPC works cleanly over the dynamically locked connection
        let pong = session
            .rpc(RpcRequest::Ping {
                client_time_ms: 12345,
            })
            .await
            .expect("Ping RPC over ZTP-locked QUIC connection");
        assert!(matches!(
            pong,
            RpcResponse::Pong {
                client_time_ms: 12345,
                ..
            }
        ));

        session.close("test_done");
        srv_task.abort();
        probe_ep.shutdown_port_mapping().await;
    }

    #[tokio::test]
    async fn split_tunnel_stun_self_hairpin_filter_and_ztpa_birthday_collision_quic_lock_on() {
        use zerotwo_proto::{
            CandidateAddr, CandidateKind, ConnectionTicket, RpcRequest, RpcResponse, now_unix_ms,
            read_frame, write_frame,
        };

        // 1. Split-tunnel Multi-STUN resilience:
        //    - STUN 1 (domestic, 0ms) returns `203.0.113.55:44010`
        //    - STUN 2 (proxy outlier, 5ms) returns `198.51.100.250:59999`
        //    - STUN 3 (domestic, 55ms — past the 25ms drain!) returns `203.0.113.55:44018`
        //    `probe_stun_servers` MUST wait for 2 matching-IP observations (`203.0.113.55`) rather
        //    than exiting prematurely on the 1-vs-1 split, recovering BOTH majority IP and stride `+8`!
        let stun_dom1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_proxy = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_dom2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let d1_str = stun_dom1.local_addr().unwrap().to_string();
        let px_str = stun_proxy.local_addr().unwrap().to_string();
        let d2_str = stun_dom2.local_addr().unwrap().to_string();

        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((_, peer)) = stun_dom1.recv_from(&mut buf).await {
                let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                let _ = stun_dom1
                    .send_to(
                        &encode_binding_response(tx_id, "203.0.113.55:44010".parse().unwrap()),
                        peer,
                    )
                    .await;
            }
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((_, peer)) = stun_proxy.recv_from(&mut buf).await {
                tokio::time::sleep(Duration::from_millis(5)).await;
                let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                let _ = stun_proxy
                    .send_to(
                        &encode_binding_response(tx_id, "198.51.100.250:59999".parse().unwrap()),
                        peer,
                    )
                    .await;
            }
        });
        tokio::spawn(async move {
            let mut buf = [0u8; 256];
            if let Ok((_, peer)) = stun_dom2.recv_from(&mut buf).await {
                tokio::time::sleep(Duration::from_millis(55)).await;
                let tx_id: [u8; 12] = buf[8..20].try_into().unwrap();
                let _ = stun_dom2
                    .send_to(
                        &encode_binding_response(tx_id, "203.0.113.55:44018".parse().unwrap()),
                        peer,
                    )
                    .await;
            }
        });

        let ep = ZeroTwoEndpoint::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            NodeIdentity::generate().unwrap(),
        )
        .unwrap();
        let rep = ep
            .punch_socket()
            .probe_stun_servers(
                &[d1_str.as_str(), px_str.as_str(), d2_str.as_str()],
                Duration::from_millis(600),
            )
            .await;
        assert!(rep.symmetric_nat_hint);
        assert_eq!(rep.port_delta, Some(8));
        assert_eq!(
            rep.primary_addr,
            Some("203.0.113.55:44018".parse().unwrap())
        );

        // 2. Birthday-Attack bias center prefers STUN outbound allocation port (`:51200`) over static
        //    UPnP port (`:19020`) on the same public IPv4, and successive calls sample distinct sets!
        let mixed_cands = vec![
            CandidateAddr {
                addr: "203.0.113.55:19020".parse().unwrap(),
                kind: CandidateKind::StunReflexive {
                    symmetric_nat_hint: false,
                },
                interface_name: Some("upnp-igd2".into()),
            },
            CandidateAddr {
                addr: "203.0.113.55:51200".parse().unwrap(),
                kind: CandidateKind::StunReflexive {
                    symmetric_nat_hint: true,
                },
                interface_name: Some("stun:delta=4".into()),
            },
        ];
        let spray_r1 = build_birthday_spray_targets(&mixed_cands, true, DEFAULT_BIRTHDAY_SPRAY_PORTS);
        let spray_r2 = build_birthday_spray_targets(&mixed_cands, true, DEFAULT_BIRTHDAY_SPRAY_PORTS);
        assert_ne!(spray_r1, spray_r2, "successive spray rounds must probe fresh random ports");
        let around_stun_base = spray_r1
            .iter()
            .filter(|a| (50_688..=52_224).contains(&a.port()))
            .count();
        assert!(
            around_stun_base >= 70,
            "45% bias quota must center around STUN port 51200 rather than UPnP port 19020 (got {around_stun_base})"
        );

        // 3. Self-hairpinned `ZTP1` probe (`sender_tag == my_tag`) must be ignored without self-record!
        let self_addr = ep.local_addr().unwrap();
        ep.punch_socket().send_ztp_probe(self_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            ep.punch_socket().observed_reflexive_peers_snapshot().is_empty(),
            "self-hairpinned ZTP1 probes must never be recorded as remote reflexive peers"
        );

        // 4. Birthday-Collision `ZTPA`-only lock-on: when Server punched first (dropped by Client's NAT)
        //    and Client's second punch hits Server's open pinhole, Server replies `ZTPA` (`ZTP_ACK_MAGIC`)
        //    from its random Symmetric port -> Client wakes on `ZTPA` and completes 1-RTT QUIC mTLS!
        let srv_id = NodeIdentity::generate().unwrap();
        let srv_fp = srv_id.fingerprint_hex.clone();
        let srv_ep = ZeroTwoEndpoint::bind_addr("127.0.0.1:0".parse().unwrap(), srv_id).unwrap();
        let srv_real_addr = srv_ep.local_addr().unwrap();

        let srv_ep_clone = srv_ep.clone();
        let srv_task = tokio::spawn(async move {
            let incoming = srv_ep_clone.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                let Ok(req) = read_frame::<_, RpcRequest>(&mut recv).await else {
                    break;
                };
                if let RpcRequest::Authenticate { .. } = req {
                    let resp = RpcResponse::AuthOk {
                        system: zerotwo_proto::SystemInfo {
                            hostname: "birthday-ztpa-agent".into(),
                            os: "macos".into(),
                            arch: "aarch64".into(),
                            monitors: vec![],
                            virtual_ips: vec![],
                            permission: zerotwo_proto::PermissionLevel::FullAccess,
                            kill_switch_tripped: false,
                            kill_switch_reason: None,
                            screen_recording_granted: true,
                            accessibility_granted: true,
                        },
                    };
                    write_frame(&mut send, &resp).await.unwrap();
                    send.finish().unwrap();
                }
            }
        });

        let stale_port = if srv_real_addr.port() < 30_000 { 60_222 } else { 12_222 };
        let ticket = ConnectionTicket {
            version: 1,
            device_name: "birthday-ztpa-agent".into(),
            cert_fingerprint: Some(srv_fp),
            pairing_token: "ztpa-tok".into(),
            x25519_pubkey: None,
            rendezvous_room: None,
            candidates: vec![CandidateAddr {
                addr: SocketAddr::from(([127, 0, 0, 1], stale_port)),
                kind: CandidateKind::StunReflexive {
                    symmetric_nat_hint: true,
                },
                interface_name: None,
            }],
            issued_at_unix_ms: now_unix_ms(),
        };

        let srv_sock = srv_ep.punch_socket().clone();
        let srv_tag = srv_sock.endpoint_tag();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let ztpa = encode_ztp_packet(ZTP_ACK_MAGIC, srv_tag, [7u8; 8]);
            srv_sock.send_oob(&ztpa, self_addr).await.unwrap();
        });

        let sess = ep
            .connect_ticket(&ticket, "ztpa-client", Duration::from_millis(1800))
            .await
            .expect("ZTPA punch-ack from Birthday-Attack collision dynamically locks QUIC mTLS!");
        assert_eq!(sess.remote_addr(), srv_real_addr);
        assert_eq!(sess.device_name(), "birthday-ztpa-agent");

        sess.close("done");
        srv_task.abort();
    }
}
