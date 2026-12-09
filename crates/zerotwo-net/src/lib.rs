//! `zerotwo-net`: Multiplexed UDP hole punching, Virtual Overlay IP discovery, RFC 5389 STUN,
//! X25519 serverless signaling, and `quinn` QUIC TLS 1.3 transport.

pub mod endpoint;
pub mod lan_discovery;
pub mod overlay;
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
pub use punch_socket::{
    PunchingUdpSocket, expand_punch_targets_with_port_prediction, normalize_socket_addr,
};
pub use rendezvous::{
    CN_PUBLIC_MQTT_BROKER, DEFAULT_PUBLIC_MQTT_BROKER, GLOBAL_PUBLIC_MQTT_BROKER,
    InMemoryRendezvousBroker, MqttRendezvousTransport, ParsedMqttBroker, RendezvousTransport,
    derive_mesh_namespace_id, parse_mqtt_broker_endpoint, probe_mqtt_broker_rtt_ms,
};
pub use stun::{DEFAULT_PUBLIC_STUN_SERVERS, StunProbeReport};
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
}
