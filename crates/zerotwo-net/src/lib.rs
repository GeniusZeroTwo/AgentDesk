//! `zerotwo-net`: Multiplexed UDP hole punching, Virtual Overlay IP discovery, RFC 5389 STUN,
//! X25519 serverless signaling, and `quinn` QUIC TLS 1.3 transport.

pub mod endpoint;
pub mod lan_discovery;
pub mod overlay;
pub mod punch_socket;
pub mod rendezvous;
pub mod stun;
pub mod tls;

pub use endpoint::{ZeroTwoClientSession, ZeroTwoEndpoint};
pub use lan_discovery::{
    LAN_DISCOVERY_MULTICAST_V4, LanAdvertiseConfig, LanDiscoveryResponder, discover_lan_peers,
};
pub use overlay::{classify_direct_addr, classify_interface_ip, discover_local_candidates};
pub use punch_socket::{PunchingUdpSocket, normalize_socket_addr};
pub use rendezvous::{
    DEFAULT_PUBLIC_MQTT_BROKER, InMemoryRendezvousBroker, MqttRendezvousTransport,
    RendezvousTransport,
};
pub use stun::{DEFAULT_PUBLIC_STUN_SERVERS, StunProbeReport};
pub use tls::{NodeIdentity, constant_time_eq_hex, sha256_hex};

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
}
