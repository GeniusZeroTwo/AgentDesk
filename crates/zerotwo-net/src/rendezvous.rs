#![allow(deprecated)]
//! Serverless end-to-end encrypted rendezvous signaling (X25519 ECDH + ChaCha20-Poly1305)
//! over public TLS MQTT brokers or in-memory test brokers for simultaneous UDP hole punching.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use parking_lot::Mutex;
use rumqttc::{
    AsyncClient, ConnectionError, Event, MqttOptions, Packet, QoS, TlsConfiguration, Transport,
};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc, watch};
use tokio::task::JoinHandle;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zerotwo_proto::{EncryptedRendezvousEnvelope, RendezvousMessage};

/// Verified domestic Mainland China direct BGP MQTT broker (`112.126.127.240`, zero AliDNS/DNSPod
/// DNS poisoning, zero IPv6 `AAAA` blackhole, ~68ms QoS 1 RTT).
/// All rendezvous signaling messages are end-to-end encrypted with X25519 ECDH + ChaCha20-Poly1305 AEAD.
pub const CN_PUBLIC_MQTT_BROKER: &str = "mqtt.yyzlab.com.cn:1883";
/// Verified unpoisoned global TLS MQTT broker (zero AliDNS/DNSPod poisoning, zero IPv6 `AAAA` record),
/// serving both as the `"global"` preset and as automatic dual-active standby for `"cn"`.
pub const GLOBAL_PUBLIC_MQTT_BROKER: &str = "broker.emqx.io:8883";
/// Legacy v0.5.8–v0.7.2 broker hostname that suffered Mainland DNS poisoning (`face:b00c` / `31.13.x.x`);
/// automatically migrated to `CN_PUBLIC_MQTT_BROKER`.
pub const LEGACY_POISONED_CN_MQTT_BROKER_HOST: &str = "broker-cn.emqx.io";
pub const DEFAULT_PUBLIC_MQTT_BROKER: &str = CN_PUBLIC_MQTT_BROKER;
const RENDEZVOUS_AAD: &[u8] = b"zerotwo-rendezvous-v1";

/// Derive a deterministic 16-hex-char (64-bit) opaque topic namespace tag from an optional
/// user/team Mesh Namespace Key.
///
/// Returns `None` when `mesh_key.trim()` is empty so fresh zero-config installs remain 100%
/// interoperable and backward-compatible with existing topic layouts, while non-empty keys isolate
/// serverless X25519 P2P rendezvous signaling rooms without ever exposing the plaintext passphrase
/// on public MQTT brokers.
pub fn derive_mesh_namespace_id(mesh_key: &str) -> Option<String> {
    let trimmed = mesh_key.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"apusdesk-mesh-ns-v1:");
    hasher.update(trimmed.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Some(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMqttBroker {
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub credentials: Option<(String, String)>,
}

/// Parse a broker endpoint string (`host:port`, `[ipv6]:port`, `mqtts://host:8883`,
/// `tcp://1.2.3.4:1883`, or `user:pass@host:port`).
pub fn parse_mqtt_broker_endpoint(
    raw: &str,
    prefer_tls_when_unspecified: bool,
) -> Result<ParsedMqttBroker> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("MQTT broker address cannot be empty"));
    }

    let (explicit_tls, rest) = if let Some(r) = trimmed
        .strip_prefix("mqtts://")
        .or_else(|| trimmed.strip_prefix("tls://"))
        .or_else(|| trimmed.strip_prefix("ssl://"))
    {
        (Some(true), r)
    } else if let Some(r) = trimmed
        .strip_prefix("mqtt://")
        .or_else(|| trimmed.strip_prefix("tcp://"))
    {
        (Some(false), r)
    } else {
        (None, trimmed)
    };

    let rest = rest.trim_end_matches('/');
    let (credentials, authority) = if let Some((userinfo, hostport)) = rest.rsplit_once('@') {
        let (u, p) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        if u.is_empty() {
            (None, hostport)
        } else {
            (Some((u.to_string(), p.to_string())), hostport)
        }
    } else {
        (None, rest)
    };

    let default_port = match explicit_tls {
        Some(true) => 8883,
        Some(false) => 1883,
        None => {
            if prefer_tls_when_unspecified {
                8883
            } else {
                1883
            }
        }
    };

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (v6_host, tail) = bracketed
            .split_once(']')
            .ok_or_else(|| anyhow!("unclosed IPv6 bracket in broker address '{raw}'"))?;
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            p_str.parse::<u16>().context("invalid MQTT port")?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(anyhow!("invalid broker authority '{authority}'"));
        };
        (v6_host.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            // Bare IPv6 address without port
            (authority.to_string(), default_port)
        } else {
            let port = p_str.parse::<u16>().context("invalid MQTT port")?;
            (h.trim().to_string(), port)
        }
    } else {
        (authority.trim().to_string(), default_port)
    };

    if host.is_empty() {
        return Err(anyhow!("MQTT broker hostname cannot be empty"));
    }
    if port == 0 {
        return Err(anyhow!("MQTT broker port cannot be 0"));
    }

    let is_ip_literal = host.parse::<std::net::IpAddr>().is_ok();
    let use_tls = match explicit_tls {
        Some(tls) => tls,
        None if port == 8883 => true,
        None if port == 1883 => false,
        None if is_ip_literal => false,
        None => prefer_tls_when_unspecified,
    };

    Ok(ParsedMqttBroker {
        host,
        port,
        use_tls,
        credentials,
    })
}

/// Normalize a broker endpoint string and automatically migrate any legacy GFW-poisoned
/// `broker-cn.emqx.io` address to the clean domestic direct broker `CN_PUBLIC_MQTT_BROKER`.
pub fn sanitize_mqtt_broker_endpoint(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DEFAULT_PUBLIC_MQTT_BROKER.to_string();
    }
    if let Ok(parsed) = parse_mqtt_broker_endpoint(trimmed, true)
        && parsed
            .host
            .eq_ignore_ascii_case(LEGACY_POISONED_CN_MQTT_BROKER_HOST)
    {
        return CN_PUBLIC_MQTT_BROKER.to_string();
    }
    trimmed.to_string()
}

/// Strip optional `user:pass@` credentials from a broker endpoint before embedding it into a
/// shareable `ad1_...` `ConnectionTicket`, preserving scheme/TLS semantics and `host:port`.
pub fn strip_mqtt_broker_credentials(raw: &str) -> Option<String> {
    let clean = sanitize_mqtt_broker_endpoint(raw);
    let parsed = parse_mqtt_broker_endpoint(&clean, true).ok()?;
    let host_fmt = if parsed.host.contains(':') {
        format!("[{}]", parsed.host)
    } else {
        parsed.host
    };
    let rendered = match (parsed.use_tls, parsed.port) {
        (true, 8883) | (false, 1883) => format!("{host_fmt}:{}", parsed.port),
        (true, p) => format!("mqtts://{host_fmt}:{p}"),
        (false, p) => format!("tcp://{host_fmt}:{p}"),
    };
    Some(rendered)
}

/// Return the paired independent public standby broker when `primary` is one of the built-in
/// public signaling presets (`CN_PUBLIC_MQTT_BROKER` <-> `GLOBAL_PUBLIC_MQTT_BROKER`).
///
/// Returns `None` for custom private corporate MQTT servers so private deployments never connect
/// to public brokers.
pub fn standby_public_mqtt_broker(primary: &str) -> Option<&'static str> {
    let clean = sanitize_mqtt_broker_endpoint(primary);
    let parsed = parse_mqtt_broker_endpoint(&clean, true).ok()?;
    if parsed.credentials.is_some() {
        return None;
    }
    if parsed.host.eq_ignore_ascii_case("mqtt.yyzlab.com.cn") && parsed.port == 1883 {
        Some(GLOBAL_PUBLIC_MQTT_BROKER)
    } else if parsed.host.eq_ignore_ascii_case("broker.emqx.io") && parsed.port == 8883 {
        Some(CN_PUBLIC_MQTT_BROKER)
    } else {
        None
    }
}

fn derive_aead_key(
    shared_secret: &[u8; 32],
    sender_pub: &[u8; 32],
    recipient_pub: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"zerotwo-x25519-kdf-v1:");
    hasher.update(shared_secret);
    hasher.update(sender_pub);
    hasher.update(recipient_pub);
    hasher.finalize().into()
}

/// Encrypt a `RendezvousMessage` for `recipient_x25519_pubkey` using an ephemeral X25519 keypair.
pub fn encrypt_rendezvous_message(
    recipient_x25519_pubkey: &[u8; 32],
    msg: &RendezvousMessage,
) -> Result<EncryptedRendezvousEnvelope> {
    let eph_secret_bytes: [u8; 32] = rand::random();
    let eph_secret = X25519StaticSecret::from(eph_secret_bytes);
    let eph_pub = X25519PublicKey::from(&eph_secret);
    let recipient_pub = X25519PublicKey::from(*recipient_x25519_pubkey);

    let shared = eph_secret.diffie_hellman(&recipient_pub);
    let aead_key = derive_aead_key(
        shared.as_bytes(),
        &eph_pub.to_bytes(),
        recipient_x25519_pubkey,
    );
    let cipher = ChaCha20Poly1305::new((&aead_key).into());

    let nonce_bytes: [u8; 12] = rand::random();
    let plaintext = serde_json::to_vec(msg)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: RENDEZVOUS_AAD,
            },
        )
        .map_err(|_| anyhow!("ChaCha20Poly1305 encryption failed"))?;

    Ok(EncryptedRendezvousEnvelope {
        version: 1,
        sender_ephemeral_pubkey: eph_pub.to_bytes(),
        nonce: nonce_bytes,
        ciphertext,
    })
}

/// Decrypt an `EncryptedRendezvousEnvelope` addressed to `recipient_x25519_secret`.
pub fn decrypt_rendezvous_message(
    recipient_x25519_secret: &[u8; 32],
    envelope: &EncryptedRendezvousEnvelope,
) -> Result<RendezvousMessage> {
    if envelope.version != 1 {
        return Err(anyhow!(
            "unsupported rendezvous envelope version {}",
            envelope.version
        ));
    }
    let secret = X25519StaticSecret::from(*recipient_x25519_secret);
    let recipient_pub = X25519PublicKey::from(&secret).to_bytes();
    let sender_pub = X25519PublicKey::from(envelope.sender_ephemeral_pubkey);

    let shared = secret.diffie_hellman(&sender_pub);
    let aead_key = derive_aead_key(
        shared.as_bytes(),
        &envelope.sender_ephemeral_pubkey,
        &recipient_pub,
    );
    let cipher = ChaCha20Poly1305::new((&aead_key).into());

    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&envelope.nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad: RENDEZVOUS_AAD,
            },
        )
        .map_err(|_| {
            anyhow!("rendezvous AEAD decryption failed (wrong key or tampered ciphertext)")
        })?;

    let msg: RendezvousMessage =
        serde_json::from_slice(&plaintext).context("invalid decrypted rendezvous JSON")?;
    Ok(msg)
}

pub fn offer_topic(room: &str) -> String {
    offer_topic_with_namespace(room, None)
}

pub fn offer_topic_with_namespace(room: &str, namespace_id: Option<&str>) -> String {
    match namespace_id.filter(|s| !s.is_empty()) {
        Some(ns) => format!("zerotwo/rv/v1/ns/{ns}/{room}/offer"),
        None => format!("zerotwo/rv/v1/{room}/offer"),
    }
}

pub fn answer_topic(room: &str, session_nonce: &str) -> String {
    answer_topic_with_namespace(room, session_nonce, None)
}

pub fn answer_topic_with_namespace(
    room: &str,
    session_nonce: &str,
    namespace_id: Option<&str>,
) -> String {
    match namespace_id.filter(|s| !s.is_empty()) {
        Some(ns) => format!("zerotwo/rv/v1/ns/{ns}/{room}/answer/{session_nonce}"),
        None => format!("zerotwo/rv/v1/{room}/answer/{session_nonce}"),
    }
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstract pub/sub signaling transport so both public TLS MQTT brokers and deterministic
/// offline unit/integration tests execute the exact same encrypted NAT rendezvous state machine.
pub trait RendezvousTransport: Send + Sync + 'static {
    fn subscribe<'a>(&'a self, topic: &'a str) -> BoxFuture<'a, Result<mpsc::Receiver<Vec<u8>>>>;

    fn publish<'a>(&'a self, topic: &'a str, payload: Vec<u8>) -> BoxFuture<'a, Result<()>>;
}

/// Deterministic in-memory pub/sub broker for zero-flake offline P2P hole-punching tests.
#[derive(Clone, Default)]
pub struct InMemoryRendezvousBroker {
    topics: Arc<Mutex<HashMap<String, broadcast::Sender<Vec<u8>>>>>,
}

impl InMemoryRendezvousBroker {
    pub fn new() -> Self {
        Self::default()
    }

    fn sender_for(&self, topic: &str) -> broadcast::Sender<Vec<u8>> {
        let mut guard = self.topics.lock();
        guard
            .entry(topic.to_string())
            .or_insert_with(|| {
                let (tx, _) = broadcast::channel(64);
                tx
            })
            .clone()
    }
}

impl RendezvousTransport for InMemoryRendezvousBroker {
    fn subscribe<'a>(&'a self, topic: &'a str) -> BoxFuture<'a, Result<mpsc::Receiver<Vec<u8>>>> {
        let mut bcast_rx = self.sender_for(topic).subscribe();
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(32);
            tokio::spawn(async move {
                while let Ok(msg) = bcast_rx.recv().await {
                    if tx.send(msg).await.is_err() {
                        break;
                    }
                }
            });
            Ok(rx)
        })
    }

    fn publish<'a>(&'a self, topic: &'a str, payload: Vec<u8>) -> BoxFuture<'a, Result<()>> {
        let sender = self.sender_for(topic);
        Box::pin(async move {
            let _ = sender.send(payload);
            Ok(())
        })
    }
}

type SubscriberMap = Arc<Mutex<HashMap<String, Vec<mpsc::Sender<Vec<u8>>>>>>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum InitConnState {
    Connecting,
    Connected,
    Failed(String),
}

/// Public serverless MQTT-over-TLS signaling transport (`rumqttc` + `rustls` with native OS root CAs).
pub struct MqttRendezvousTransport {
    client: AsyncClient,
    subscribers: SubscriberMap,
    suback_rx: watch::Receiver<u64>,
    eventloop_task: JoinHandle<()>,
}

impl Drop for MqttRendezvousTransport {
    fn drop(&mut self) {
        let _ = self.client.try_disconnect();
        self.eventloop_task.abort();
    }
}

impl MqttRendezvousTransport {
    /// Connect to an MQTT broker (`host:port`) for long-lived auto-reconnecting host listening.
    /// Uses TLS automatically on port 8883 or when `use_tls` is true.
    pub async fn connect(broker_host_port: &str, use_tls: bool) -> Result<Arc<Self>> {
        Self::connect_inner(broker_host_port, use_tls, Duration::from_secs(4), false).await
    }

    /// Connect to an MQTT broker (`host:port`) for one-shot P2P signaling handshakes,
    /// failing fast if initial `ConnAck` is not achieved within `timeout` (or after consecutive
    /// initial connect errors such as `Connection refused`) so callers never stall on dead brokers.
    pub async fn connect_strict(
        broker_host_port: &str,
        use_tls: bool,
        timeout: Duration,
    ) -> Result<Arc<Self>> {
        Self::connect_inner(broker_host_port, use_tls, timeout, true).await
    }

    async fn connect_inner(
        broker_host_port: &str,
        use_tls: bool,
        connack_timeout: Duration,
        strict_connack: bool,
    ) -> Result<Arc<Self>> {
        let clean_broker = sanitize_mqtt_broker_endpoint(broker_host_port);
        let parsed = parse_mqtt_broker_endpoint(&clean_broker, use_tls)?;
        let rand_id: u64 = rand::random();
        let client_id = format!("zt2-{rand_id:016x}");

        let mut opts = MqttOptions::new(client_id, &parsed.host, parsed.port);
        opts.set_keep_alive(Duration::from_secs(15));
        opts.set_max_packet_size(64 * 1024, 64 * 1024);
        if let Some((user, pass)) = parsed.credentials {
            opts.set_credentials(user, pass);
        }

        if parsed.use_tls {
            opts.set_transport(Transport::Tls(TlsConfiguration::Rustls(
                build_system_ca_mqtt_tls()?,
            )));
        }

        let (client, mut eventloop) = AsyncClient::new(opts, 64);
        eventloop.network_options.set_tcp_nodelay(true);
        eventloop.network_options.set_connection_timeout(6);
        let subscribers: SubscriberMap = Arc::new(Mutex::new(HashMap::new()));
        let subs_clone = subscribers.clone();
        let client_resub = client.clone();
        let (init_tx, mut init_rx) = watch::channel(InitConnState::Connecting);
        let (suback_tx, suback_rx) = watch::channel(0u64);

        let eventloop_task = tokio::spawn(async move {
            let mut connected_once = false;
            let mut initial_failures = 0u32;
            let mut suback_seq = 0u64;
            loop {
                match eventloop.poll().await {
                    Ok(Event::Incoming(Packet::ConnAck(_))) => {
                        connected_once = true;
                        initial_failures = 0;
                        init_tx.send_if_modified(|state| {
                            if !matches!(state, InitConnState::Connected) {
                                *state = InitConnState::Connected;
                                true
                            } else {
                                false
                            }
                        });
                        // Re-subscribe all active topics automatically across clean-session reconnects!
                        let active_topics: Vec<String> = {
                            let mut map = subs_clone.lock();
                            map.retain(|_, list| {
                                list.retain(|s| !s.is_closed());
                                !list.is_empty()
                            });
                            map.keys().cloned().collect()
                        };
                        if !active_topics.is_empty() {
                            let c = client_resub.clone();
                            tokio::spawn(async move {
                                for topic in active_topics {
                                    let _ = c.subscribe(topic, QoS::AtLeastOnce).await;
                                }
                            });
                        }
                    }
                    Ok(Event::Incoming(Packet::SubAck(_))) => {
                        suback_seq = suback_seq.wrapping_add(1);
                        let _ = suback_tx.send(suback_seq);
                    }
                    Ok(Event::Incoming(Packet::Publish(pub_pkt))) => {
                        let payload = pub_pkt.payload.to_vec();
                        let senders = {
                            let mut map = subs_clone.lock();
                            if let Some(list) = map.get_mut(&pub_pkt.topic) {
                                list.retain(|s| !s.is_closed());
                                list.clone()
                            } else {
                                Vec::new()
                            }
                        };
                        for tx in senders {
                            let _ = tx.send(payload.clone()).await;
                        }
                    }
                    Ok(_) => {}
                    Err(ConnectionError::RequestsDone) => {
                        break;
                    }
                    Err(e) => {
                        tracing::debug!("MQTT rendezvous eventloop transient error: {e}");
                        if !connected_once {
                            initial_failures = initial_failures.saturating_add(1);
                            let is_hard_refusal = matches!(
                                &e,
                                ConnectionError::Io(io_err)
                                    if io_err.kind() == std::io::ErrorKind::ConnectionRefused
                            );
                            if strict_connack && (is_hard_refusal || initial_failures >= 2) {
                                let _ = init_tx.send(InitConnState::Failed(e.to_string()));
                                break;
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        });

        // Construct `transport` BEFORE awaiting `ConnAck` so cancelling/dropping this future
        // (e.g. when a parallel LAN direct dial wins in 5ms) immediately aborts `eventloop_task`
        // via `Drop` with zero background task leaks!
        let transport = Arc::new(Self {
            client,
            subscribers,
            suback_rx,
            eventloop_task,
        });

        if strict_connack {
            match tokio::time::timeout(
                connack_timeout,
                init_rx.wait_for(|s| !matches!(s, InitConnState::Connecting)),
            )
            .await
            {
                Ok(Ok(state)) => match &*state {
                    InitConnState::Connected => Ok(transport),
                    InitConnState::Failed(detail) => Err(anyhow!(
                        "MQTT 信令服务器 ({broker_host_port}) 不可达: {detail}"
                    )),
                    InitConnState::Connecting => {
                        Err(anyhow!("MQTT 信令服务器 ({broker_host_port}) 连接超时"))
                    }
                },
                Ok(Err(_)) => Err(anyhow!(
                    "MQTT 信令服务器 ({broker_host_port}) 不可达: eventloop closed"
                )),
                Err(_) => Err(anyhow!("MQTT 信令服务器 ({broker_host_port}) 连接超时")),
            }
        } else {
            let _ = tokio::time::timeout(
                connack_timeout,
                init_rx.wait_for(|s| matches!(s, InitConnState::Connected)),
            )
            .await;
            Ok(transport)
        }
    }
}

/// Process-wide cached TLS 1.3/1.2 `rustls::ClientConfig` backed by OS native root CAs.
///
/// Avoids repeated ~100-250ms macOS Security.framework / Windows CertStore keychain scans on
/// every Virtual IPv4 or Rendezvous dial and shares `rustls`'s in-memory TLS session ticket cache
/// for 1-RTT TLS resumption across reconnects.
pub(crate) fn build_system_ca_mqtt_tls() -> Result<Arc<quinn::rustls::ClientConfig>> {
    static CACHED_TLS: std::sync::OnceLock<Arc<quinn::rustls::ClientConfig>> =
        std::sync::OnceLock::new();
    if let Some(existing) = CACHED_TLS.get() {
        return Ok(existing.clone());
    }

    let provider = Arc::new(quinn::rustls::crypto::ring::default_provider());
    let mut root_store = quinn::rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = root_store.add(cert);
    }
    if root_store.is_empty() {
        return Err(anyhow!(
            "failed loading platform native TLS root certificates ({:?})",
            native.errors
        ));
    }

    let cfg = Arc::new(
        quinn::rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[
                &quinn::rustls::version::TLS13,
                &quinn::rustls::version::TLS12,
            ])?
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );
    let _ = CACHED_TLS.set(cfg.clone());
    Ok(cfg)
}

impl RendezvousTransport for MqttRendezvousTransport {
    fn subscribe<'a>(&'a self, topic: &'a str) -> BoxFuture<'a, Result<mpsc::Receiver<Vec<u8>>>> {
        Box::pin(async move {
            let (tx, rx) = mpsc::channel(32);
            self.subscribers
                .lock()
                .entry(topic.to_string())
                .or_default()
                .push(tx);
            let mut suback_rx = self.suback_rx.clone();
            let before_seq = *suback_rx.borrow_and_update();
            self.client
                .subscribe(topic, QoS::AtLeastOnce)
                .await
                .context("MQTT subscribe failed")?;
            // Wait for broker SubAck (bounded) via a watch counter so fast SubAck replies
            // arriving during `client.subscribe().await` can never suffer a lost wakeup.
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                suback_rx.wait_for(|&seq| seq != before_seq),
            )
            .await;
            Ok(rx)
        })
    }

    fn publish<'a>(&'a self, topic: &'a str, payload: Vec<u8>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.client
                .publish(topic, QoS::AtLeastOnce, false, payload)
                .await
                .context("MQTT publish failed")?;
            Ok(())
        })
    }
}

/// Live-benchmark an MQTT broker (`host:port`), verifying TCP/TLS handshake, `ConnAck`, `SubAck`,
/// and actual QoS 0 binary packet pub/sub round-trip latency in milliseconds.
pub async fn probe_mqtt_broker_rtt_ms(broker_host_port: &str, timeout: Duration) -> Result<u64> {
    let clean_broker = sanitize_mqtt_broker_endpoint(broker_host_port);
    let parsed = parse_mqtt_broker_endpoint(&clean_broker, true)?;
    let rand_id: u64 = rand::random();
    let client_id = format!("ztp-{rand_id:016x}");
    let probe_topic = format!("zerotwo/probe/v1/{rand_id:016x}");

    let mut opts = MqttOptions::new(client_id, &parsed.host, parsed.port);
    opts.set_keep_alive(Duration::from_secs(15));
    opts.set_max_packet_size(256 * 1024, 256 * 1024);
    if let Some((user, pass)) = parsed.credentials {
        opts.set_credentials(user, pass);
    }
    if parsed.use_tls {
        opts.set_transport(Transport::Tls(TlsConfiguration::Rustls(
            build_system_ca_mqtt_tls()?,
        )));
    }

    let (client, mut eventloop) = AsyncClient::new(opts, 8);
    eventloop.network_options.set_tcp_nodelay(true);
    let (suback_tx, mut suback_rx) = tokio::sync::watch::channel(false);
    let (echo_tx, mut echo_rx) = mpsc::channel::<Vec<u8>>(4);
    let client_sub = client.clone();
    let sub_topic = probe_topic.clone();

    let loop_task = tokio::spawn(async move {
        loop {
            match eventloop.poll().await {
                Ok(Event::Incoming(Packet::ConnAck(_))) => {
                    let c = client_sub.clone();
                    let t = sub_topic.clone();
                    tokio::spawn(async move {
                        let _ = c.subscribe(t, QoS::AtMostOnce).await;
                    });
                }
                Ok(Event::Incoming(Packet::SubAck(_))) => {
                    let _ = suback_tx.send(true);
                }
                Ok(Event::Incoming(Packet::Publish(pkt))) => {
                    let _ = echo_tx.try_send(pkt.payload.to_vec());
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    });

    let probe_res = tokio::time::timeout(timeout, async {
        suback_rx
            .wait_for(|&ok| ok)
            .await
            .map_err(|_| anyhow!("broker connection closed before SubAck"))?;

        // Measure 2 QoS 0 binary pub/sub round trips and report the steady-state minimum RTT.
        let mut best_ms: Option<u64> = None;
        for seq in 0u8..2 {
            let mut payload = Vec::with_capacity(64);
            payload.extend_from_slice(b"ZTV1PROBE");
            payload.push(seq);
            payload.extend_from_slice(&rand_id.to_be_bytes());
            let t0 = tokio::time::Instant::now();
            client
                .publish(&probe_topic, QoS::AtMostOnce, false, payload.clone())
                .await
                .context("MQTT probe publish failed")?;
            while let Some(got) = echo_rx.recv().await {
                if got == payload {
                    let ms = (t0.elapsed().as_millis() as u64).max(1);
                    best_ms = Some(best_ms.map_or(ms, |prev| prev.min(ms)));
                    break;
                }
            }
        }
        best_ms.ok_or_else(|| anyhow!("did not receive QoS 0 echo from broker"))
    })
    .await;

    let _ = client.try_disconnect();
    loop_task.abort();

    match probe_res {
        Ok(inner) => inner,
        Err(_) => Err(anyhow!(
            "MQTT broker {} timed out after {}ms",
            broker_host_port,
            timeout.as_millis()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zerotwo_proto::{CandidateAddr, CandidateKind};

    #[test]
    fn x25519_chacha20poly1305_rendezvous_roundtrip_and_tamper_rejection() {
        let agent_secret_bytes: [u8; 32] = [42u8; 32];
        let agent_secret = X25519StaticSecret::from(agent_secret_bytes);
        let agent_pub = X25519PublicKey::from(&agent_secret).to_bytes();

        let offer = RendezvousMessage::DialOffer {
            session_nonce: "nonce123".into(),
            controller_ephemeral_pubkey: [11u8; 32],
            controller_candidates: vec![CandidateAddr {
                addr: "198.51.100.8:40123".parse().unwrap(),
                kind: CandidateKind::StunReflexive {
                    symmetric_nat_hint: false,
                },
                interface_name: None,
            }],
        };

        let mut env = encrypt_rendezvous_message(&agent_pub, &offer).unwrap();
        let decrypted = decrypt_rendezvous_message(&agent_secret_bytes, &env).unwrap();
        match decrypted {
            RendezvousMessage::DialOffer {
                session_nonce,
                controller_candidates,
                ..
            } => {
                assert_eq!(session_nonce, "nonce123");
                assert_eq!(controller_candidates.len(), 1);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Wrong secret key must fail AEAD authentication
        let wrong_secret = [99u8; 32];
        assert!(decrypt_rendezvous_message(&wrong_secret, &env).is_err());

        // Bit-flip tamper in ciphertext must fail AEAD authentication
        env.ciphertext[0] ^= 0x01;
        assert!(decrypt_rendezvous_message(&agent_secret_bytes, &env).is_err());
    }

    #[test]
    fn mesh_namespace_derivation_and_broker_parser_handle_backward_compat_and_custom_servers() {
        // Empty or whitespace mesh key -> None -> 100% backward-compatible v1 topics
        assert_eq!(derive_mesh_namespace_id(""), None);
        assert_eq!(derive_mesh_namespace_id("   "), None);
        assert_eq!(
            offer_topic_with_namespace("room123", None),
            "zerotwo/rv/v1/room123/offer"
        );
        assert_eq!(
            answer_topic_with_namespace("room123", "nonce9", None),
            "zerotwo/rv/v1/room123/answer/nonce9"
        );

        // Non-empty mesh key -> deterministic 16-hex-char SHA-256 namespace without leaking secret
        let ns_a = derive_mesh_namespace_id("team-alpha-2026").unwrap();
        let ns_a_trimmed = derive_mesh_namespace_id("  team-alpha-2026  ").unwrap();
        let ns_b = derive_mesh_namespace_id("team-beta-2026").unwrap();
        assert_eq!(ns_a.len(), 16);
        assert_eq!(ns_a, ns_a_trimmed);
        assert_ne!(ns_a, ns_b);
        assert!(!ns_a.contains("alpha"));
        assert_eq!(
            offer_topic_with_namespace("room123", Some(&ns_a)),
            format!("zerotwo/rv/v1/ns/{ns_a}/room123/offer")
        );

        // Broker endpoint parser: public TLS 8883, self-hosted plain TCP 1883, IPv6, and auth credentials
        let cn = parse_mqtt_broker_endpoint(DEFAULT_PUBLIC_MQTT_BROKER, true).unwrap();
        assert_eq!(cn.host, "mqtt.yyzlab.com.cn");
        assert_eq!(cn.port, 1883);
        assert!(!cn.use_tls);
        assert!(cn.credentials.is_none());

        assert_eq!(
            sanitize_mqtt_broker_endpoint("broker-cn.emqx.io:8883"),
            CN_PUBLIC_MQTT_BROKER
        );
        assert_eq!(
            standby_public_mqtt_broker(CN_PUBLIC_MQTT_BROKER),
            Some(GLOBAL_PUBLIC_MQTT_BROKER)
        );
        assert_eq!(
            standby_public_mqtt_broker(GLOBAL_PUBLIC_MQTT_BROKER),
            Some(CN_PUBLIC_MQTT_BROKER)
        );
        assert_eq!(standby_public_mqtt_broker("120.79.10.20:1883"), None);
        assert_eq!(
            strip_mqtt_broker_credentials("mqtts://apus:s3cr3t@mqtt.corp.cn:8883").as_deref(),
            Some("mqtt.corp.cn:8883")
        );
        assert_eq!(
            strip_mqtt_broker_credentials("mqtts://apus:s3cr3t@mqtt.corp.cn:8884").as_deref(),
            Some("mqtts://mqtt.corp.cn:8884")
        );

        let self_hosted_tcp = parse_mqtt_broker_endpoint("120.79.10.20:1883", true).unwrap();
        assert_eq!(self_hosted_tcp.host, "120.79.10.20");
        assert_eq!(self_hosted_tcp.port, 1883);
        assert!(!self_hosted_tcp.use_tls);

        let authed_tls =
            parse_mqtt_broker_endpoint("mqtts://apus:s3cr3t@mqtt.corp.cn:8883", false).unwrap();
        assert_eq!(authed_tls.host, "mqtt.corp.cn");
        assert_eq!(authed_tls.port, 8883);
        assert!(authed_tls.use_tls);
        assert_eq!(
            authed_tls.credentials,
            Some(("apus".into(), "s3cr3t".into()))
        );

        let v6 = parse_mqtt_broker_endpoint("[240e:3a1::1]:1883", true).unwrap();
        assert_eq!(v6.host, "240e:3a1::1");
        assert_eq!(v6.port, 1883);
        assert!(!v6.use_tls);
    }

    #[tokio::test]
    #[ignore = "live network benchmark against public TLS MQTT brokers"]
    async fn live_probe_public_mqtt_brokers_and_256kb_packet_cap() {
        for broker in [CN_PUBLIC_MQTT_BROKER, GLOBAL_PUBLIC_MQTT_BROKER] {
            let rtt_ms = probe_mqtt_broker_rtt_ms(broker, Duration::from_secs(8))
                .await
                .unwrap_or_else(|e| panic!("probe_mqtt_broker_rtt_ms({broker}) failed: {e}"));
            assert!(rtt_ms > 0 && rtt_ms < 5000);

            // Also verify OS native root CA (`build_system_ca_mqtt_tls()`) + QoS 0 large binary
            // payload (192 KiB inside the 256 KiB `set_max_packet_size` envelope) round-trip!
            let parsed = parse_mqtt_broker_endpoint(broker, true).unwrap();
            let rand_id: u64 = rand::random();
            let topic = format!("zerotwo/probe/v1/large/{rand_id:016x}");
            let mut opts = MqttOptions::new(
                format!("ztl-{rand_id:016x}"),
                &parsed.host,
                parsed.port,
            );
            opts.set_keep_alive(Duration::from_secs(15));
            opts.set_max_packet_size(256 * 1024, 256 * 1024);
            if parsed.use_tls {
                opts.set_transport(Transport::Tls(TlsConfiguration::Rustls(
                    build_system_ca_mqtt_tls().unwrap(),
                )));
            }
            let (client, mut eventloop) = AsyncClient::new(opts, 8);
            eventloop.network_options.set_tcp_nodelay(true);
            let (sub_tx, mut sub_rx) = tokio::sync::watch::channel(false);
            let (rx_tx, mut rx_rx) = mpsc::channel::<usize>(2);
            let c_sub = client.clone();
            let t_sub = topic.clone();
            let loop_handle = tokio::spawn(async move {
                while let Ok(ev) = eventloop.poll().await {
                    match ev {
                        Event::Incoming(Packet::ConnAck(_)) => {
                            let c = c_sub.clone();
                            let t = t_sub.clone();
                            tokio::spawn(async move {
                                let _ = c.subscribe(t, QoS::AtMostOnce).await;
                            });
                        }
                        Event::Incoming(Packet::SubAck(_)) => {
                            let _ = sub_tx.send(true);
                        }
                        Event::Incoming(Packet::Publish(pkt)) => {
                            let _ = rx_tx.try_send(pkt.payload.len());
                        }
                        _ => {}
                    }
                }
            });
            sub_rx.wait_for(|&ok| ok).await.unwrap();
            let big_payload = vec![0xA5u8; 192 * 1024];
            let t0 = tokio::time::Instant::now();
            client
                .publish(&topic, QoS::AtMostOnce, false, big_payload.clone())
                .await
                .unwrap();
            let got_len = tokio::time::timeout(Duration::from_secs(10), rx_rx.recv())
                .await
                .expect("large QoS 0 payload timed out")
                .expect("channel closed");
            let big_rtt_ms = t0.elapsed().as_millis();
            assert_eq!(got_len, big_payload.len());
            println!(
                "[live-broker-bench] {broker}: small_qos0_rtt={rtt_ms}ms, 192KiB_qos0_rtt={big_rtt_ms}ms"
            );
            let _ = client.try_disconnect();
            loop_handle.abort();
        }
    }

    #[tokio::test]
    async fn mqtt_connect_strict_and_subscribe_never_stall_on_fast_connack_suback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Minimal in-process MQTT 3.1.1 broker replying immediately to CONNECT & SUBSCRIBE.
        // Guards against `Notify::notified()` lost-wakeup regressions that previously stalled 3s!
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock_broker = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 512];
            // 1. Read CONNECT, reply CONNACK (0x20 0x02 0x00 0x00) immediately
            if stream.read(&mut buf).await.unwrap_or(0) == 0 {
                return;
            }
            let _ = stream.write_all(&[0x20, 0x02, 0x00, 0x00]).await;
            let _ = stream.flush().await;
            // 2. Read SUBSCRIBE packets and reply SUBACK immediately
            loop {
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                if (buf[0] & 0xF0) == 0x80 && n >= 4 {
                    // Extract packet id right after fixed header (remaining length < 128 in test)
                    let pid_hi = buf[2];
                    let pid_lo = buf[3];
                    let _ = stream.write_all(&[0x90, 0x03, pid_hi, pid_lo, 0x01]).await;
                    let _ = stream.flush().await;
                }
            }
        });

        let broker_url = format!("tcp://{addr}");
        let t0 = std::time::Instant::now();
        let mqtt = MqttRendezvousTransport::connect_strict(
            &broker_url,
            false,
            Duration::from_secs(3),
        )
        .await
        .expect("connect_strict against fast local MQTT broker must succeed");

        for i in 0..3 {
            let _rx = mqtt
                .subscribe(&format!("zerotwo/rv/v1/fast-test/answer/{i}"))
                .await
                .expect("subscribe must succeed");
        }
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_millis(800),
            "connect_strict + 3x subscribe must complete without 3s lost-wakeup stall, took {:?}",
            elapsed
        );

        drop(mqtt);
        mock_broker.abort();
    }
}
