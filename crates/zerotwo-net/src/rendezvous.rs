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
use tokio::sync::{Notify, broadcast, mpsc};
use tokio::task::JoinHandle;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zerotwo_proto::{EncryptedRendezvousEnvelope, RendezvousMessage};

pub const DEFAULT_PUBLIC_MQTT_BROKER: &str = "broker.emqx.io:8883";
const RENDEZVOUS_AAD: &[u8] = b"zerotwo-rendezvous-v1";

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
    format!("zerotwo/rv/v1/{room}/offer")
}

pub fn answer_topic(room: &str, session_nonce: &str) -> String {
    format!("zerotwo/rv/v1/{room}/answer/{session_nonce}")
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

/// Public serverless MQTT-over-TLS signaling transport (`rumqttc` + `rustls` with native OS root CAs).
pub struct MqttRendezvousTransport {
    client: AsyncClient,
    subscribers: SubscriberMap,
    suback_notify: Arc<Notify>,
    eventloop_task: JoinHandle<()>,
}

impl Drop for MqttRendezvousTransport {
    fn drop(&mut self) {
        let _ = self.client.try_disconnect();
        self.eventloop_task.abort();
    }
}

impl MqttRendezvousTransport {
    /// Connect to an MQTT broker (`host:port`). Uses TLS automatically on port 8883 or when `use_tls` is true.
    pub async fn connect(broker_host_port: &str, use_tls: bool) -> Result<Arc<Self>> {
        let (host, port_str) = broker_host_port
            .rsplit_once(':')
            .unwrap_or((broker_host_port, if use_tls { "8883" } else { "1883" }));
        let port: u16 = port_str.parse().context("invalid MQTT port")?;
        let rand_id: u64 = rand::random();
        let client_id = format!("zt2-{rand_id:016x}");

        let mut opts = MqttOptions::new(client_id, host, port);
        opts.set_keep_alive(Duration::from_secs(20));
        opts.set_max_packet_size(64 * 1024, 64 * 1024);

        if use_tls || port == 8883 {
            opts.set_transport(Transport::Tls(TlsConfiguration::Rustls(
                build_system_ca_mqtt_tls()?,
            )));
        }

        let (client, mut eventloop) = AsyncClient::new(opts, 64);
        let subscribers: SubscriberMap = Arc::new(Mutex::new(HashMap::new()));
        let subs_clone = subscribers.clone();
        let client_resub = client.clone();
        let connack_notify = Arc::new(Notify::new());
        let connack_clone = connack_notify.clone();
        let suback_notify = Arc::new(Notify::new());
        let suback_clone = suback_notify.clone();

        let conn_ready_fut = connack_notify.notified();
        let eventloop_task = tokio::spawn(async move {
            loop {
                match eventloop.poll().await {
                    Ok(Event::Incoming(Packet::ConnAck(_))) => {
                        connack_clone.notify_waiters();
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
                        suback_clone.notify_waiters();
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
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    }
                }
            }
        });

        // Wait briefly for initial TLS + MQTT ConnAck so subsequent subscribe/publish calls don't race.
        let _ = tokio::time::timeout(Duration::from_secs(4), conn_ready_fut).await;

        Ok(Arc::new(Self {
            client,
            subscribers,
            suback_notify,
            eventloop_task,
        }))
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
            let suback_fut = self.suback_notify.notified();
            self.client
                .subscribe(topic, QoS::AtLeastOnce)
                .await
                .context("MQTT subscribe failed")?;
            // Wait for broker SubAck (bounded) so rapid request/response signaling never misses early replies.
            let _ = tokio::time::timeout(Duration::from_secs(3), suback_fut).await;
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
}
