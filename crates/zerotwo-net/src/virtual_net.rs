//! Built-in Zero-Install Userspace Virtual IPv4 Overlay Switch (`100.126.0.0/16`).
//!
//! Automatically assigns every ZeroTwo device a permanent Virtual IPv4 (`100.126.x.y`) and routes
//! `quinn` mTLS 1.3 QUIC packets directly in userspace (`PunchingUdpSocket`) without requiring
//! `wintun.dll`, kernel TUN drivers, or Administrator / `sudo` privileges. Guarantees 100%
//! connectivity across double-Symmetric NATs and strict cloud desktop firewalls out of the box.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bytes::{Bytes, BytesMut};
use futures::task::AtomicWaker;
use parking_lot::Mutex;
use rumqttc::{
    AsyncClient, ConnectionError, Event, MqttOptions, Packet, QoS, TlsConfiguration, Transport,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::rendezvous::build_system_ca_mqtt_tls;

const VNET_WIRE_MAGIC: &[u8; 4] = b"ZTV1";
const VNET_HEADER_LEN: usize = 10; // 4B magic + 4B src IPv4 + 2B src port
const MAX_VIRTUAL_INBOUND_QUEUE: usize = 4096;

pub fn vnet_inbox_topic(addr: SocketAddr) -> String {
    format!("zerotwo/vnet/v1/{}/{}", addr.ip(), addr.port())
}

fn encode_vnet_frame(src: SocketAddr, quic_payload: &[u8]) -> Option<Bytes> {
    let IpAddr::V4(src_v4) = src.ip() else {
        return None;
    };
    let mut buf = BytesMut::with_capacity(VNET_HEADER_LEN + quic_payload.len());
    buf.extend_from_slice(VNET_WIRE_MAGIC);
    buf.extend_from_slice(&src_v4.octets());
    buf.extend_from_slice(&src.port().to_be_bytes());
    buf.extend_from_slice(quic_payload);
    Some(buf.freeze())
}

fn decode_vnet_frame(raw: &[u8]) -> Option<(SocketAddr, Bytes)> {
    if raw.len() <= VNET_HEADER_LEN || &raw[0..4] != VNET_WIRE_MAGIC {
        return None;
    }
    let src_ip = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
    let src_port = u16::from_be_bytes([raw[8], raw[9]]);
    let payload = Bytes::copy_from_slice(&raw[VNET_HEADER_LEN..]);
    Some((SocketAddr::new(IpAddr::V4(src_ip), src_port), payload))
}

/// Userspace virtual NIC receive/transmit queue attached to `PunchingUdpSocket`.
pub struct VirtualPortEndpoint {
    pub local_virtual_addr: SocketAddr,
    fabric: Arc<dyn VirtualSwitchFabric>,
    inbound_queue: Mutex<VecDeque<(SocketAddr, Bytes)>>,
    inbound_waker: AtomicWaker,
    socket_waker: Mutex<Option<Arc<AtomicWaker>>>,
}

impl VirtualPortEndpoint {
    pub fn new(local_virtual_addr: SocketAddr, fabric: Arc<dyn VirtualSwitchFabric>) -> Arc<Self> {
        Arc::new(Self {
            local_virtual_addr,
            fabric,
            inbound_queue: Mutex::new(VecDeque::with_capacity(128)),
            inbound_waker: AtomicWaker::new(),
            socket_waker: Mutex::new(None),
        })
    }

    pub fn bind_socket_waker(&self, waker: Arc<AtomicWaker>) {
        *self.socket_waker.lock() = Some(waker);
    }

    /// Non-blocking userspace transmit called directly from `quinn::AsyncUdpSocket::try_send`.
    pub fn send_virtual_packet(&self, dest: SocketAddr, quic_datagram: &[u8]) {
        if let Some(frame) = encode_vnet_frame(self.local_virtual_addr, quic_datagram) {
            self.fabric.send_frame(dest, frame);
        }
    }

    /// Deliver an inbound virtual packet and wake `quinn`'s `poll_recv` task immediately.
    pub fn push_inbound(&self, src: SocketAddr, quic_datagram: Bytes) {
        {
            let mut q = self.inbound_queue.lock();
            if q.len() >= MAX_VIRTUAL_INBOUND_QUEUE {
                q.pop_front();
            }
            q.push_back((src, quic_datagram));
        }
        self.inbound_waker.wake();
        if let Some(w) = self.socket_waker.lock().as_ref() {
            w.wake();
        }
    }

    pub fn register_waker(&self, waker: &std::task::Waker) {
        self.inbound_waker.register(waker);
    }

    pub fn pop_inbound(&self) -> Option<(SocketAddr, Bytes)> {
        self.inbound_queue.lock().pop_front()
    }

    pub fn is_network_relay(&self) -> bool {
        self.fabric.is_network_relay()
    }
}

/// Abstract virtual switch backplane supporting both real TLS internet brokers and offline unit tests.
pub trait VirtualSwitchFabric: Send + Sync + 'static {
    fn send_frame(&self, dest: SocketAddr, wire_frame: Bytes);
    fn is_network_relay(&self) -> bool {
        false
    }
}

/// Deterministic zero-latency in-memory virtual switch for unit & E2E tests.
#[derive(Clone, Default)]
pub struct InMemoryVirtualSwitch {
    ports: Arc<Mutex<HashMap<SocketAddr, std::sync::Weak<VirtualPortEndpoint>>>>,
}

impl InMemoryVirtualSwitch {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn bind_port(self: &Arc<Self>, local_virtual_addr: SocketAddr) -> Arc<VirtualPortEndpoint> {
        let port = VirtualPortEndpoint::new(local_virtual_addr, self.clone());
        self.ports
            .lock()
            .insert(local_virtual_addr, Arc::downgrade(&port));
        port
    }
}

impl VirtualSwitchFabric for InMemoryVirtualSwitch {
    fn send_frame(&self, dest: SocketAddr, wire_frame: Bytes) {
        let target = self.ports.lock().get(&dest).and_then(|w| w.upgrade());
        if let Some(ep) = target
            && let Some((src, payload)) = decode_vnet_frame(&wire_frame)
        {
            ep.push_inbound(src, payload);
        }
    }
}

/// Production TLS 1.3 Virtual IPv4 Switch Fabric forwarding opaque mTLS QUIC packets across NATs.
pub struct MqttVirtualSwitchFabric {
    client: AsyncClient,
    last_dest_topic: Mutex<Option<(SocketAddr, String)>>,
    eventloop_task: JoinHandle<()>,
}

impl Drop for MqttVirtualSwitchFabric {
    fn drop(&mut self) {
        let _ = self.client.try_disconnect();
        self.eventloop_task.abort();
    }
}

impl MqttVirtualSwitchFabric {
    /// Connect to the TLS virtual switch broker and bind `local_virtual_addr` (`100.126.x.y:port`),
    /// waiting until `SubAck` is confirmed so the very first QUIC Initial packet is deliverable.
    pub async fn connect_and_bind(
        broker_host_port: &str,
        local_virtual_addr: SocketAddr,
    ) -> Result<Arc<VirtualPortEndpoint>> {
        let (host, port_str) = broker_host_port
            .rsplit_once(':')
            .unwrap_or((broker_host_port, "8883"));
        let port: u16 = port_str.parse().context("invalid virtual switch port")?;
        let rand_id: u64 = rand::random();
        let client_id = format!("ztv-{rand_id:016x}");

        let mut opts = MqttOptions::new(client_id, host, port);
        opts.set_keep_alive(Duration::from_secs(20));
        opts.set_inflight(512);
        opts.set_max_packet_size(256 * 1024, 256 * 1024);
        opts.set_transport(Transport::Tls(TlsConfiguration::Rustls(
            build_system_ca_mqtt_tls()?,
        )));

        let (client, mut eventloop) = AsyncClient::new(opts, 4096);
        let inbox_topic = vnet_inbox_topic(local_virtual_addr);
        let (suback_tx, mut suback_rx) = watch::channel(false);
        let port_slot: Arc<Mutex<Option<std::sync::Weak<VirtualPortEndpoint>>>> =
            Arc::new(Mutex::new(None));
        let port_slot_loop = port_slot.clone();
        let client_resub = client.clone();
        let inbox_for_loop = inbox_topic.clone();

        let eventloop_task = tokio::spawn(async move {
            loop {
                match eventloop.poll().await {
                    Ok(Event::Incoming(Packet::ConnAck(_))) => {
                        let c = client_resub.clone();
                        let t = inbox_for_loop.clone();
                        tokio::spawn(async move {
                            let _ = c.subscribe(t, QoS::AtMostOnce).await;
                        });
                    }
                    Ok(Event::Incoming(Packet::SubAck(_))) => {
                        let _ = suback_tx.send(true);
                    }
                    Ok(Event::Incoming(Packet::Publish(pub_pkt))) => {
                        if let Some((src_addr, quic_payload)) = decode_vnet_frame(&pub_pkt.payload)
                            && let Some(ep) =
                                port_slot_loop.lock().as_ref().and_then(|w| w.upgrade())
                        {
                            ep.push_inbound(src_addr, quic_payload);
                        }
                    }
                    Ok(_) => {}
                    Err(ConnectionError::RequestsDone) => break,
                    Err(e) => {
                        tracing::debug!("Virtual IPv4 switch transient reconnect: {e}");
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    }
                }
            }
        });

        let fabric = Arc::new(Self {
            client,
            last_dest_topic: Mutex::new(None),
            eventloop_task,
        });
        let endpoint = VirtualPortEndpoint::new(local_virtual_addr, fabric);
        *port_slot.lock() = Some(Arc::downgrade(&endpoint));

        tokio::time::timeout(Duration::from_secs(6), suback_rx.wait_for(|&ready| ready))
            .await
            .map_err(|_| anyhow!("timed out mounting built-in Virtual IPv4 {local_virtual_addr}"))?
            .map_err(|_| anyhow!("virtual IPv4 switch channel closed prematurely"))?;

        Ok(endpoint)
    }
}

impl VirtualSwitchFabric for MqttVirtualSwitchFabric {
    fn send_frame(&self, dest: SocketAddr, wire_frame: Bytes) {
        let topic = {
            let mut cached = self.last_dest_topic.lock();
            if let Some((cached_addr, cached_topic)) = cached.as_ref()
                && *cached_addr == dest
            {
                cached_topic.clone()
            } else {
                let fresh = vnet_inbox_topic(dest);
                *cached = Some((dest, fresh.clone()));
                fresh
            }
        };
        // Non-blocking zero-copy QoS 0 fire-and-forget into persistent TLS stream (`quinn` handles reliability & congestion control!)
        let _ = self
            .client
            .try_publish(topic, QoS::AtMostOnce, false, wire_frame);
    }

    fn is_network_relay(&self) -> bool {
        true
    }
}
