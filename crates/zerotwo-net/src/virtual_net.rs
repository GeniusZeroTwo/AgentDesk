//! Built-in Zero-Install Userspace Virtual IPv4 Overlay Switch (`100.126.0.0/16`).
//!
//! Automatically assigns every ZeroTwo device a permanent Virtual IPv4 (`100.126.x.y`) and routes
//! `quinn` mTLS 1.3 QUIC packets directly in userspace (`PunchingUdpSocket`) without requiring
//! `wintun.dll`, kernel TUN drivers, or Administrator / `sudo` privileges. Guarantees 100%
//! connectivity across double-Symmetric NATs and strict cloud desktop firewalls out of the box.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use futures::task::AtomicWaker;
use parking_lot::Mutex;
use rumqttc::{
    AsyncClient, ConnectionError, Event, MqttOptions, Packet, QoS, TlsConfiguration, Transport,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::rendezvous::{
    CN_PUBLIC_MQTT_BROKER, DEFAULT_PUBLIC_MQTT_BROKER, GLOBAL_PUBLIC_MQTT_BROKER,
    build_system_ca_mqtt_tls, derive_mesh_namespace_id, parse_mqtt_broker_endpoint,
};

const VNET_WIRE_MAGIC: &[u8; 4] = b"ZTV1";
const VNET_HEADER_LEN: usize = 10; // 4B magic + 4B src IPv4 + 2B src port
pub const MAX_VIRTUAL_INBOUND_QUEUE: usize = 256;
/// Maximum QUIC payload size classified as high-priority interactive traffic (ACKs, pointer moves,
/// mouse clicks, keystrokes, PLI requests, and P2P candidate negotiation RPCs).
pub const AQM_PRIORITY_QUIC_MAX_BYTES: usize = 360;
pub const MAX_AQM_PRIORITY_QUEUE: usize = 256;
/// Cap queued bulk media packets (~192 * 1.18 KB ≈ 226 KB, aligned with `VirtualRelay`'s 256 KiB
/// QUIC `send_window` and 1-frame-in-flight backpressure) so a single reliable `ZTM2` keyframe
/// never suffers self-inflicted mid-stream packet loss while multi-megabyte bufferbloat is impossible.
pub const MAX_AQM_BULK_QUEUE: usize = 192;

/// Persisted Virtual Mesh / MQTT Signaling Server & Subnet Isolation configuration
/// (`~/.apusdesk/mesh_settings.json` mirrored symmetrically with `~/.zerotwo/mesh_settings.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedMeshSettings {
    /// `"cn"` (国内低延迟节点) | `"global"` (国际通用节点) | `"custom"` (自定义服务器 host:port)
    pub preset: String,
    #[serde(default)]
    pub custom_broker: String,
    /// Optional Virtual Mesh Subnet Isolation Key (`""` = zero-config backward-compatible default).
    #[serde(default)]
    pub mesh_key: String,
}

impl Default for PersistedMeshSettings {
    fn default() -> Self {
        Self {
            preset: "cn".to_string(),
            custom_broker: String::new(),
            mesh_key: String::new(),
        }
    }
}

impl PersistedMeshSettings {
    pub fn normalized(mut self) -> Self {
        self.preset = match self.preset.trim().to_ascii_lowercase().as_str() {
            "global" => "global".to_string(),
            "custom" => "custom".to_string(),
            _ => "cn".to_string(),
        };
        self.custom_broker = self.custom_broker.trim().to_string();
        self.mesh_key = self.mesh_key.trim().to_string();
        self
    }

    pub fn effective_broker(&self) -> String {
        match self.preset.as_str() {
            "global" => GLOBAL_PUBLIC_MQTT_BROKER.to_string(),
            "custom" if !self.custom_broker.trim().is_empty() => {
                self.custom_broker.trim().to_string()
            }
            _ => CN_PUBLIC_MQTT_BROKER.to_string(),
        }
    }

    pub fn to_virtual_mesh_config(&self) -> VirtualMeshConfig {
        VirtualMeshConfig::new(self.effective_broker(), self.mesh_key.clone())
    }
}

pub fn mesh_settings_path() -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(std::env::temp_dir);
    home.join(".apusdesk").join("mesh_settings.json")
}

pub fn legacy_zerotwo_mesh_settings_path() -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(std::env::temp_dir);
    home.join(".zerotwo").join("mesh_settings.json")
}

pub fn load_mesh_settings_from(path: &Path) -> PersistedMeshSettings {
    let Ok(bytes) = fs::read(path) else {
        return PersistedMeshSettings::default();
    };
    serde_json::from_slice::<PersistedMeshSettings>(&bytes)
        .map(PersistedMeshSettings::normalized)
        .unwrap_or_default()
}

pub fn save_mesh_settings_to(path: &Path, settings: &PersistedMeshSettings) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let clean = settings.clone().normalized();
    let encoded = serde_json::to_vec_pretty(&clean)?;
    let tmp = path.with_extension("json.tmp");
    let renamed = fs::write(&tmp, &encoded).and_then(|_| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path)
    });
    if renamed.is_err() {
        let _ = fs::remove_file(&tmp);
        fs::write(path, &encoded)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(())
}

pub fn load_persisted_mesh_settings() -> PersistedMeshSettings {
    let primary = mesh_settings_path();
    let legacy = legacy_zerotwo_mesh_settings_path();
    match (primary.is_file(), legacy.is_file()) {
        (true, true) => {
            let p_mtime = fs::metadata(&primary).and_then(|m| m.modified()).ok();
            let l_mtime = fs::metadata(&legacy).and_then(|m| m.modified()).ok();
            if l_mtime > p_mtime {
                load_mesh_settings_from(&legacy)
            } else {
                load_mesh_settings_from(&primary)
            }
        }
        (true, false) => load_mesh_settings_from(&primary),
        (false, true) => load_mesh_settings_from(&legacy),
        (false, false) => PersistedMeshSettings::default(),
    }
}

pub fn save_persisted_mesh_settings(settings: &PersistedMeshSettings) -> Result<()> {
    let primary = mesh_settings_path();
    save_mesh_settings_to(&primary, settings)?;
    let legacy = legacy_zerotwo_mesh_settings_path();
    if legacy != primary {
        let _ = save_mesh_settings_to(&legacy, settings);
    }
    Ok(())
}

/// Configuration for ApusDesk's built-in `100.126.0.0/16` virtual switch and serverless signaling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualMeshConfig {
    pub broker: String,
    pub namespace_key: String,
}

impl Default for VirtualMeshConfig {
    fn default() -> Self {
        Self {
            broker: DEFAULT_PUBLIC_MQTT_BROKER.to_string(),
            namespace_key: String::new(),
        }
    }
}

impl VirtualMeshConfig {
    pub fn new(broker: impl Into<String>, namespace_key: impl Into<String>) -> Self {
        let b = broker.into();
        let clean_broker = if b.trim().is_empty() {
            DEFAULT_PUBLIC_MQTT_BROKER.to_string()
        } else {
            b.trim().to_string()
        };
        Self {
            broker: clean_broker,
            namespace_key: namespace_key.into().trim().to_string(),
        }
    }

    pub fn namespace_id(&self) -> Option<String> {
        derive_mesh_namespace_id(&self.namespace_key)
    }
}

pub fn vnet_inbox_topic(addr: SocketAddr) -> String {
    vnet_inbox_topic_with_namespace(addr, None)
}

pub fn vnet_inbox_topic_with_namespace(addr: SocketAddr, namespace_id: Option<&str>) -> String {
    match namespace_id.filter(|s| !s.is_empty()) {
        Some(ns) => format!("zerotwo/vnet/v1/ns/{ns}/{}/{}", addr.ip(), addr.port()),
        None => format!("zerotwo/vnet/v1/{}/{}", addr.ip(), addr.port()),
    }
}

/// Returns `true` if `quic_payload` is an interactive control/ACK/input packet (`<= 360` bytes)
/// or an RFC 9000 Long-Header handshake packet (`Initial` / `0-RTT` / `Handshake` / `Retry`, bit `0x80`).
#[inline]
pub fn is_high_priority_quic_packet(quic_payload: &[u8]) -> bool {
    if quic_payload.is_empty() {
        return false;
    }
    quic_payload.len() <= AQM_PRIORITY_QUIC_MAX_BYTES || (quic_payload[0] & 0x80) != 0
}

/// Two-lane Active Queue Management (AQM) scheduler for `MqttVirtualSwitchFabric`.
///
/// Guarantees small QUIC packets (`<= 360` bytes: ACKs, mouse/keyboard control RPCs, fast pointers)
/// and QUIC Long-Header TLS handshakes strictly bypass bulk video frames, while shedding stale bulk
/// packets from the head (`pop_front`) whenever the TCP relay link backs up.
#[derive(Debug, Default)]
pub struct VirtualSwitchAqmQueue {
    priority_lane: VecDeque<(String, Bytes)>,
    bulk_lane: VecDeque<(String, Bytes)>,
    pub shed_bulk_packets: u64,
    pub shed_priority_packets: u64,
}

impl VirtualSwitchAqmQueue {
    pub fn new() -> Self {
        Self {
            priority_lane: VecDeque::with_capacity(64),
            bulk_lane: VecDeque::with_capacity(MAX_AQM_BULK_QUEUE),
            shed_bulk_packets: 0,
            shed_priority_packets: 0,
        }
    }

    pub fn enqueue(&mut self, topic: String, wire_frame: Bytes) {
        let quic_slice = if wire_frame.len() > VNET_HEADER_LEN && &wire_frame[0..4] == VNET_WIRE_MAGIC
        {
            &wire_frame[VNET_HEADER_LEN..]
        } else {
            &wire_frame[..]
        };

        if is_high_priority_quic_packet(quic_slice) {
            if self.priority_lane.len() >= MAX_AQM_PRIORITY_QUEUE {
                self.priority_lane.pop_front();
                self.shed_priority_packets += 1;
            }
            self.priority_lane.push_back((topic, wire_frame));
        } else {
            if self.bulk_lane.len() >= MAX_AQM_BULK_QUEUE {
                // CoDel-style head drop: evict oldest stale bulk packet so fresh video advances
                // and QUIC CUBIC detects relay saturation 1 RTT earlier.
                self.bulk_lane.pop_front();
                self.shed_bulk_packets += 1;
            }
            self.bulk_lane.push_back((topic, wire_frame));
        }
    }

    pub fn pop_next(&mut self) -> Option<(String, Bytes)> {
        self.priority_lane
            .pop_front()
            .or_else(|| self.bulk_lane.pop_front())
    }

    pub fn priority_len(&self) -> usize {
        self.priority_lane.len()
    }

    pub fn bulk_len(&self) -> usize {
        self.bulk_lane.len()
    }

    pub fn is_empty(&self) -> bool {
        self.priority_lane.is_empty() && self.bulk_lane.is_empty()
    }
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
    mesh_config: Option<VirtualMeshConfig>,
    fabric: Arc<dyn VirtualSwitchFabric>,
    inbound_queue: Mutex<VecDeque<(SocketAddr, Bytes)>>,
    inbound_waker: AtomicWaker,
    socket_waker: Mutex<Option<Arc<AtomicWaker>>>,
}

impl VirtualPortEndpoint {
    pub fn new(local_virtual_addr: SocketAddr, fabric: Arc<dyn VirtualSwitchFabric>) -> Arc<Self> {
        Self::new_with_config(local_virtual_addr, None, fabric)
    }

    pub fn new_with_config(
        local_virtual_addr: SocketAddr,
        mesh_config: Option<VirtualMeshConfig>,
        fabric: Arc<dyn VirtualSwitchFabric>,
    ) -> Arc<Self> {
        Arc::new(Self {
            local_virtual_addr,
            mesh_config,
            fabric,
            inbound_queue: Mutex::new(VecDeque::with_capacity(128)),
            inbound_waker: AtomicWaker::new(),
            socket_waker: Mutex::new(None),
        })
    }

    pub fn mesh_config(&self) -> Option<&VirtualMeshConfig> {
        self.mesh_config.as_ref()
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
                // Evict oldest bulk media packet first so inbound QUIC ACKs / RPC replies survive bursts.
                if let Some(bulk_idx) = q
                    .iter()
                    .position(|(_, pkt)| !is_high_priority_quic_packet(pkt))
                {
                    q.remove(bulk_idx);
                } else {
                    q.pop_front();
                }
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

type SwitchKey = (Option<String>, SocketAddr);

/// Deterministic zero-latency in-memory virtual switch for unit & E2E tests (supports mesh namespaces).
#[derive(Clone, Default)]
pub struct InMemoryVirtualSwitch {
    ports: Arc<Mutex<HashMap<SwitchKey, std::sync::Weak<VirtualPortEndpoint>>>>,
}

struct NamespacedInMemoryPortFabric {
    switch: Arc<InMemoryVirtualSwitch>,
    namespace_id: Option<String>,
}

impl VirtualSwitchFabric for NamespacedInMemoryPortFabric {
    fn send_frame(&self, dest: SocketAddr, wire_frame: Bytes) {
        let key = (self.namespace_id.clone(), dest);
        let target = self.switch.ports.lock().get(&key).and_then(|w| w.upgrade());
        if let Some(ep) = target
            && let Some((src, payload)) = decode_vnet_frame(&wire_frame)
        {
            ep.push_inbound(src, payload);
        }
    }
}

impl InMemoryVirtualSwitch {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn bind_port(self: &Arc<Self>, local_virtual_addr: SocketAddr) -> Arc<VirtualPortEndpoint> {
        self.bind_port_with_namespace(local_virtual_addr, "")
    }

    pub fn bind_port_with_namespace(
        self: &Arc<Self>,
        local_virtual_addr: SocketAddr,
        namespace_key: &str,
    ) -> Arc<VirtualPortEndpoint> {
        let namespace_id = derive_mesh_namespace_id(namespace_key);
        let fabric = Arc::new(NamespacedInMemoryPortFabric {
            switch: self.clone(),
            namespace_id: namespace_id.clone(),
        });
        let port = VirtualPortEndpoint::new(local_virtual_addr, fabric);
        self.ports
            .lock()
            .insert((namespace_id, local_virtual_addr), Arc::downgrade(&port));
        port
    }
}

/// Production TLS 1.3 / TCP Virtual IPv4 Switch Fabric forwarding opaque mTLS QUIC packets across NATs
/// with `TCP_NODELAY`, bounded socket buffers, and two-lane AQM control/ACK prioritization.
pub struct MqttVirtualSwitchFabric {
    client: AsyncClient,
    namespace_id: Option<String>,
    aqm_queue: Arc<Mutex<VirtualSwitchAqmQueue>>,
    aqm_notify: Arc<Notify>,
    last_dest_topic: Mutex<Option<(SocketAddr, String)>>,
    feeder_task: JoinHandle<()>,
    eventloop_task: JoinHandle<()>,
}

impl Drop for MqttVirtualSwitchFabric {
    fn drop(&mut self) {
        let _ = self.client.try_disconnect();
        self.feeder_task.abort();
        self.eventloop_task.abort();
    }
}

impl MqttVirtualSwitchFabric {
    /// Connect to the virtual switch broker and bind `local_virtual_addr` (`100.126.x.y:port`)
    /// in the default public mesh namespace.
    pub async fn connect_and_bind(
        broker_host_port: &str,
        local_virtual_addr: SocketAddr,
    ) -> Result<Arc<VirtualPortEndpoint>> {
        let cfg = VirtualMeshConfig::new(broker_host_port, "");
        Self::connect_and_bind_with_config(&cfg, local_virtual_addr).await
    }

    /// Connect to `mesh_cfg.broker` with optional `mesh_cfg.namespace_key` subnet isolation,
    /// waiting until `SubAck` is confirmed so the very first QUIC Initial packet is deliverable.
    pub async fn connect_and_bind_with_config(
        mesh_cfg: &VirtualMeshConfig,
        local_virtual_addr: SocketAddr,
    ) -> Result<Arc<VirtualPortEndpoint>> {
        let parsed = parse_mqtt_broker_endpoint(&mesh_cfg.broker, true)?;
        let namespace_id = mesh_cfg.namespace_id();
        let rand_id: u64 = rand::random();
        let client_id = format!("ztv-{rand_id:016x}");

        let mut opts = MqttOptions::new(client_id, &parsed.host, parsed.port);
        opts.set_keep_alive(Duration::from_secs(20));
        opts.set_inflight(64);
        opts.set_max_packet_size(256 * 1024, 256 * 1024);
        if let Some((user, pass)) = parsed.credentials {
            opts.set_credentials(user, pass);
        }
        if parsed.use_tls {
            opts.set_transport(Transport::Tls(TlsConfiguration::Rustls(
                build_system_ca_mqtt_tls()?,
            )));
        }

        // Tiny 8-slot handoff ring into `rumqttc` + `TCP_NODELAY` + 128 KiB kernel SO_SNDBUF cap
        // so TCP backpressure immediately engages `VirtualSwitchAqmQueue` (keeping <= 9.6 KiB ahead
        // of priority QUIC ACKs/clicks) instead of hoarding megabytes of stale video frames!
        let (client, mut eventloop) = AsyncClient::new(opts, 8);
        eventloop.network_options.set_tcp_nodelay(true);
        eventloop
            .network_options
            .set_tcp_send_buffer_size(128 * 1024);

        let inbox_topic = vnet_inbox_topic_with_namespace(local_virtual_addr, namespace_id.as_deref());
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

        let aqm_queue = Arc::new(Mutex::new(VirtualSwitchAqmQueue::new()));
        let aqm_notify = Arc::new(Notify::new());
        let aqm_queue_feeder = aqm_queue.clone();
        let aqm_notify_feeder = aqm_notify.clone();
        let client_feeder = client.clone();
        let feeder_task = tokio::spawn(async move {
            loop {
                let next_pkt = {
                    let notified = aqm_notify_feeder.notified();
                    let popped = aqm_queue_feeder.lock().pop_next();
                    match popped {
                        Some(item) => Some(item),
                        None => {
                            notified.await;
                            aqm_queue_feeder.lock().pop_next()
                        }
                    }
                };
                if let Some((topic, wire_frame)) = next_pkt
                    && client_feeder
                        .publish(topic, QoS::AtMostOnce, false, wire_frame)
                        .await
                        .is_err()
                {
                    break;
                }
            }
        });

        let fabric = Arc::new(Self {
            client,
            namespace_id,
            aqm_queue,
            aqm_notify,
            last_dest_topic: Mutex::new(None),
            feeder_task,
            eventloop_task,
        });
        let endpoint = VirtualPortEndpoint::new_with_config(
            local_virtual_addr,
            Some(mesh_cfg.clone()),
            fabric,
        );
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
                let fresh = vnet_inbox_topic_with_namespace(dest, self.namespace_id.as_deref());
                *cached = Some((dest, fresh.clone()));
                fresh
            }
        };
        self.aqm_queue.lock().enqueue(topic, wire_frame);
        self.aqm_notify.notify_one();
    }

    fn is_network_relay(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_switch_aqm_preserves_small_control_ack_and_long_header_handshakes_under_bulk_flood() {
        let src: SocketAddr = "100.126.10.20:19020".parse().unwrap();
        let topic = vnet_inbox_topic("100.126.88.99:19020".parse().unwrap());
        let mut aqm = VirtualSwitchAqmQueue::new();

        // 1. Flood 500 bulk 1-RTT Short-Header video packets (1180B each, first byte 0x43 -> bit 7 = 0)
        for seq in 0u32..500 {
            let mut bulk_quic = vec![0x43u8; 1180];
            bulk_quic[1..5].copy_from_slice(&seq.to_be_bytes());
            let frame = encode_vnet_frame(src, &bulk_quic).unwrap();
            aqm.enqueue(topic.clone(), frame);
        }

        // Bulk lane must be strictly capped at MAX_AQM_BULK_QUEUE (64), head-dropping the 436 stale frames!
        assert_eq!(aqm.bulk_len(), MAX_AQM_BULK_QUEUE);
        assert_eq!(aqm.shed_bulk_packets, 500 - MAX_AQM_BULK_QUEUE as u64);

        // 2. Interleave 12 small 1-RTT ACK/Mouse/Keyboard RPC packets (<= 360B, Short Header 0x41)
        //    PLUS a 1200-byte RFC 9000 Long-Header QUIC Initial handshake packet (first byte 0xC3, bit 7 = 1)!
        for ctrl_id in 0u8..12 {
            let mut ctrl_quic = vec![0x41u8; 96];
            ctrl_quic[1] = ctrl_id;
            aqm.enqueue(topic.clone(), encode_vnet_frame(src, &ctrl_quic).unwrap());
        }
        let mut initial_handshake = vec![0xC3u8; 1200];
        initial_handshake[1] = 0xFE;
        aqm.enqueue(
            topic.clone(),
            encode_vnet_frame(src, &initial_handshake).unwrap(),
        );

        // Flood another 200 bulk frames AFTER the control packets
        for seq in 500u32..700 {
            let mut bulk_quic = vec![0x43u8; 1180];
            bulk_quic[1..5].copy_from_slice(&seq.to_be_bytes());
            aqm.enqueue(topic.clone(), encode_vnet_frame(src, &bulk_quic).unwrap());
        }

        // Zero high-priority packets may be shed!
        assert_eq!(aqm.shed_priority_packets, 0);
        assert_eq!(aqm.priority_len(), 13);
        assert_eq!(aqm.bulk_len(), MAX_AQM_BULK_QUEUE);

        // 3. Draining MUST yield all 12 small control/ACK packets + the 1200B QUIC Initial handshake
        //    AHEAD of every single bulk video packet!
        for expected_ctrl in 0u8..12 {
            let (_, wire) = aqm.pop_next().expect("priority control packet");
            let (_, quic) = decode_vnet_frame(&wire).unwrap();
            assert_eq!(quic.len(), 96);
            assert_eq!(quic[0], 0x41);
            assert_eq!(quic[1], expected_ctrl);
        }
        let (_, hs_wire) = aqm.pop_next().expect("priority QUIC Initial packet");
        let (_, hs_quic) = decode_vnet_frame(&hs_wire).unwrap();
        assert_eq!(hs_quic.len(), 1200);
        assert_eq!(hs_quic[0], 0xC3);
        assert_eq!(hs_quic[1], 0xFE);

        // 4. Subsequent pops yield ONLY the MAX_AQM_BULK_QUEUE (192) freshest bulk frames, NOT stale frame 0!
        let (_, first_surviving_bulk) = aqm.pop_next().expect("freshest bulk window start");
        let (_, first_bulk_quic) = decode_vnet_frame(&first_surviving_bulk).unwrap();
        let first_seq = u32::from_be_bytes(first_bulk_quic[1..5].try_into().unwrap());
        assert_eq!(first_seq, 700 - MAX_AQM_BULK_QUEUE as u32);
    }

    #[test]
    fn aqm_delivers_full_140kb_reliable_keyframe_burst_without_self_inflicted_packet_loss() {
        let src: SocketAddr = "100.126.10.20:19020".parse().unwrap();
        let topic = vnet_inbox_topic("100.126.88.99:19020".parse().unwrap());
        let mut aqm = VirtualSwitchAqmQueue::new();

        // A single 140 KiB reliable `ZTM2` keyframe (~120 x 1180B QUIC packets, well within
        // `VirtualRelay`'s 256 KiB `send_window`) MUST suffer zero self-inflicted mid-frame drops,
        // while an arriving interactive mouse click (`<= 360B`) still jumps to index 0!
        for seq in 0u32..120 {
            let mut kf_pkt = vec![0x43u8; 1180];
            kf_pkt[1..5].copy_from_slice(&seq.to_be_bytes());
            aqm.enqueue(topic.clone(), encode_vnet_frame(src, &kf_pkt).unwrap());
        }
        assert_eq!(aqm.shed_bulk_packets, 0);
        assert_eq!(aqm.bulk_len(), 120);

        let click_quic = vec![0x41u8; 84];
        aqm.enqueue(topic, encode_vnet_frame(src, &click_quic).unwrap());

        let (_, first_out) = aqm.pop_next().unwrap();
        let (_, first_quic) = decode_vnet_frame(&first_out).unwrap();
        assert_eq!(first_quic.len(), 84, "priority click bypasses all 120 keyframe packets");
        assert_eq!(aqm.bulk_len(), 120, "all 120 keyframe packets remain intact");
    }

    #[tokio::test]
    async fn virtual_port_tracks_mounted_mesh_config_for_broker_and_namespace_remounts() {
        struct DummyRelayFabric;
        impl VirtualSwitchFabric for DummyRelayFabric {
            fn send_frame(&self, _dest: SocketAddr, _wire_frame: Bytes) {}
            fn is_network_relay(&self) -> bool {
                true
            }
        }

        let sock = crate::PunchingUdpSocket::bind_addr("127.0.0.1:0".parse().unwrap()).unwrap();
        let vip: SocketAddr = "100.126.50.60:19020".parse().unwrap();
        let cfg1 = VirtualMeshConfig::new("broker-cn.emqx.io:8883", "team-1");
        let vp1 = VirtualPortEndpoint::new_with_config(vip, Some(cfg1.clone()), Arc::new(DummyRelayFabric));
        sock.attach_virtual_port(vp1);
        assert!(sock.is_virtual_network_relay());
        assert_eq!(sock.virtual_mesh_config(), Some(cfg1));

        let cfg2 = VirtualMeshConfig::new("120.79.10.20:1883", "team-2");
        let vp2 = VirtualPortEndpoint::new_with_config(vip, Some(cfg2.clone()), Arc::new(DummyRelayFabric));
        sock.attach_virtual_port(vp2);
        assert_eq!(sock.virtual_mesh_config(), Some(cfg2));
    }

    #[test]
    fn mesh_namespace_isolates_virtual_switch_ports_while_keeping_empty_key_compatible() {
        let switch = InMemoryVirtualSwitch::new();
        let addr_a: SocketAddr = "100.126.11.22:19020".parse().unwrap();
        let addr_b: SocketAddr = "100.126.33.44:19020".parse().unwrap();

        // Team Alpha subnet
        let alpha_a = switch.bind_port_with_namespace(addr_a, "team-alpha");
        let alpha_b = switch.bind_port_with_namespace(addr_b, "team-alpha");
        // Public default subnet (even colliding on same `addr_b`!)
        let public_b = switch.bind_port_with_namespace(addr_b, "");

        alpha_a.send_virtual_packet(addr_b, b"ALPHA_SECRET_QUIC");
        // `alpha_b` receives the packet; `public_b` in default empty namespace MUST NOT!
        assert!(public_b.pop_inbound().is_none());
        let (from, payload) = alpha_b.pop_inbound().expect("delivered inside team-alpha");
        assert_eq!(from, addr_a);
        assert_eq!(&payload[..], b"ALPHA_SECRET_QUIC");

        // Verify empty namespace topic matches exact v0.5.x wire topic
        assert_eq!(vnet_inbox_topic(addr_b), "zerotwo/vnet/v1/100.126.33.44/19020");
    }
}
