#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Tauri v2 Human Co-Pilot & Low-Latency P2P QUIC Remote Desktop Controller.
//!
//! Automatically hosts the Local IPC Session Hub (`~/.zerotwo/hub.json`) so external AI clients
//! (`zerotwo-cli mcp` in Claude / Cursor / Antigravity) share the **exact same QUIC tunnel**
//! while the human watches at up to 60fps and retains instant Emergency Kill Switch override.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::task::JoinHandle;
use tracing_subscriber::EnvFilter;
use zerotwo_agent::autohost::{
    HostedAgentHandle, HostedAgentOptions, HostedAgentStatus, is_autostart_enabled,
    set_autostart_enabled,
};
use zerotwo_control::{
    INTERNAL_OVERLAY_HELPER_FLAG, init_platform_dpi_awareness, run_native_overlay_helper_from_stdin,
};
use zerotwo_mcp::{
    DirectQuicBackend, LocalIpcBackend, LocalIpcHub, RemoteBackend, default_hub_descriptor_path,
    serve_mcp_stdio,
};
use zerotwo_net::{
    DEFAULT_PUBLIC_MQTT_BROKER, MqttRendezvousTransport, NodeIdentity, ZeroTwoClientSession,
    ZeroTwoEndpoint, discover_lan_peers,
};
use zerotwo_proto::{
    ActionSource, AgentEvent, CandidateAddr, CandidateKind, ConnectionTicket, CoordSpace,
    DEFAULT_LAN_DISCOVERY_PORT, FastPointerDatagram, KeyboardCommand, LanDiscoveredPeer,
    LiveMediaCodec, MediaFrameReassembler, MouseButtonKind, MouseCommand, OverlayProvider,
    PermissionLevel, RpcRequest, RpcResponse, SystemInfo,
};

struct GuiSessionWorkers {
    session: ZeroTwoClientSession,
    datagram_task: JoinHandle<()>,
    event_poll_task: JoinHandle<()>,
}

struct ControllerAppState {
    hub_path: PathBuf,
    ipc_hub_init: tokio::sync::Mutex<()>,
    ipc_hub: Mutex<Option<LocalIpcHub>>,
    hosted_agent_init: tokio::sync::Mutex<()>,
    hosted_agent_desired_enabled: AtomicBool,
    hosted_agent_permission: Mutex<PermissionLevel>,
    hosted_agent_status: Mutex<Option<HostedAgentStatus>>,
    hosted_agent_handle: Mutex<Option<HostedAgentHandle>>,
    active: Mutex<Option<GuiSessionWorkers>>,
    session_epoch: AtomicU64,
    pointer_seq: AtomicU32,
}

#[derive(Debug, Serialize)]
struct LocalNetworkProbePayload {
    candidates: Vec<CandidateAddr>,
    symmetric_nat_hint: bool,
    ipc_hub_path: String,
}

#[derive(Debug, Deserialize)]
struct ConnectParams {
    mode: String, // "ticket" | "direct"
    ticket: Option<String>,
    direct_addr: Option<String>,
    token: Option<String>,
    fingerprint: Option<String>,
    rendezvous: bool,
    mqtt_broker: Option<String>,
    fps: u8,
    max_dimension: u32,
    quality: u8,
    codec: Option<LiveMediaCodec>,
}

#[derive(Debug, Serialize)]
struct ConnectedSessionInfo {
    device_name: String,
    remote_addr: String,
    path_label: String,
    cert_fingerprint: String,
    rtt_ms: u64,
    ipc_hub_path: String,
    system: Option<SystemInfo>,
}

#[derive(Debug, Clone, Serialize)]
struct FrameEventPayload {
    frame_id: u32,
    codec: LiveMediaCodec,
    keyframe: bool,
    width: u16,
    height: u16,
    data_b64: String,
    rtt_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
struct AgentEventsPayload {
    events: Vec<AgentEvent>,
}

impl ControllerAppState {
    fn new() -> Self {
        Self::with_hub_path(default_hub_descriptor_path())
    }

    fn with_hub_path(hub_path: PathBuf) -> Self {
        Self {
            hub_path,
            ipc_hub_init: tokio::sync::Mutex::new(()),
            ipc_hub: Mutex::new(None),
            hosted_agent_init: tokio::sync::Mutex::new(()),
            hosted_agent_desired_enabled: AtomicBool::new(true),
            hosted_agent_permission: Mutex::new(PermissionLevel::FullAccess),
            hosted_agent_status: Mutex::new(None),
            hosted_agent_handle: Mutex::new(None),
            active: Mutex::new(None),
            session_epoch: AtomicU64::new(0),
            pointer_seq: AtomicU32::new(1),
        }
    }

    async fn ensure_hosted_agent(&self) -> Result<HostedAgentStatus, String> {
        if !self.hosted_agent_desired_enabled.load(Ordering::Acquire) {
            let perm = *self.hosted_agent_permission.lock();
            return Ok(HostedAgentStatus::paused(perm));
        }
        if let Some(handle) = self.hosted_agent_handle.lock().as_ref() {
            let live = handle.live_status();
            *self.hosted_agent_status.lock() = Some(live.clone());
            return Ok(live);
        }
        if let Some(mut st) = self.hosted_agent_status.lock().clone() {
            st.autostart_enabled = is_autostart_enabled();
            return Ok(st);
        }
        let _guard = self.hosted_agent_init.lock().await;
        if !self.hosted_agent_desired_enabled.load(Ordering::Acquire) {
            let perm = *self.hosted_agent_permission.lock();
            return Ok(HostedAgentStatus::paused(perm));
        }
        if let Some(handle) = self.hosted_agent_handle.lock().as_ref() {
            let live = handle.live_status();
            *self.hosted_agent_status.lock() = Some(live.clone());
            return Ok(live);
        }
        let opts = HostedAgentOptions {
            permission: *self.hosted_agent_permission.lock(),
            ..HostedAgentOptions::default()
        };
        let (status, handle) = HostedAgentHandle::start_or_attach(opts)
            .await
            .map_err(|e| format!("failed starting local background agent: {e:#}"))?;
        *self.hosted_agent_status.lock() = Some(status.clone());
        *self.hosted_agent_handle.lock() = handle;
        Ok(status)
    }

    async fn set_hosted_enabled(&self, enabled: bool) -> Result<HostedAgentStatus, String> {
        self.hosted_agent_desired_enabled
            .store(enabled, Ordering::Release);
        if !enabled {
            let _guard = self.hosted_agent_init.lock().await;
            let prev = self.hosted_agent_handle.lock().take();
            *self.hosted_agent_status.lock() = None;
            if let Some(h) = prev {
                h.shutdown().await;
            }
            return Ok(HostedAgentStatus::paused(
                *self.hosted_agent_permission.lock(),
            ));
        }
        self.ensure_hosted_agent().await
    }

    async fn ensure_ipc_hub(&self) -> Result<LocalIpcHub, String> {
        if let Some(hub) = self.ipc_hub.lock().as_ref() {
            return Ok(hub.clone());
        }
        let _init_guard = self.ipc_hub_init.lock().await;
        if let Some(hub) = self.ipc_hub.lock().as_ref() {
            return Ok(hub.clone());
        }
        let hub = LocalIpcHub::start(None, self.hub_path.clone())
            .await
            .map_err(|e| format!("failed starting Local IPC Hub: {e:#}"))?;
        *self.ipc_hub.lock() = Some(hub.clone());
        Ok(hub)
    }

    fn current_session(&self) -> Result<ZeroTwoClientSession, String> {
        self.active
            .lock()
            .as_ref()
            .map(|w| w.session.clone())
            .filter(|s| !s.is_closed())
            .ok_or_else(|| "No active P2P session connected".to_string())
    }

    fn teardown_active(&self) {
        self.session_epoch.fetch_add(1, Ordering::AcqRel);
        if let Some(workers) = self.active.lock().take() {
            workers.datagram_task.abort();
            workers.event_poll_task.abort();
            workers.session.close("gui_disconnect");
        }
    }

    /// Deterministically tear down active QUIC workers/session AND shut down `LocalIpcHub`,
    /// removing `~/.zerotwo/hub.json` from disk so no stale port descriptor remains on exit.
    fn shutdown_all(&self) {
        self.teardown_active();
        if let Some(mut agent_handle) = self.hosted_agent_handle.lock().take() {
            agent_handle.shutdown_sync();
        }
        if let Some(hub) = self.ipc_hub.lock().take() {
            hub.shutdown();
        }
    }
}

impl Drop for ControllerAppState {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

#[tauri::command]
async fn get_hosted_agent_info(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<HostedAgentStatus, String> {
    state.ensure_hosted_agent().await
}

#[tauri::command]
async fn set_hosted_agent_enabled(
    state: State<'_, Arc<ControllerAppState>>,
    enabled: bool,
) -> Result<HostedAgentStatus, String> {
    state.set_hosted_enabled(enabled).await
}

#[tauri::command]
async fn set_hosted_agent_permission(
    state: State<'_, Arc<ControllerAppState>>,
    permission: PermissionLevel,
) -> Result<HostedAgentStatus, String> {
    *state.hosted_agent_permission.lock() = permission;
    if let Some(handle) = state.hosted_agent_handle.lock().as_ref() {
        let updated = handle.set_permission(permission);
        *state.hosted_agent_status.lock() = Some(updated.clone());
        return Ok(updated);
    }
    state.ensure_hosted_agent().await
}

#[tauri::command]
async fn regenerate_hosted_agent_token(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<HostedAgentStatus, String> {
    if let Some(handle) = state.hosted_agent_handle.lock().as_ref() {
        let updated = handle
            .regenerate_token()
            .map_err(|e| format!("刷新配对密钥失败: {e:#}"))?;
        *state.hosted_agent_status.lock() = Some(updated.clone());
        return Ok(updated);
    }
    Err("请先开启本机被控服务后再刷新密钥".to_string())
}

#[tauri::command]
async fn set_agent_autostart(
    state: State<'_, Arc<ControllerAppState>>,
    enabled: bool,
) -> Result<bool, String> {
    let updated = set_autostart_enabled(enabled).map_err(|e| format!("{e:#}"))?;
    if let Some(st) = state.hosted_agent_status.lock().as_mut() {
        st.autostart_enabled = updated;
    }
    Ok(updated)
}

#[tauri::command]
async fn discover_lan_devices(wait_ms: Option<u64>) -> Result<Vec<LanDiscoveredPeer>, String> {
    let wait = Duration::from_millis(wait_ms.unwrap_or(550).clamp(100, 5_000));
    discover_lan_peers(DEFAULT_LAN_DISCOVERY_PORT, wait)
        .await
        .map_err(|e| format!("LAN discovery failed: {e:#}"))
}

#[tauri::command]
async fn probe_local_network(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<LocalNetworkProbePayload, String> {
    let hub = state.ensure_ipc_hub().await?;
    let ep = ZeroTwoEndpoint::bind(0, NodeIdentity::generate().map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let (mut candidates, stun) = ep
        .gather_candidates(false, None)
        .await
        .map_err(|e| e.to_string())?;
    if let Ok(hosted) = state.ensure_hosted_agent().await
        && let Some(desc) = hosted.descriptor
    {
        for c in desc.candidates {
            if matches!(
                c.kind,
                CandidateKind::VirtualOverlay {
                    provider: OverlayProvider::ZeroTwoMesh
                }
            ) && !candidates.iter().any(|e| e.addr == c.addr)
            {
                candidates.insert(0, c);
            }
        }
    }
    Ok(LocalNetworkProbePayload {
        candidates,
        symmetric_nat_hint: stun.symmetric_nat_hint,
        ipc_hub_path: hub.descriptor_path().display().to_string(),
    })
}

#[tauri::command]
async fn connect_session(
    app: AppHandle,
    state: State<'_, Arc<ControllerAppState>>,
    params: ConnectParams,
) -> Result<ConnectedSessionInfo, String> {
    state.teardown_active();
    let hub = state.ensure_ipc_hub().await?;

    let ep = ZeroTwoEndpoint::bind(0, NodeIdentity::generate().map_err(|e| e.to_string())?)
        .map_err(|e| format!("failed binding local UDP endpoint: {e:#}"))?;
    let timeout = Duration::from_secs(14);

    let session = if params.mode == "direct" {
        let raw_addr = params
            .direct_addr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Enter a Virtual Overlay IP:Port (e.g. 100.x.y.z:19020)".to_string())?;
        let addr: SocketAddr = raw_addr
            .parse()
            .map_err(|e| format!("Invalid IP:Port '{raw_addr}': {e}"))?;
        let tok = params
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Pairing Token is required for Direct IP connection".to_string())?;
        let fp = params
            .fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        ep.connect_direct(addr, tok, fp, "ApusDesk-GUI", timeout)
            .await
            .map_err(|e| format!("{e:#}"))?
    } else {
        let raw_ticket = params
            .ticket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Paste an ad1_... Connection Ticket".to_string())?;
        let ticket = ConnectionTicket::decode(raw_ticket).map_err(|e| e.to_string())?;
        if params.rendezvous {
            let broker = params
                .mqtt_broker
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(DEFAULT_PUBLIC_MQTT_BROKER);
            let mqtt = MqttRendezvousTransport::connect(broker, true)
                .await
                .map_err(|e| format!("MQTT rendezvous connection failed: {e:#}"))?;
            ep.connect_via_rendezvous(&ticket, mqtt.as_ref(), true, "ApusDesk-GUI", timeout)
                .await
                .map_err(|e| format!("{e:#}"))?
        } else {
            ep.connect_ticket(&ticket, "ApusDesk-GUI", timeout)
                .await
                .map_err(|e| format!("{e:#}"))?
        }
    };

    // Share this live QUIC session with local AI MCP tools via LocalIpcHub!
    hub.set_session(Some(session.clone()));

    // Start live QUIC Datagram desktop media stream (auto-pacing bitrate smoothly when routed over ZeroTwoMesh)
    let is_builtin_mesh = matches!(
        session.winning_candidate().kind,
        CandidateKind::VirtualOverlay {
            provider: OverlayProvider::ZeroTwoMesh
        }
    );
    let preferred_codec = params.codec.unwrap_or(LiveMediaCodec::H264AnnexB);
    let tuned_fps = if is_builtin_mesh {
        params.fps.clamp(1, 18)
    } else {
        params.fps.clamp(1, 60)
    };
    let tuned_dim = if is_builtin_mesh {
        params.max_dimension.clamp(480, 1280)
    } else {
        params.max_dimension.clamp(480, 3840)
    };
    let tuned_quality = if is_builtin_mesh {
        params.quality.clamp(25, 56)
    } else {
        params.quality.clamp(25, 92)
    };
    let _ = session
        .rpc(RpcRequest::ConfigureLiveStream {
            enabled: true,
            monitor_id: None,
            fps: tuned_fps,
            max_dimension: tuned_dim,
            quality: tuned_quality,
            codec: preferred_codec,
        })
        .await;

    // Worker 1: Reassemble incoming QUIC media datagrams and push frames to WebView canvas
    let dgram_sess = session.clone();
    let dgram_app = app.clone();
    let datagram_task = tokio::spawn(async move {
        let mut reassembler = MediaFrameReassembler::new(6);
        let mut prev_drops = 0u64;
        while let Ok(pkt) = dgram_sess.read_datagram().await {
            if let Some(frame) = reassembler.push_datagram(&pkt) {
                if reassembler.dropped_frames > prev_drops {
                    prev_drops = reassembler.dropped_frames;
                    if !matches!(frame.codec, LiveMediaCodec::Jpeg | LiveMediaCodec::Webp) {
                        let pli_sess = dgram_sess.clone();
                        tokio::spawn(async move {
                            let _ = pli_sess.rpc(RpcRequest::RequestKeyFrame).await;
                        });
                    }
                }
                let payload = FrameEventPayload {
                    frame_id: frame.frame_id,
                    codec: frame.codec,
                    keyframe: frame.keyframe,
                    width: frame.width,
                    height: frame.height,
                    data_b64: BASE64_STD.encode(&frame.data),
                    rtt_ms: dgram_sess.rtt().as_millis() as u64,
                };
                let _ = dgram_app.emit("zerotwo://frame", payload);
            }
        }
    });

    // Worker 2: Poll AI Co-Pilot pointer targets, tool invocations, Kill Switch changes & fast peer heartbeat
    let epoch = state.session_epoch.fetch_add(1, Ordering::AcqRel) + 1;
    let state_for_poll = state.inner().clone();
    let poll_sess = session.clone();
    let poll_hub = hub.clone();
    let poll_app = app;
    let event_poll_task = tokio::spawn(async move {
        let mut since_seq = 0u64;
        let mut consecutive_failures = 0u8;
        loop {
            if poll_sess.is_closed() {
                if state_for_poll.session_epoch.load(Ordering::Acquire) == epoch {
                    poll_hub.set_session(None);
                    let _ = poll_app.emit("zerotwo://session-closed", ());
                }
                break;
            }
            match tokio::time::timeout(
                Duration::from_secs(3),
                poll_sess.rpc(RpcRequest::PollEvents { since_seq }),
            )
            .await
            {
                Ok(Ok(RpcResponse::Events { latest_seq, events })) => {
                    consecutive_failures = 0;
                    since_seq = latest_seq;
                    if !events.is_empty() {
                        let _ =
                            poll_app.emit("zerotwo://agent-events", AgentEventsPayload { events });
                    }
                }
                _ => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    if poll_sess.is_closed() || consecutive_failures >= 3 {
                        poll_sess.close("heartbeat_lost");
                        if state_for_poll.session_epoch.load(Ordering::Acquire) == epoch {
                            poll_hub.set_session(None);
                            let _ = poll_app.emit("zerotwo://session-closed", ());
                        }
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(220)).await;
        }
    });

    let info = ConnectedSessionInfo {
        device_name: session.device_name().to_string(),
        remote_addr: session.remote_addr().to_string(),
        path_label: session.winning_candidate().kind.display_label(),
        cert_fingerprint: session.peer_cert_fingerprint().to_string(),
        rtt_ms: session.rtt().as_millis() as u64,
        ipc_hub_path: hub.descriptor_path().display().to_string(),
        system: session.initial_system_info().cloned(),
    };

    *state.active.lock() = Some(GuiSessionWorkers {
        session,
        datagram_task,
        event_poll_task,
    });

    Ok(info)
}

#[tauri::command]
async fn disconnect_session(state: State<'_, Arc<ControllerAppState>>) -> Result<(), String> {
    state.teardown_active();
    if let Some(hub) = state.ipc_hub.lock().as_ref() {
        hub.set_session(None);
    }
    Ok(())
}

#[tauri::command]
fn send_fast_pointer(
    state: State<'_, Arc<ControllerAppState>>,
    monitor_id: u32,
    logical_x: i32,
    logical_y: i32,
) -> Result<(), String> {
    let session = state.current_session()?;
    let seq = state.pointer_seq.fetch_add(1, Ordering::Relaxed);
    session
        .send_fast_pointer(FastPointerDatagram {
            seq,
            monitor_id,
            logical_x,
            logical_y,
        })
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn send_mouse_button(
    state: State<'_, Arc<ControllerAppState>>,
    monitor_id: Option<u32>,
    logical_x: i32,
    logical_y: i32,
    button: String,
    pressed: Option<bool>,
    double: bool,
) -> Result<(), String> {
    let session = state.current_session()?;
    let btn = match button.as_str() {
        "right" => MouseButtonKind::Right,
        "middle" => MouseButtonKind::Middle,
        _ => MouseButtonKind::Left,
    };
    let command = if let Some(is_down) = pressed {
        MouseCommand::ButtonState {
            x: f64::from(logical_x),
            y: f64::from(logical_y),
            button: btn,
            pressed: is_down,
            coord_space: CoordSpace::Logical,
            monitor_id,
        }
    } else {
        MouseCommand::Click {
            x: f64::from(logical_x),
            y: f64::from(logical_y),
            button: btn,
            double,
            coord_space: CoordSpace::Logical,
            monitor_id,
        }
    };
    let _ = session
        .rpc(RpcRequest::MouseAction {
            command,
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn send_mouse_wheel(
    state: State<'_, Arc<ControllerAppState>>,
    monitor_id: Option<u32>,
    logical_x: i32,
    logical_y: i32,
    delta_x: i32,
    delta_y: i32,
) -> Result<(), String> {
    let session = state.current_session()?;
    let _ = session
        .rpc(RpcRequest::MouseAction {
            command: MouseCommand::Scroll {
                delta_x,
                delta_y,
                x: Some(f64::from(logical_x)),
                y: Some(f64::from(logical_y)),
                coord_space: CoordSpace::Logical,
                monitor_id,
            },
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn send_key_event(
    state: State<'_, Arc<ControllerAppState>>,
    key: String,
    pressed: Option<bool>,
) -> Result<(), String> {
    let session = state.current_session()?;
    let command = if let Some(is_down) = pressed {
        KeyboardCommand::KeyState {
            key,
            pressed: is_down,
        }
    } else {
        KeyboardCommand::KeyTap { key }
    };
    let _ = session
        .rpc(RpcRequest::KeyboardAction {
            command,
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn set_kill_switch(
    state: State<'_, Arc<ControllerAppState>>,
    tripped: bool,
    reason: Option<String>,
) -> Result<bool, String> {
    let session = state.current_session()?;
    match session
        .rpc(RpcRequest::SetKillSwitch {
            tripped,
            reason,
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?
    {
        RpcResponse::KillSwitchState { tripped, .. } => Ok(tripped),
        RpcResponse::Error { code, message } => Err(format!("[{code}] {message}")),
        other => Err(format!("unexpected response: {other:?}")),
    }
}

#[tauri::command]
async fn release_all_inputs(state: State<'_, Arc<ControllerAppState>>) -> Result<(), String> {
    let Ok(session) = state.current_session() else {
        return Ok(());
    };
    let _ = session
        .rpc(RpcRequest::ReleaseAllInputs {
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn request_keyframe(state: State<'_, Arc<ControllerAppState>>) -> Result<(), String> {
    let Ok(session) = state.current_session() else {
        return Ok(());
    };
    let _ = session
        .rpc(RpcRequest::RequestKeyFrame)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn update_stream_quality(
    state: State<'_, Arc<ControllerAppState>>,
    monitor_id: Option<u32>,
    fps: u8,
    max_dimension: u32,
    quality: u8,
    codec: Option<LiveMediaCodec>,
) -> Result<(), String> {
    let session = state.current_session()?;
    let _ = session
        .rpc(RpcRequest::ConfigureLiveStream {
            enabled: true,
            monitor_id,
            fps,
            max_dimension,
            quality,
            codec: codec.unwrap_or(LiveMediaCodec::H264AnnexB),
        })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
async fn toggle_fullscreen(window: tauri::WebviewWindow) -> Result<bool, String> {
    let cur = window.is_fullscreen().map_err(|e| e.to_string())?;
    let next = !cur;
    window.set_fullscreen(next).map_err(|e| e.to_string())?;
    Ok(next)
}

#[tauri::command]
async fn set_fullscreen_mode(
    window: tauri::WebviewWindow,
    fullscreen: bool,
) -> Result<bool, String> {
    window
        .set_fullscreen(fullscreen)
        .map_err(|e| e.to_string())?;
    Ok(fullscreen)
}

fn main() {
    if std::env::args().any(|a| a == INTERNAL_OVERLAY_HELPER_FLAG) {
        std::process::exit(run_native_overlay_helper_from_stdin());
    }

    init_platform_dpi_awareness();

    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let is_mcp_mode = raw_args.iter().any(|a| a == "mcp" || a == "--mcp-stdio");

    // Always emit logs to stderr so integrated `ZeroTwo mcp` keeps stdout 100% pure JSON-RPC!
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(if is_mcp_mode { "warn" } else { "info" })),
        )
        .with_writer(std::io::stderr)
        .init();

    // Integrated AI MCP stdio server mode (`ZeroTwo mcp` / `ZeroTwo --direct ... --token ... mcp`)
    if is_mcp_mode {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed building Tokio runtime");
        if let Err(e) = rt.block_on(run_integrated_mcp_server(&raw_args)) {
            eprintln!("ApusDesk MCP error: {e:#}");
            std::process::exit(1);
        }
        return;
    }

    // Headless silent login auto-start mode (`ZeroTwo --background`)
    if raw_args
        .iter()
        .any(|a| a == "--background" || a == "daemon")
    {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed building Tokio runtime");
        rt.block_on(async {
            if let Ok((_st, handle)) =
                HostedAgentHandle::start_or_attach(HostedAgentOptions::default()).await
            {
                wait_for_termination_signal().await;
                if let Some(h) = handle {
                    h.shutdown().await;
                }
            }
        });
        return;
    }

    let shared_state = Arc::new(ControllerAppState::new());

    let app = tauri::Builder::default()
        .manage(shared_state)
        .invoke_handler(tauri::generate_handler![
            get_hosted_agent_info,
            set_hosted_agent_enabled,
            set_hosted_agent_permission,
            regenerate_hosted_agent_token,
            set_agent_autostart,
            probe_local_network,
            discover_lan_devices,
            connect_session,
            disconnect_session,
            send_fast_pointer,
            send_mouse_button,
            send_mouse_wheel,
            send_key_event,
            release_all_inputs,
            request_keyframe,
            set_kill_switch,
            update_stream_quality,
            toggle_fullscreen,
            set_fullscreen_mode,
        ])
        .setup(|app| {
            let st = app.state::<Arc<ControllerAppState>>().inner().clone();
            tauri::async_runtime::spawn(async move {
                let _ = st.ensure_ipc_hub().await;
                let _ = st.ensure_hosted_agent().await;
            });

            // Ensure SIGINT / SIGTERM also deterministically removes `~/.zerotwo/hub.json`
            // (OS signals otherwise terminate the process before AppKit/Win32 fires `RunEvent::Exit`).
            let st_sig = app.state::<Arc<ControllerAppState>>().inner().clone();
            let handle_sig = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                wait_for_termination_signal().await;
                st_sig.shutdown_all();
                handle_sig.exit(0);
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building ApusDesk Tauri GUI");

    app.run(|app_handle, event| {
        if matches!(event, tauri::RunEvent::Exit) {
            let st = app_handle.state::<Arc<ControllerAppState>>();
            st.shutdown_all();
        }
    });
}

async fn run_integrated_mcp_server(args: &[String]) -> anyhow::Result<()> {
    let mut direct: Option<SocketAddr> = None;
    let mut token: Option<String> = None;
    let mut fingerprint: Option<String> = None;
    let mut ticket_raw: Option<String> = None;
    let mut ipc_hub: Option<PathBuf> = None;
    let mut no_rendezvous = false;
    let mut mqtt_broker = DEFAULT_PUBLIC_MQTT_BROKER.to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--direct" if i + 1 < args.len() => {
                direct = Some(args[i + 1].parse()?);
                i += 2;
            }
            "--token" | "-t" if i + 1 < args.len() => {
                token = Some(args[i + 1].clone());
                i += 2;
            }
            "--fingerprint" if i + 1 < args.len() => {
                fingerprint = Some(args[i + 1].clone());
                i += 2;
            }
            "--ticket" if i + 1 < args.len() => {
                ticket_raw = Some(args[i + 1].clone());
                i += 2;
            }
            "--ipc-hub" if i + 1 < args.len() => {
                ipc_hub = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--mqtt-broker" if i + 1 < args.len() => {
                mqtt_broker = args[i + 1].clone();
                i += 2;
            }
            "--no-rendezvous" => {
                no_rendezvous = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let backend: Arc<dyn RemoteBackend> = if let Some(hub_path) = ipc_hub {
        Arc::new(LocalIpcBackend::dynamic(hub_path))
    } else if let Some(addr) = direct {
        let tok = token.ok_or_else(|| anyhow::anyhow!("--direct requires --token <TOKEN>"))?;
        let ep = ZeroTwoEndpoint::bind(0, NodeIdentity::generate()?)?;
        let session = ep
            .connect_direct(
                addr,
                &tok,
                fingerprint,
                "ApusDesk-MCP",
                Duration::from_secs(10),
            )
            .await?;
        Arc::new(DirectQuicBackend::new(session))
    } else if let Some(raw) = ticket_raw {
        let ticket = ConnectionTicket::decode(&raw)?;
        let ep = ZeroTwoEndpoint::bind(0, NodeIdentity::generate()?)?;
        let session = if !no_rendezvous && ticket.rendezvous_room.is_some() {
            let mqtt = MqttRendezvousTransport::connect(&mqtt_broker, true).await?;
            ep.connect_via_rendezvous(
                &ticket,
                mqtt.as_ref(),
                true,
                "ApusDesk-MCP",
                Duration::from_secs(12),
            )
            .await?
        } else {
            ep.connect_ticket(&ticket, "ApusDesk-MCP", Duration::from_secs(10))
                .await?
        };
        Arc::new(DirectQuicBackend::new(session))
    } else {
        Arc::new(LocalIpcBackend::dynamic(default_hub_descriptor_path()))
    };

    serve_mcp_stdio(backend).await
}

async fn wait_for_termination_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(s) = sigterm.as_mut() {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn controller_app_state_exit_cleanup_removes_hub_json_and_stops_listener() {
        let unique_id = format!("{}-{}", std::process::id(), zerotwo_proto::now_unix_ms());
        let hub_path = std::env::temp_dir().join(format!("zerotwo-gui-exit-test-{unique_id}.json"));
        let state = ControllerAppState::with_hub_path(hub_path.clone());

        let hub = state.ensure_ipc_hub().await.expect("start IPC hub");
        let bound_addr = hub.descriptor().addr;
        assert!(
            hub_path.exists(),
            "hub.json must exist while GUI is running"
        );
        drop(hub);

        // Simulate `tauri::RunEvent::Exit` invoking `state.shutdown_all()`
        state.shutdown_all();
        assert!(
            !hub_path.exists(),
            "shutdown_all() on GUI exit must delete stale hub.json"
        );

        // Yield briefly so aborted listener task drops its TCP socket
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            tokio::net::TcpStream::connect(bound_addr).await.is_err(),
            "local IPC listener port must be closed after GUI exit cleanup"
        );
    }
}
