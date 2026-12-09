#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Tauri v2 Human Co-Pilot & Low-Latency P2P QUIC Remote Desktop Controller.
//!
//! Automatically hosts the Local IPC Session Hub (`~/.zerotwo/hub.json`) so external AI clients
//! (`zerotwo-cli mcp` in Claude / Cursor / Antigravity) share the **exact same QUIC tunnel**
//! while the human watches at up to 60fps and retains instant Emergency Kill Switch override.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tauri::{
    AppHandle, Emitter, Manager, State,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use tokio::task::JoinHandle;
use tracing_subscriber::EnvFilter;
use zerotwo_agent::autohost::{
    HostedAgentHandle, HostedAgentOptions, HostedAgentStatus, default_config_dir,
    is_autostart_enabled, set_autostart_enabled,
};
use zerotwo_control::{
    INTERNAL_OVERLAY_HELPER_FLAG, init_platform_dpi_awareness, run_native_overlay_helper_from_stdin,
};
use zerotwo_mcp::{
    DirectQuicBackend, LocalIpcBackend, LocalIpcHub, McpApprovalDecision, McpControllerGuardMode,
    RemoteBackend, default_hub_descriptor_path, sanitize_inbound_remote_clipboard, serve_mcp_stdio,
};
use zerotwo_net::{
    DEFAULT_PUBLIC_MQTT_BROKER, MqttRendezvousTransport, NodeIdentity, ZeroTwoClientSession,
    ZeroTwoEndpoint, discover_lan_peers,
};
use zerotwo_proto::{
    ActionSource, AgentEvent, CandidateAddr, CandidateKind, ConnectionTicket, CoordSpace,
    DEFAULT_LAN_DISCOVERY_PORT, FastPointerDatagram, KeyboardCommand, LanDiscoveredPeer,
    LiveMediaCodec, MAX_FRAME_SIZE, MediaFrameReassembler, MouseButtonKind, MouseCommand,
    OverlayProvider, PermissionLevel, RpcRequest, RpcResponse, SystemInfo, UniMediaFrame,
    seq_is_newer, seq_is_older_or_equal,
};

struct GuiSessionWorkers {
    session: ZeroTwoClientSession,
    datagram_task: JoinHandle<()>,
    uni_media_task: JoinHandle<()>,
    event_poll_task: JoinHandle<()>,
    clipboard_task: JoinHandle<()>,
}

type PendingApprovalMap = BTreeMap<u64, tokio::sync::oneshot::Sender<McpApprovalDecision>>;

struct ControllerAppState {
    hub_path: PathBuf,
    history_path: PathBuf,
    history_lock: Mutex<()>,
    app_handle: Arc<Mutex<Option<AppHandle>>>,
    ipc_hub_init: tokio::sync::Mutex<()>,
    ipc_hub: Mutex<Option<LocalIpcHub>>,
    mcp_guard_mode: Mutex<McpControllerGuardMode>,
    pending_mcp_approvals: Arc<Mutex<PendingApprovalMap>>,
    next_approval_id: Arc<AtomicU64>,
    hosted_agent_init: tokio::sync::Mutex<()>,
    hosted_agent_desired_enabled: AtomicBool,
    hosted_agent_permission: Mutex<PermissionLevel>,
    hosted_agent_status: Mutex<Option<HostedAgentStatus>>,
    hosted_agent_handle: Mutex<Option<HostedAgentHandle>>,
    active: Mutex<Option<GuiSessionWorkers>>,
    session_epoch: AtomicU64,
    pointer_seq: AtomicU32,
    close_to_taskbar: AtomicBool,
    explicit_quit: AtomicBool,
    clipboard_sync_enabled: AtomicBool,
    allow_remote_clipboard_pull: AtomicBool,
    local_clipboard_lock: Arc<Mutex<()>>,
    last_synced_clipboard: Arc<Mutex<String>>,
}

#[derive(Debug, Serialize)]
struct LocalNetworkProbePayload {
    candidates: Vec<CandidateAddr>,
    symmetric_nat_hint: bool,
    ipc_hub_path: String,
}

fn default_true() -> bool {
    true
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
    #[serde(default = "default_true")]
    remember_secret: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SavedConnectionEntry {
    id: String,
    device_name: String,
    #[serde(default)]
    alias: Option<String>,
    #[serde(default)]
    os: String,
    #[serde(default)]
    arch: String,
    mode: String, // "direct" | "ticket"
    #[serde(default)]
    direct_addr: Option<String>,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    ticket: Option<String>,
    #[serde(default)]
    cert_fingerprint: Option<String>,
    #[serde(default)]
    rendezvous: bool,
    #[serde(default)]
    pinned: bool,
    last_connected_ms: u64,
}

const MAX_CONNECTION_HISTORY: usize = 32;

fn load_history_from(path: &Path) -> Vec<SavedConnectionEntry> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let mut entries: Vec<SavedConnectionEntry> = serde_json::from_slice(&bytes).unwrap_or_default();
    sort_and_trim_history(&mut entries);
    entries
}

fn save_history_to(path: &Path, entries: &[SavedConnectionEntry]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating config dir: {e}"))?;
    }
    let tmp = path.with_extension("json.tmp");
    let bytes =
        serde_json::to_vec_pretty(entries).map_err(|e| format!("failed encoding history: {e}"))?;
    fs::write(&tmp, bytes).map_err(|e| format!("failed writing history file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| format!("failed saving history file: {e}"))?;
    Ok(())
}

fn sort_and_trim_history(entries: &mut Vec<SavedConnectionEntry>) {
    entries.sort_by(|a, b| {
        b.pinned
            .cmp(&a.pinned)
            .then_with(|| b.last_connected_ms.cmp(&a.last_connected_ms))
    });
    if entries.len() > MAX_CONNECTION_HISTORY {
        entries.truncate(MAX_CONNECTION_HISTORY);
    }
}

fn build_history_entry_id(
    mode: &str,
    direct_addr: Option<&str>,
    cert_fp: &str,
    remote_addr: &str,
) -> String {
    if mode == "direct" {
        let key = direct_addr
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(remote_addr)
            .to_ascii_lowercase();
        format!("direct:{key}")
    } else if !cert_fp.trim().is_empty() {
        format!("ticket_fp:{}", cert_fp.trim().to_ascii_lowercase())
    } else {
        format!("ticket_addr:{}", remote_addr.trim().to_ascii_lowercase())
    }
}

fn upsert_history_list(
    entries: &mut Vec<SavedConnectionEntry>,
    params: &ConnectParams,
    info: &ConnectedSessionInfo,
    now_ms: u64,
) {
    let clean_direct = params
        .direct_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let id = build_history_entry_id(
        &params.mode,
        clean_direct.as_deref(),
        &info.cert_fingerprint,
        &info.remote_addr,
    );
    let (os, arch) = info
        .system
        .as_ref()
        .map(|s| (s.os.clone(), s.arch.clone()))
        .unwrap_or_default();
    let clean_fp = if !info.cert_fingerprint.trim().is_empty() {
        Some(info.cert_fingerprint.trim().to_string())
    } else {
        params
            .fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    let saved_token = if params.remember_secret && params.mode == "direct" {
        params
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    } else {
        None
    };
    let saved_ticket = if params.remember_secret && params.mode != "direct" {
        params
            .ticket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    } else {
        None
    };

    if let Some(existing) = entries.iter_mut().find(|e| e.id == id) {
        if !info.device_name.trim().is_empty() {
            existing.device_name = info.device_name.clone();
        }
        if !os.is_empty() {
            existing.os = os;
        }
        if !arch.is_empty() {
            existing.arch = arch;
        }
        existing.mode = params.mode.clone();
        existing.direct_addr = clean_direct.or_else(|| Some(info.remote_addr.clone()));
        existing.token = saved_token;
        existing.ticket = saved_ticket;
        if clean_fp.is_some() {
            existing.cert_fingerprint = clean_fp;
        }
        existing.rendezvous = params.rendezvous;
        existing.last_connected_ms = now_ms;
    } else {
        entries.push(SavedConnectionEntry {
            id,
            device_name: if info.device_name.trim().is_empty() {
                info.remote_addr.clone()
            } else {
                info.device_name.clone()
            },
            alias: None,
            os,
            arch,
            mode: params.mode.clone(),
            direct_addr: clean_direct.or_else(|| Some(info.remote_addr.clone())),
            token: saved_token,
            ticket: saved_ticket,
            cert_fingerprint: clean_fp,
            rendezvous: params.rendezvous,
            pinned: false,
            last_connected_ms: now_ms,
        });
    }
    sort_and_trim_history(entries);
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
struct DirtyRectPayload {
    x: u16,
    y: u16,
    w: u16,
    h: u16,
    data_b64: String,
}

#[derive(Debug, Clone, Serialize)]
struct FrameEventPayload {
    frame_id: u32,
    codec: LiveMediaCodec,
    keyframe: bool,
    #[serde(default)]
    stationary_sharpen: bool,
    width: u16,
    height: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    data_b64: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rects: Vec<DirtyRectPayload>,
    rtt_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
struct AgentEventsPayload {
    events: Vec<AgentEvent>,
}

#[derive(Debug, Clone, Serialize)]
struct ClipboardSyncedPayload {
    direction: &'static str, // "to_remote" | "to_local"
    chars: usize,
}

#[derive(Debug, Clone, Serialize)]
struct SecurityAlertPayload {
    message: String,
}

#[derive(Debug, Clone, Serialize)]
struct McpApprovalRequestPayload {
    id: u64,
    title: String,
    detail: String,
    timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
struct McpApprovalExpiredPayload {
    id: u64,
    title: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClipboardSyncAction {
    PushLocalToRemote(String),
    PullRemoteToLocal(String),
    NoChange,
}

pub(crate) fn reconcile_clipboard_pair(
    last_synced: &mut String,
    local_cur: Option<&str>,
    remote_cur: Option<&str>,
) -> ClipboardSyncAction {
    if let Some(loc) = local_cur
        && !loc.is_empty()
        && loc != *last_synced
    {
        *last_synced = loc.to_string();
        return ClipboardSyncAction::PushLocalToRemote(loc.to_string());
    }
    if let Some(rem) = remote_cur
        && !rem.is_empty()
        && rem != *last_synced
    {
        *last_synced = rem.to_string();
        return ClipboardSyncAction::PullRemoteToLocal(rem.to_string());
    }
    ClipboardSyncAction::NoChange
}

fn read_local_os_clipboard(lock: &Arc<Mutex<()>>) -> Option<String> {
    let _guard = lock.lock();
    let mut cb = arboard::Clipboard::new().ok()?;
    cb.get_text().ok()
}

fn write_local_os_clipboard(lock: &Arc<Mutex<()>>, text: &str) -> Result<(), String> {
    let _guard = lock.lock();
    let mut cb = arboard::Clipboard::new().map_err(|e| format!("无法打开本机剪贴板: {e}"))?;
    cb.set_text(text.to_string())
        .map_err(|e| format!("写入本机剪贴板失败: {e}"))
}

impl ControllerAppState {
    fn new() -> Self {
        Self::with_paths(
            default_hub_descriptor_path(),
            default_config_dir().join("connection_history.json"),
        )
    }

    #[cfg(test)]
    fn with_hub_path(hub_path: PathBuf) -> Self {
        let history_path = hub_path.with_file_name(format!(
            "{}.history.json",
            hub_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("apusdesk")
        ));
        Self::with_paths(hub_path, history_path)
    }

    fn with_paths(hub_path: PathBuf, history_path: PathBuf) -> Self {
        Self {
            hub_path,
            history_path,
            history_lock: Mutex::new(()),
            app_handle: Arc::new(Mutex::new(None)),
            ipc_hub_init: tokio::sync::Mutex::new(()),
            ipc_hub: Mutex::new(None),
            mcp_guard_mode: Mutex::new(McpControllerGuardMode::AskApproval),
            pending_mcp_approvals: Arc::new(Mutex::new(BTreeMap::new())),
            next_approval_id: Arc::new(AtomicU64::new(1)),
            hosted_agent_init: tokio::sync::Mutex::new(()),
            hosted_agent_desired_enabled: AtomicBool::new(true),
            hosted_agent_permission: Mutex::new(PermissionLevel::FullAccess),
            hosted_agent_status: Mutex::new(None),
            hosted_agent_handle: Mutex::new(None),
            active: Mutex::new(None),
            session_epoch: AtomicU64::new(0),
            pointer_seq: AtomicU32::new(1),
            close_to_taskbar: AtomicBool::new(cfg!(target_os = "windows")),
            explicit_quit: AtomicBool::new(false),
            clipboard_sync_enabled: AtomicBool::new(true),
            allow_remote_clipboard_pull: AtomicBool::new(true),
            local_clipboard_lock: Arc::new(Mutex::new(())),
            last_synced_clipboard: Arc::new(Mutex::new(String::new())),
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

    fn configure_hub_security(&self, hub: &LocalIpcHub) {
        hub.set_guard_mode(*self.mcp_guard_mode.lock());
        let app_slot = self.app_handle.clone();
        let pending_map = self.pending_mcp_approvals.clone();
        let seq_gen = self.next_approval_id.clone();

        hub.set_approval_callback(Some(Arc::new(move |title: String, detail: String| {
            let app_opt = app_slot.lock().clone();
            let pending = pending_map.clone();
            let id = seq_gen.fetch_add(1, Ordering::Relaxed);
            Box::pin(async move {
                let Some(app) = app_opt else {
                    return McpApprovalDecision::DenyOnce;
                };
                let (tx, rx) = tokio::sync::oneshot::channel();
                pending.lock().insert(id, tx);
                let _ = app.emit(
                    "zerotwo://mcp-approval-request",
                    McpApprovalRequestPayload {
                        id,
                        title: title.clone(),
                        detail,
                        timeout_secs: 30,
                    },
                );
                match tokio::time::timeout(Duration::from_secs(30), rx).await {
                    Ok(Ok(decision)) => decision,
                    _ => {
                        pending.lock().remove(&id);
                        let _ = app.emit(
                            "zerotwo://mcp-approval-expired",
                            McpApprovalExpiredPayload { id, title },
                        );
                        McpApprovalDecision::DenyOnce
                    }
                }
            })
        })));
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
        self.configure_hub_security(&hub);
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
        self.pending_mcp_approvals.lock().clear();
        if let Some(workers) = self.active.lock().take() {
            workers.datagram_task.abort();
            workers.uni_media_task.abort();
            workers.event_poll_task.abort();
            workers.clipboard_task.abort();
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
    let ep =
        ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate().map_err(|e| e.to_string())?)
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
    *state.app_handle.lock() = Some(app.clone());
    state.teardown_active();
    let hub = state.ensure_ipc_hub().await?;

    let ep =
        ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate().map_err(|e| e.to_string())?)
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
    // Note: when dialing `100.126.x.y`, `connect_direct` automatically upgrades to native Direct UDP
    // P2P (`is_builtin_mesh == false`), running at full 60fps + 3840 native + Q92/Q96!
    // `is_builtin_mesh == true` only remains when BOTH sides are behind un-punchable Double-Symmetric
    // NAT (or the remote host is an older <= v0.4.7 binary), so we pace initial relay stream safely.
    let tuned_fps = if is_builtin_mesh {
        params.fps.clamp(1, 45)
    } else {
        params.fps.clamp(1, 60)
    };
    let tuned_dim = if is_builtin_mesh {
        params.max_dimension.clamp(480, 1440)
    } else {
        params.max_dimension.clamp(480, 7680)
    };
    let tuned_quality = if is_builtin_mesh {
        params.quality.clamp(35, 74)
    } else {
        params.quality.clamp(25, 98)
    };
    let _ = session
        .rpc(RpcRequest::ConfigureLiveStream {
            enabled: true,
            monitor_id: None,
            fps: tuned_fps,
            max_dimension: tuned_dim,
            quality: tuned_quality,
            codec: preferred_codec,
            prefer_uni_stream: true,
        })
        .await;

    // Worker 1A: Legacy QUIC media datagrams (backward compatibility with <= v0.4.7 hosts)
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
                    stationary_sharpen: false,
                    width: frame.width,
                    height: frame.height,
                    data_b64: BASE64_STD.encode(&frame.data),
                    rects: Vec::new(),
                    rtt_ms: dgram_sess.rtt().as_millis() as u64,
                };
                let _ = dgram_app.emit("zerotwo://frame", payload);
            }
        }
    });

    // Worker 1B: High-FPS Zero-Drop QUIC Unidirectional Stream (`ZTM2`) Dirty-Rect & H.264 Receiver
    let uni_sess = session.clone();
    let uni_app = app.clone();
    let uni_media_task = tokio::spawn(async move {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<UniMediaFrame>(16);
        let reader_sem = Arc::new(tokio::sync::Semaphore::new(8));
        let accept_sess = uni_sess.clone();
        let accept_handle = tokio::spawn(async move {
            while let Ok(mut recv) = accept_sess.accept_uni_stream().await {
                let Ok(permit) = reader_sem.clone().acquire_owned().await else {
                    break;
                };
                let tx_frame = tx.clone();
                tokio::spawn(async move {
                    if let Ok(raw) = recv.read_to_end(MAX_FRAME_SIZE).await
                        && let Ok(parsed) = UniMediaFrame::decode(&raw)
                    {
                        let _ = tx_frame.send(parsed).await;
                    }
                    drop(permit);
                });
            }
        });

        let mut next_expected_id: Option<u32> = None;
        let mut reorder_buf: BTreeMap<u32, UniMediaFrame> = BTreeMap::new();

        let emit_uni_frame = |frame: UniMediaFrame, app_h: &AppHandle, rtt_ms: u64| {
            let is_video = matches!(
                frame.codec,
                LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
            );
            let payload = if is_video {
                let b64 = frame
                    .rects
                    .first()
                    .map(|r| BASE64_STD.encode(&r.data))
                    .unwrap_or_default();
                FrameEventPayload {
                    frame_id: frame.frame_id,
                    codec: frame.codec,
                    keyframe: frame.keyframe,
                    stationary_sharpen: frame.stationary_sharpen,
                    width: frame.width,
                    height: frame.height,
                    data_b64: b64,
                    rects: Vec::new(),
                    rtt_ms,
                }
            } else {
                let rects = frame
                    .rects
                    .into_iter()
                    .map(|r| DirtyRectPayload {
                        x: r.x,
                        y: r.y,
                        w: r.w,
                        h: r.h,
                        data_b64: BASE64_STD.encode(&r.data),
                    })
                    .collect();
                FrameEventPayload {
                    frame_id: frame.frame_id,
                    codec: frame.codec,
                    keyframe: frame.keyframe,
                    stationary_sharpen: frame.stationary_sharpen,
                    width: frame.width,
                    height: frame.height,
                    data_b64: String::new(),
                    rects,
                    rtt_ms,
                }
            };
            let _ = app_h.emit("zerotwo://frame", payload);
        };

        while let Some(frame) = rx.recv().await {
            let rtt_ms = uni_sess.rtt().as_millis() as u64;
            if frame.keyframe {
                let kf_id = frame.frame_id;
                reorder_buf.retain(|&fid, _| seq_is_newer(fid, kf_id));
                emit_uni_frame(frame, &uni_app, rtt_ms);
                next_expected_id = Some(kf_id.wrapping_add(1));
            } else if let Some(exp) = next_expected_id {
                if seq_is_older_or_equal(frame.frame_id, exp.wrapping_sub(1)) {
                    continue;
                }
                reorder_buf.insert(frame.frame_id, frame);
                if reorder_buf.len() > 6
                    && let Some(&lowest) = reorder_buf.keys().next()
                {
                    next_expected_id = Some(lowest);
                }
            } else {
                let fid = frame.frame_id;
                emit_uni_frame(frame, &uni_app, rtt_ms);
                next_expected_id = Some(fid.wrapping_add(1));
            }

            while let Some(exp) = next_expected_id {
                if let Some(ready) = reorder_buf.remove(&exp) {
                    emit_uni_frame(ready, &uni_app, rtt_ms);
                    next_expected_id = Some(exp.wrapping_add(1));
                } else {
                    break;
                }
            }
        }
        accept_handle.abort();
    });

    // Worker 2: Poll AI Co-Pilot pointer targets, tool invocations, Kill Switch changes & fast peer heartbeat
    let epoch = state.session_epoch.fetch_add(1, Ordering::AcqRel) + 1;
    let state_for_poll = state.inner().clone();
    let poll_sess = session.clone();
    let poll_hub = hub.clone();
    let poll_app = app.clone();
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

    // Worker 3: Bidirectional loop-free OS clipboard synchronization (Local <-> Remote)
    state.last_synced_clipboard.lock().clear();
    let cb_state = state.inner().clone();
    let cb_sess = session.clone();
    let cb_app = app;
    let clipboard_task = tokio::spawn(async move {
        let mut tick: u64 = 0;
        loop {
            if cb_sess.is_closed() {
                break;
            }
            if cb_state.clipboard_sync_enabled.load(Ordering::Acquire) {
                let lock_read = cb_state.local_clipboard_lock.clone();
                let local_opt =
                    tokio::task::spawn_blocking(move || read_local_os_clipboard(&lock_read))
                        .await
                        .ok()
                        .flatten();

                // Poll remote clipboard only when inbound pull is allowed by the Controller Shield
                let allow_pull = cb_state.allow_remote_clipboard_pull.load(Ordering::Acquire);
                let remote_opt = if allow_pull && tick.is_multiple_of(2) {
                    match tokio::time::timeout(
                        Duration::from_secs(2),
                        cb_sess.rpc(RpcRequest::ClipboardGet),
                    )
                    .await
                    {
                        Ok(Ok(RpcResponse::ClipboardText { text })) => Some(text),
                        _ => None,
                    }
                } else {
                    None
                };

                let action = {
                    let mut last = cb_state.last_synced_clipboard.lock();
                    reconcile_clipboard_pair(&mut last, local_opt.as_deref(), remote_opt.as_deref())
                };

                match action {
                    ClipboardSyncAction::PushLocalToRemote(text) => {
                        let chars = text.chars().count();
                        if let Ok(Ok(RpcResponse::ClipboardOk)) = tokio::time::timeout(
                            Duration::from_secs(2),
                            cb_sess.rpc(RpcRequest::ClipboardSet {
                                text,
                                source: ActionSource::HumanGui,
                            }),
                        )
                        .await
                        {
                            let _ = cb_app.emit(
                                "zerotwo://clipboard-synced",
                                ClipboardSyncedPayload {
                                    direction: "to_remote",
                                    chars,
                                },
                            );
                        }
                    }
                    ClipboardSyncAction::PullRemoteToLocal(raw_text) => {
                        let check = sanitize_inbound_remote_clipboard(&raw_text);
                        if let Some(malicious_sig) = check.blocked_malicious_payload {
                            let _ = cb_app.emit(
                                "zerotwo://security-alert",
                                SecurityAlertPayload {
                                    message: format!(
                                        "🛡️ 已拦截远端剪贴板疑似恶意终端载荷 ({malicious_sig}) 自动写入本机！"
                                    ),
                                },
                            );
                        } else if !check.sanitized.is_empty() {
                            if check.stripped_chars > 0 {
                                *cb_state.last_synced_clipboard.lock() = check.sanitized.clone();
                                let _ = cb_app.emit(
                                    "zerotwo://security-alert",
                                    SecurityAlertPayload {
                                        message: format!(
                                            "🛡️ 已自动剥离远端剪贴板中的 {} 个终端转义/隐形注入控制符",
                                            check.stripped_chars
                                        ),
                                    },
                                );
                            }
                            let clean_text = check.sanitized;
                            let chars = clean_text.chars().count();
                            let lock_write = cb_state.local_clipboard_lock.clone();
                            if let Ok(Ok(())) = tokio::task::spawn_blocking(move || {
                                write_local_os_clipboard(&lock_write, &clean_text)
                            })
                            .await
                            {
                                let _ = cb_app.emit(
                                    "zerotwo://clipboard-synced",
                                    ClipboardSyncedPayload {
                                        direction: "to_local",
                                        chars,
                                    },
                                );
                            }
                        }
                    }
                    ClipboardSyncAction::NoChange => {}
                }
            }
            tick = tick.wrapping_add(1);
            tokio::time::sleep(Duration::from_millis(400)).await;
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
        uni_media_task,
        event_poll_task,
        clipboard_task,
    });

    {
        let _guard = state.history_lock.lock();
        let mut entries = load_history_from(&state.history_path);
        upsert_history_list(&mut entries, &params, &info, zerotwo_proto::now_unix_ms());
        let _ = save_history_to(&state.history_path, &entries);
    }

    Ok(info)
}

#[tauri::command]
async fn list_connection_history(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<Vec<SavedConnectionEntry>, String> {
    let _guard = state.history_lock.lock();
    Ok(load_history_from(&state.history_path))
}

#[tauri::command]
async fn rename_connection_history(
    state: State<'_, Arc<ControllerAppState>>,
    id: String,
    alias: Option<String>,
) -> Result<Vec<SavedConnectionEntry>, String> {
    let _guard = state.history_lock.lock();
    let mut entries = load_history_from(&state.history_path);
    if let Some(item) = entries.iter_mut().find(|e| e.id == id) {
        item.alias = alias
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        save_history_to(&state.history_path, &entries)?;
    }
    Ok(entries)
}

#[tauri::command]
async fn toggle_pin_connection_history(
    state: State<'_, Arc<ControllerAppState>>,
    id: String,
) -> Result<Vec<SavedConnectionEntry>, String> {
    let _guard = state.history_lock.lock();
    let mut entries = load_history_from(&state.history_path);
    if let Some(item) = entries.iter_mut().find(|e| e.id == id) {
        item.pinned = !item.pinned;
        sort_and_trim_history(&mut entries);
        save_history_to(&state.history_path, &entries)?;
    }
    Ok(entries)
}

#[tauri::command]
async fn delete_connection_history(
    state: State<'_, Arc<ControllerAppState>>,
    id: String,
) -> Result<Vec<SavedConnectionEntry>, String> {
    let _guard = state.history_lock.lock();
    let mut entries = load_history_from(&state.history_path);
    entries.retain(|e| e.id != id);
    save_history_to(&state.history_path, &entries)?;
    Ok(entries)
}

#[tauri::command]
async fn clear_connection_history(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<Vec<SavedConnectionEntry>, String> {
    let _guard = state.history_lock.lock();
    let entries: Vec<SavedConnectionEntry> = Vec::new();
    save_history_to(&state.history_path, &entries)?;
    Ok(entries)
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
async fn send_remote_hotkey(
    state: State<'_, Arc<ControllerAppState>>,
    keys: Vec<String>,
) -> Result<(), String> {
    if keys.is_empty() {
        return Ok(());
    }
    let session = state.current_session()?;
    let _ = session
        .rpc(RpcRequest::KeyboardAction {
            command: KeyboardCommand::Hotkey { keys },
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn get_clipboard_sync_enabled(state: State<'_, Arc<ControllerAppState>>) -> bool {
    state.clipboard_sync_enabled.load(Ordering::Acquire)
}

#[tauri::command]
fn set_clipboard_sync_enabled(state: State<'_, Arc<ControllerAppState>>, enabled: bool) -> bool {
    state
        .clipboard_sync_enabled
        .store(enabled, Ordering::Release);
    enabled
}

#[tauri::command]
async fn sync_local_clipboard_to_remote(
    state: State<'_, Arc<ControllerAppState>>,
    force: bool,
) -> Result<usize, String> {
    if !force && !state.clipboard_sync_enabled.load(Ordering::Acquire) {
        return Ok(0);
    }
    let session = state.current_session()?;
    let lock = state.local_clipboard_lock.clone();
    let local_text = tokio::task::spawn_blocking(move || read_local_os_clipboard(&lock))
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    if local_text.is_empty() {
        return Ok(0);
    }
    {
        let mut last = state.last_synced_clipboard.lock();
        if !force && *last == local_text {
            return Ok(local_text.chars().count());
        }
        *last = local_text.clone();
    }
    let chars = local_text.chars().count();
    match session
        .rpc(RpcRequest::ClipboardSet {
            text: local_text,
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?
    {
        RpcResponse::ClipboardOk => Ok(chars),
        RpcResponse::Error { code, message } => Err(format!("[{code}] {message}")),
        other => Err(format!("unexpected response: {other:?}")),
    }
}

#[tauri::command]
fn get_allow_remote_clipboard_pull(state: State<'_, Arc<ControllerAppState>>) -> bool {
    state.allow_remote_clipboard_pull.load(Ordering::Acquire)
}

#[tauri::command]
fn set_allow_remote_clipboard_pull(
    state: State<'_, Arc<ControllerAppState>>,
    allowed: bool,
) -> bool {
    state
        .allow_remote_clipboard_pull
        .store(allowed, Ordering::Release);
    allowed
}

#[tauri::command]
fn get_controller_mcp_guard_mode(
    state: State<'_, Arc<ControllerAppState>>,
) -> McpControllerGuardMode {
    *state.mcp_guard_mode.lock()
}

#[tauri::command]
fn set_controller_mcp_guard_mode(
    state: State<'_, Arc<ControllerAppState>>,
    mode: McpControllerGuardMode,
) -> McpControllerGuardMode {
    *state.mcp_guard_mode.lock() = mode;
    if let Some(hub) = state.ipc_hub.lock().as_ref() {
        hub.set_guard_mode(mode);
    }
    if mode != McpControllerGuardMode::AskApproval {
        state.pending_mcp_approvals.lock().clear();
    }
    mode
}

#[tauri::command]
fn resolve_mcp_approval(
    state: State<'_, Arc<ControllerAppState>>,
    id: u64,
    decision: McpApprovalDecision,
) -> bool {
    if let Some(tx) = state.pending_mcp_approvals.lock().remove(&id) {
        tx.send(decision).is_ok()
    } else {
        false
    }
}

#[tauri::command]
async fn pull_remote_clipboard_to_local(
    app: AppHandle,
    state: State<'_, Arc<ControllerAppState>>,
    force: bool,
) -> Result<usize, String> {
    if !force
        && (!state.clipboard_sync_enabled.load(Ordering::Acquire)
            || !state.allow_remote_clipboard_pull.load(Ordering::Acquire))
    {
        return Ok(0);
    }
    let session = state.current_session()?;
    let remote_text = match session
        .rpc(RpcRequest::ClipboardGet)
        .await
        .map_err(|e| e.to_string())?
    {
        RpcResponse::ClipboardText { text } => text,
        RpcResponse::Error { code, message } => return Err(format!("[{code}] {message}")),
        other => return Err(format!("unexpected response: {other:?}")),
    };
    if remote_text.is_empty() {
        return Ok(0);
    }
    let check = sanitize_inbound_remote_clipboard(&remote_text);
    if check.sanitized.is_empty() {
        return Ok(0);
    }
    if check.stripped_chars > 0 || check.trimmed_exec_newline {
        let _ = app.emit(
            "zerotwo://security-alert",
            SecurityAlertPayload {
                message: "🛡️ 已在提取远端剪贴板时自动清除终端转义/尾部自动执行换行符".into(),
            },
        );
    }
    let clean_text = check.sanitized;
    {
        let mut last = state.last_synced_clipboard.lock();
        if !force && *last == clean_text {
            return Ok(clean_text.chars().count());
        }
        *last = clean_text.clone();
    }
    let chars = clean_text.chars().count();
    let lock = state.local_clipboard_lock.clone();
    tokio::task::spawn_blocking(move || write_local_os_clipboard(&lock, &clean_text))
        .await
        .map_err(|e| e.to_string())??;
    Ok(chars)
}

#[tauri::command]
async fn type_local_clipboard_to_remote(
    state: State<'_, Arc<ControllerAppState>>,
) -> Result<usize, String> {
    let session = state.current_session()?;
    let lock = state.local_clipboard_lock.clone();
    let local_text = tokio::task::spawn_blocking(move || read_local_os_clipboard(&lock))
        .await
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    if local_text.is_empty() {
        return Err("本机剪贴板当前为空".into());
    }
    let chars = local_text.chars().count();
    match session
        .rpc(RpcRequest::KeyboardAction {
            command: KeyboardCommand::TypeText {
                text: local_text,
                prefer_clipboard: false,
            },
            source: ActionSource::HumanGui,
        })
        .await
        .map_err(|e| e.to_string())?
    {
        RpcResponse::KeyboardOk => Ok(chars),
        RpcResponse::Error { code, message } => Err(format!("[{code}] {message}")),
        other => Err(format!("unexpected response: {other:?}")),
    }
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
            prefer_uni_stream: true,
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

const REMOTE_WIN_MIN_INNER_W: f64 = 520.0;
const REMOTE_WIN_MIN_INNER_H: f64 = 390.0;

pub(crate) fn compute_aspect_fitted_inner_size(
    remote_w: f64,
    remote_h: f64,
    scale: f64,
    max_avail_w: f64,
    max_avail_h: f64,
    min_w: f64,
    min_h: f64,
) -> (f64, f64) {
    let rw = remote_w.max(1.0);
    let rh = remote_h.max(1.0);
    let s = scale.clamp(0.25, 2.0);
    let mut w = rw * s;
    let mut h = rh * s;

    let max_w = max_avail_w.max(min_w);
    let max_h = max_avail_h.max(min_h);

    if w > max_w || h > max_h {
        let down = (max_w / w).min(max_h / h);
        w *= down;
        h *= down;
    }

    if w < min_w || h < min_h {
        let needed_up = (min_w / w).max(min_h / h);
        let allowed_up = (max_w / w).min(max_h / h);
        let up = needed_up.min(allowed_up).max(1.0);
        w *= up;
        h *= up;
    }

    (w.round().max(1.0), h.round().max(1.0))
}

#[tauri::command]
async fn fit_window_to_remote(
    window: tauri::WebviewWindow,
    remote_width: u32,
    remote_height: u32,
    scale: Option<f64>,
    center: Option<bool>,
) -> Result<(u32, u32), String> {
    if remote_width == 0 || remote_height == 0 {
        return Err("无效的远端显示器分辨率".into());
    }
    if window.is_fullscreen().unwrap_or(false) {
        let _ = window.set_fullscreen(false);
    }
    if window.is_maximized().unwrap_or(false) {
        let _ = window.unmaximize();
    }

    let sf = window.scale_factor().unwrap_or(1.0).max(0.5);
    let (chrome_w, chrome_h) = match (window.outer_size(), window.inner_size()) {
        (Ok(outer), Ok(inner)) => (
            (outer.width.saturating_sub(inner.width) as f64 / sf).clamp(0.0, 80.0),
            (outer.height.saturating_sub(inner.height) as f64 / sf).clamp(0.0, 120.0),
        ),
        _ => (0.0, 32.0),
    };

    let (mon_w, mon_h) = match window.current_monitor() {
        Ok(Some(mon)) => {
            let m_sf = mon.scale_factor().max(0.5);
            let sz = mon.size();
            (sz.width as f64 / m_sf, sz.height as f64 / m_sf)
        }
        _ => (1440.0, 900.0),
    };

    let max_avail_w = (mon_w * 0.90 - chrome_w).max(REMOTE_WIN_MIN_INNER_W);
    let max_avail_h = (mon_h * 0.86 - chrome_h).max(REMOTE_WIN_MIN_INNER_H);

    let (target_w, target_h) = compute_aspect_fitted_inner_size(
        remote_width as f64,
        remote_height as f64,
        scale.unwrap_or(1.0),
        max_avail_w,
        max_avail_h,
        REMOTE_WIN_MIN_INNER_W,
        REMOTE_WIN_MIN_INNER_H,
    );

    window
        .set_size(tauri::Size::Logical(tauri::LogicalSize::new(
            target_w, target_h,
        )))
        .map_err(|e| e.to_string())?;

    if center.unwrap_or(false) {
        let _ = window.center();
    }

    Ok((target_w as u32, target_h as u32))
}

#[tauri::command]
async fn ensure_launcher_window_size(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.is_fullscreen().unwrap_or(false) || window.is_maximized().unwrap_or(false) {
        return Ok(());
    }
    let sf = window.scale_factor().unwrap_or(1.0).max(0.5);
    if let Ok(inner) = window.inner_size() {
        let lw = inner.width as f64 / sf;
        let lh = inner.height as f64 / sf;
        if lw < 900.0 || lh < 600.0 {
            let _ = window.set_size(tauri::Size::Logical(tauri::LogicalSize::new(
                lw.max(1160.0),
                lh.max(760.0),
            )));
            let _ = window.center();
        }
    }
    Ok(())
}

#[tauri::command]
fn get_close_to_taskbar(state: State<'_, Arc<ControllerAppState>>) -> bool {
    state.close_to_taskbar.load(Ordering::Acquire)
}

#[tauri::command]
fn set_close_to_taskbar(state: State<'_, Arc<ControllerAppState>>, enabled: bool) -> bool {
    state.close_to_taskbar.store(enabled, Ordering::Release);
    enabled
}

#[tauri::command]
fn quit_application(app: AppHandle, state: State<'_, Arc<ControllerAppState>>) {
    state.explicit_quit.store(true, Ordering::Release);
    state.shutdown_all();
    app.exit(0);
}

#[tauri::command]
fn set_remote_session_menu_mode(app: AppHandle, in_session: bool) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use tauri::menu::Submenu;
        let menu = if in_session {
            let app_submenu = Submenu::with_items(
                &app,
                "ApusDesk",
                true,
                &[
                    &PredefinedMenuItem::hide(&app, Some("隐藏 ApusDesk"))
                        .map_err(|e| e.to_string())?,
                    &PredefinedMenuItem::separator(&app).map_err(|e| e.to_string())?,
                    &PredefinedMenuItem::quit(&app, Some("退出 ApusDesk"))
                        .map_err(|e| e.to_string())?,
                ],
            )
            .map_err(|e| e.to_string())?;
            Menu::with_items(&app, &[&app_submenu]).map_err(|e| e.to_string())?
        } else {
            Menu::default(&app).map_err(|e| e.to_string())?
        };
        app.set_menu(menu).map_err(|e| e.to_string())?;
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (app, in_session);
    }
    Ok(())
}

fn restore_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

fn setup_system_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, "show", "打开 ApusDesk 主界面", true, None::<&str>)?;
    let min_item = MenuItem::with_id(app, "minimize", "最小化到任务栏", true, None::<&str>)?;
    let hide_item = MenuItem::with_id(app, "hide_tray", "隐藏到系统托盘", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "彻底退出 ApusDesk", true, None::<&str>)?;

    let menu = Menu::with_items(app, &[&show_item, &min_item, &hide_item, &sep, &quit_item])?;

    let mut builder = TrayIconBuilder::new()
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("ApusDesk — 远程桌面控制运行中")
        .on_menu_event(|app_handle, event| match event.id.as_ref() {
            "show" => restore_main_window(app_handle),
            "minimize" => {
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.show();
                    let _ = win.minimize();
                }
            }
            "hide_tray" => {
                if let Some(win) = app_handle.get_webview_window("main") {
                    let _ = win.hide();
                }
            }
            "quit" => {
                let st = app_handle.state::<Arc<ControllerAppState>>();
                st.explicit_quit.store(true, Ordering::Release);
                st.shutdown_all();
                app_handle.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => {
                restore_main_window(tray.app_handle());
            }
            _ => {}
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    let _ = builder.build(app)?;
    Ok(())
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

    // On Windows, login auto-start (`--minimized`, or legacy `--background`) launches the GUI
    // minimized to the taskbar/tray rather than invisible headless mode. Pure headless mode runs
    // on non-Windows `--background` or explicit `--headless` / `daemon`.
    let start_minimized = raw_args.iter().any(|a| {
        a == "--minimized"
            || a == "--autostart"
            || (cfg!(target_os = "windows") && a == "--background")
    });
    let run_headless_daemon = raw_args.iter().any(|a| {
        a == "--headless" || a == "daemon" || (!cfg!(target_os = "windows") && a == "--background")
    });

    if run_headless_daemon {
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
            send_remote_hotkey,
            get_clipboard_sync_enabled,
            set_clipboard_sync_enabled,
            get_allow_remote_clipboard_pull,
            set_allow_remote_clipboard_pull,
            get_controller_mcp_guard_mode,
            set_controller_mcp_guard_mode,
            resolve_mcp_approval,
            sync_local_clipboard_to_remote,
            pull_remote_clipboard_to_local,
            type_local_clipboard_to_remote,
            release_all_inputs,
            request_keyframe,
            set_kill_switch,
            update_stream_quality,
            toggle_fullscreen,
            set_fullscreen_mode,
            fit_window_to_remote,
            ensure_launcher_window_size,
            list_connection_history,
            rename_connection_history,
            toggle_pin_connection_history,
            delete_connection_history,
            clear_connection_history,
            get_close_to_taskbar,
            set_close_to_taskbar,
            quit_application,
            set_remote_session_menu_mode,
        ])
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let st = window.state::<Arc<ControllerAppState>>();
                if st.close_to_taskbar.load(Ordering::Acquire)
                    && !st.explicit_quit.load(Ordering::Acquire)
                {
                    api.prevent_close();
                    let _ = window.minimize();
                }
            }
        })
        .setup(move |app| {
            let _ = setup_system_tray(app);
            if start_minimized && let Some(win) = app.get_webview_window("main") {
                let _ = win.minimize();
            }

            // Upgrade any legacy Windows `--background` HKCU Run entry to `--minimized`
            #[cfg(target_os = "windows")]
            if is_autostart_enabled() {
                let _ = set_autostart_enabled(true);
            }

            let st = app.state::<Arc<ControllerAppState>>().inner().clone();
            *st.app_handle.lock() = Some(app.handle().clone());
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
        let ep = ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate()?)?;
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
        let ep = ZeroTwoEndpoint::bind_client_only(0, NodeIdentity::generate()?)?;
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

    #[test]
    fn connection_history_deduplicates_preserves_alias_pins_and_persists() {
        let unique_id = format!("{}-{}", std::process::id(), zerotwo_proto::now_unix_ms());
        let hist_path = std::env::temp_dir().join(format!("apusdesk-hist-test-{unique_id}.json"));

        let mut list = Vec::new();
        let params_win = ConnectParams {
            mode: "direct".into(),
            ticket: None,
            direct_addr: Some("100.126.88.12:19020".into()),
            token: Some("secret1234567890".into()),
            fingerprint: None,
            rendezvous: true,
            mqtt_broker: None,
            fps: 60,
            max_dimension: 1280,
            quality: 72,
            codec: None,
            remember_secret: true,
        };
        let info_win = ConnectedSessionInfo {
            device_name: "CMCC-CLOUD-WIN".into(),
            remote_addr: "100.126.88.12:19020".into(),
            path_label: "Virtual Overlay (内置虚拟网)".into(),
            cert_fingerprint: "aa11bb22".into(),
            rtt_ms: 42,
            ipc_hub_path: "/tmp/hub.json".into(),
            system: None,
        };

        upsert_history_list(&mut list, &params_win, &info_win, 1_000);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].token.as_deref(), Some("secret1234567890"));

        // Set user alias and pin it
        list[0].alias = Some("移动云电脑".into());
        list[0].pinned = true;

        // Add a newer unpinned machine
        let params_mac = ConnectParams {
            mode: "direct".into(),
            ticket: None,
            direct_addr: Some("10.0.0.88:19020".into()),
            token: Some("dontsave".into()),
            fingerprint: None,
            rendezvous: true,
            mqtt_broker: None,
            fps: 60,
            max_dimension: 1280,
            quality: 72,
            codec: None,
            remember_secret: false,
        };
        let info_mac = ConnectedSessionInfo {
            device_name: "Mac-Studio".into(),
            remote_addr: "10.0.0.88:19020".into(),
            path_label: "LAN Direct".into(),
            cert_fingerprint: "cc33dd44".into(),
            rtt_ms: 2,
            ipc_hub_path: "/tmp/hub.json".into(),
            system: None,
        };
        upsert_history_list(&mut list, &params_mac, &info_mac, 2_000);
        assert_eq!(list.len(), 2);
        // Pinned entry stays at index 0 even though Mac-Studio has newer `last_connected_ms`!
        assert_eq!(list[0].alias.as_deref(), Some("移动云电脑"));
        // Unpinned entry with `remember_secret = false` must NOT persist token
        assert!(list[1].token.is_none());

        // Reconnect to CMCC-CLOUD-WIN: must deduplicate in-place AND preserve alias + pinned!
        upsert_history_list(&mut list, &params_win, &info_win, 3_000);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].alias.as_deref(), Some("移动云电脑"));
        assert!(list[0].pinned);
        assert_eq!(list[0].last_connected_ms, 3_000);

        save_history_to(&hist_path, &list).expect("persist history JSON");
        let reloaded = load_history_from(&hist_path);
        assert_eq!(reloaded, list);
        let _ = fs::remove_file(&hist_path);
    }

    #[test]
    fn compute_aspect_fitted_inner_size_preserves_ratio_and_bounds() {
        // 1. 4:3 remote (1024x768) at 100% on a 1440x900 laptop (max avail ~1290x740):
        // Height clamps to 740, width scales proportionally to 987 (987 / 740 ≈ 1.3338 = 4:3)
        let (w1, h1) =
            compute_aspect_fitted_inner_size(1024.0, 768.0, 1.0, 1290.0, 740.0, 520.0, 390.0);
        assert_eq!(h1, 740.0);
        assert_eq!(w1, 987.0);
        assert!(((w1 / h1) - (4.0 / 3.0)).abs() < 0.005);

        // 2. 4:3 remote (1024x768) at 100% on a 1920x1080 desktop (max avail ~1720x890):
        // Fits natively at exact 1:1 1024x768!
        let (w2, h2) =
            compute_aspect_fitted_inner_size(1024.0, 768.0, 1.0, 1720.0, 890.0, 520.0, 390.0);
        assert_eq!((w2, h2), (1024.0, 768.0));

        // 3. 4:3 remote (1024x768) at 50% mini preset (512x384 < min 520x390):
        // Scales up proportionally to exact 520x390 (still 4:3!) without breaking ratio
        let (w3, h3) =
            compute_aspect_fitted_inner_size(1024.0, 768.0, 0.5, 1290.0, 740.0, 520.0, 390.0);
        assert_eq!((w3, h3), (520.0, 390.0));
        assert!(((w3 / h3) - (4.0 / 3.0)).abs() < 0.001);

        // 4. 16:9 remote (1920x1080) at 75% compact preset (1440x810) clamped to 1280x740:
        let (w4, h4) =
            compute_aspect_fitted_inner_size(1920.0, 1080.0, 0.75, 1280.0, 740.0, 520.0, 390.0);
        assert_eq!((w4, h4), (1280.0, 720.0));
        assert!(((w4 / h4) - (16.0 / 9.0)).abs() < 0.001);
    }

    #[test]
    fn clipboard_reconciliation_syncs_bidirectionally_without_echo_loops() {
        let mut last = String::new();

        // 1. Initial connect with local clipboard non-empty -> pushes local clipboard to remote
        assert_eq!(
            reconcile_clipboard_pair(&mut last, Some("mac-secret-123"), Some("old-win-clip")),
            ClipboardSyncAction::PushLocalToRemote("mac-secret-123".into())
        );
        assert_eq!(last, "mac-secret-123");

        // 2. Subsequent poll after remote receives "mac-secret-123" -> NoChange (no echo loop!)
        assert_eq!(
            reconcile_clipboard_pair(&mut last, Some("mac-secret-123"), Some("mac-secret-123")),
            ClipboardSyncAction::NoChange
        );

        // 3. User copies new text on remote Windows host -> pulls to local Mac clipboard!
        assert_eq!(
            reconcile_clipboard_pair(
                &mut last,
                Some("mac-secret-123"),
                Some("来自云电脑的复制内容")
            ),
            ClipboardSyncAction::PullRemoteToLocal("来自云电脑的复制内容".into())
        );
        assert_eq!(last, "来自云电脑的复制内容");

        // 4. Subsequent poll once both clipboards match -> NoChange
        assert_eq!(
            reconcile_clipboard_pair(
                &mut last,
                Some("来自云电脑的复制内容"),
                Some("来自云电脑的复制内容")
            ),
            ClipboardSyncAction::NoChange
        );
    }
}
