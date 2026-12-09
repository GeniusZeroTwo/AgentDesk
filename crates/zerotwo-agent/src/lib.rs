//! Controlled-side QUIC Agent core: authentication, permission levels (`ObserveOnly`,
//! `ControlInput`, `FullAccess`), Kill Switch enforcement, AI Co-Pilot event broadcasting,
//! asynchronous shell execution, chunked file I/O, and 60fps QUIC Datagram desktop streaming.

pub mod autohost;

use std::collections::VecDeque;
use std::io::SeekFrom;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use anyhow::Result;
use parking_lot::{Condvar, Mutex};
use quinn::Connection;
use tokio::fs::{self, OpenOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::process::Command as AsyncCommand;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use zerotwo_capture::{
    ALL_DIRTY_TILES_MASK, CaptureService, HardwareVideoEncoder, RgbaImage, compute_rgba_frame_hash,
    create_hardware_h264_encoder, detect_dirty_tile_mask, encode_rgba_rects_parallel,
    is_hardware_h264_available, merge_tile_mask_to_rects, split_fullscreen_into_parallel_bands,
    tighten_dirty_rects_mcu_aligned, win_fast_gdi::recycle_rgba_buffer,
};
use zerotwo_control::{
    ControlBackend, HostOverlayState, KillSwitch, NativeControlBackend, check_platform_permissions,
};
use zerotwo_net::{
    ZeroTwoEndpoint, constant_time_eq_hex, discover_local_candidates,
    expand_punch_targets_with_port_prediction, is_builtin_virtual_ipv4, normalize_socket_addr,
};
use zerotwo_proto::{
    ActionSource, AgentEvent, AgentEventKind, CandidateKind, CoordSpace, FastPointerDatagram,
    ImageFormat, KeyboardCommand, LiveMediaCodec, MediaRect, MouseCommand, PermissionLevel,
    RpcRequest, RpcResponse, SystemInfo, UniMediaFrame, now_unix_ms, read_frame, seq_is_newer,
    write_frame,
};

const MAX_EVENT_LOG: usize = 256;
const DEFAULT_SHELL_OUTPUT_CAP: usize = 64 * 1024;
const MAX_SHELL_OUTPUT_CAP: usize = 2 * 1024 * 1024;
const MAX_FILE_READ_CHUNK: usize = 16 * 1024 * 1024;

#[derive(Clone)]
pub struct AgentConfig {
    pub hostname: String,
    pub pairing_token: String,
    pub permission: PermissionLevel,
    pub bound_port: u16,
    pub allow_ipv6: bool,
}

impl AgentConfig {
    pub fn new(
        pairing_token: impl Into<String>,
        permission: PermissionLevel,
        bound_port: u16,
    ) -> Self {
        Self {
            hostname: detect_hostname(),
            pairing_token: pairing_token.into(),
            permission,
            bound_port,
            allow_ipv6: true,
        }
    }
}

pub fn detect_hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME")
        && !h.trim().is_empty()
    {
        return h.trim().to_string();
    }
    if let Ok(h) = std::env::var("COMPUTERNAME")
        && !h.trim().is_empty()
    {
        return h.trim().to_string();
    }
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "zerotwo-device".to_string())
}

#[derive(Debug, Default)]
struct EventRing {
    next_seq: u64,
    events: VecDeque<AgentEvent>,
}

impl EventRing {
    fn push(&mut self, kind: AgentEventKind) -> u64 {
        self.next_seq += 1;
        let seq = self.next_seq;
        if self.events.len() >= MAX_EVENT_LOG {
            self.events.pop_front();
        }
        self.events.push_back(AgentEvent {
            seq,
            timestamp_ms: now_unix_ms(),
            kind,
        });
        seq
    }

    fn poll_since(&self, since_seq: u64) -> (u64, Vec<AgentEvent>) {
        let items = self
            .events
            .iter()
            .filter(|e| e.seq > since_seq)
            .cloned()
            .collect();
        (self.next_seq, items)
    }
}

#[derive(Debug, Clone, Copy)]
struct LiveStreamSpec {
    enabled: bool,
    monitor_id: Option<u32>,
    fps: u8,
    max_dimension: u32,
    quality: u8,
    codec: LiveMediaCodec,
    prefer_uni_stream: bool,
}

impl Default for LiveStreamSpec {
    fn default() -> Self {
        Self {
            enabled: false,
            monitor_id: None,
            fps: 60,
            max_dimension: 3840,
            quality: 90,
            codec: LiveMediaCodec::Jpeg,
            prefer_uni_stream: false,
        }
    }
}

/// Shared state of the controlled-side ZeroTwo Agent.
#[derive(Clone)]
pub struct AgentCore {
    config: Arc<Mutex<AgentConfig>>,
    capture: CaptureService,
    control: Arc<dyn ControlBackend>,
    kill_switch: KillSwitch,
    events: Arc<Mutex<EventRing>>,
    active_peers: Arc<Mutex<Vec<(u32, String)>>>,
    next_session_id: Arc<AtomicU32>,
    overlay_tx: Arc<watch::Sender<HostOverlayState>>,
    host_endpoint: Arc<Mutex<Option<ZeroTwoEndpoint>>>,
}

impl AgentCore {
    pub fn new(
        config: AgentConfig,
        capture: CaptureService,
        control: Arc<dyn ControlBackend>,
        kill_switch: KillSwitch,
    ) -> Self {
        let mut initial_overlay = HostOverlayState {
            kill_switch_tripped: kill_switch.is_tripped(),
            kill_switch_reason: kill_switch.reason(),
            ..HostOverlayState::default()
        };
        initial_overlay.recompute_visibility();
        let (overlay_tx, _) = watch::channel(initial_overlay);

        Self {
            config: Arc::new(Mutex::new(config)),
            capture,
            control,
            kill_switch,
            events: Arc::new(Mutex::new(EventRing::default())),
            active_peers: Arc::new(Mutex::new(Vec::new())),
            next_session_id: Arc::new(AtomicU32::new(1)),
            overlay_tx: Arc::new(overlay_tx),
            host_endpoint: Arc::new(Mutex::new(None)),
        }
    }

    pub fn new_native(config: AgentConfig, kill_switch: KillSwitch) -> Self {
        Self::new(
            config,
            CaptureService::new_native(),
            Arc::new(NativeControlBackend::new()),
            kill_switch,
        )
    }

    pub fn kill_switch(&self) -> &KillSwitch {
        &self.kill_switch
    }

    pub fn capture(&self) -> &CaptureService {
        &self.capture
    }

    pub fn control(&self) -> &Arc<dyn ControlBackend> {
        &self.control
    }

    pub fn permission(&self) -> PermissionLevel {
        self.config.lock().permission
    }

    pub fn set_permission(&self, level: PermissionLevel) {
        self.config.lock().permission = level;
    }

    pub fn pairing_token(&self) -> String {
        self.config.lock().pairing_token.clone()
    }

    pub fn set_pairing_token(&self, token: impl Into<String>) {
        self.config.lock().pairing_token = token.into();
    }

    pub fn active_controller_names(&self) -> Vec<String> {
        self.active_peers
            .lock()
            .iter()
            .map(|(_, name)| name.clone())
            .collect()
    }

    /// Subscribe to real-time controlled-host floating status indicator bar updates.
    pub fn subscribe_overlay_state(&self) -> watch::Receiver<HostOverlayState> {
        self.overlay_tx.subscribe()
    }

    pub fn record_event(&self, kind: AgentEventKind) {
        self.overlay_tx.send_modify(|st| {
            match &kind {
                AgentEventKind::ClientAuthenticated { client_name, .. } => {
                    st.client_name = Some(client_name.clone());
                }
                AgentEventKind::AiToolInvoked { tool, .. } => {
                    st.last_ai_action = Some(tool.clone());
                }
                AgentEventKind::AiPointerTarget {
                    action,
                    logical_x,
                    logical_y,
                    ..
                } => {
                    st.last_ai_action = Some(format!("mouse:{action}@({logical_x},{logical_y})"));
                }
                AgentEventKind::KillSwitchChanged { tripped, reason } => {
                    st.kill_switch_tripped = *tripped;
                    st.kill_switch_reason = reason.clone();
                }
            }
            st.recompute_visibility();
        });
        self.events.lock().push(kind);
    }

    pub fn build_system_info(&self) -> SystemInfo {
        let cfg = self.config.lock().clone();
        let monitors = self.capture.list_monitors().unwrap_or_default();
        let virtual_ips = discover_local_candidates(cfg.bound_port, cfg.allow_ipv6)
            .into_iter()
            .filter(|c| matches!(c.kind, CandidateKind::VirtualOverlay { .. }))
            .collect();
        let perms = check_platform_permissions();

        SystemInfo {
            hostname: cfg.hostname,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            monitors,
            virtual_ips,
            permission: cfg.permission,
            kill_switch_tripped: self.kill_switch.is_tripped(),
            kill_switch_reason: self.kill_switch.reason(),
            screen_recording_granted: perms.screen_recording_granted,
            accessibility_granted: perms.accessibility_granted,
        }
    }

    /// Bind the listening `ZeroTwoEndpoint` so in-band `ExchangeP2pCandidates` RPCs can gather
    /// fresh STUN/LAN/IPv6 candidates and punch NAT pinholes from the exact listening UDP port.
    pub fn bind_endpoint(&self, endpoint: ZeroTwoEndpoint) {
        *self.host_endpoint.lock() = Some(endpoint);
    }

    /// Accept and serve incoming QUIC connections until the endpoint closes.
    pub async fn serve_endpoint(&self, endpoint: ZeroTwoEndpoint) {
        self.bind_endpoint(endpoint.clone());
        while let Some(incoming) = endpoint.accept().await {
            let core = self.clone();
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => core.serve_connection(conn).await,
                    Err(e) => tracing::debug!("incoming QUIC handshake failed: {e}"),
                }
            });
        }
    }

    /// Serve a single QUIC connection (Bi-Streams for RPC + Datagrams for 60fps media & fast mouse).
    pub async fn serve_connection(&self, conn: Connection) {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let authenticated = Arc::new(AtomicBool::new(false));
        let (stream_tx, stream_rx) = watch::channel(LiveStreamSpec::default());
        let keyframe_notify = Arc::new(Notify::new());
        let force_idr_pending = Arc::new(AtomicBool::new(true));

        // 1. Background task: receive fast human pointer QUIC Datagrams
        let dgram_conn = conn.clone();
        let dgram_auth = authenticated.clone();
        let dgram_core = self.clone();
        let dgram_task = tokio::spawn(async move {
            let mut highest_seq: Option<u32> = None;
            while let Ok(pkt) = dgram_conn.read_datagram().await {
                if !dgram_auth.load(Ordering::Acquire) {
                    continue;
                }
                if dgram_core.permission() < PermissionLevel::ControlInput {
                    continue;
                }
                if let Some(ptr) = FastPointerDatagram::decode(&pkt) {
                    if let Some(prev) = highest_seq
                        && !seq_is_newer(ptr.seq, prev)
                    {
                        continue;
                    }
                    highest_seq = Some(ptr.seq);
                    dgram_core
                        .control
                        .move_mouse_fast(ptr.logical_x, ptr.logical_y);
                }
            }
        });

        // 2. Background task: transmit live 60fps H.264 / JPEG / WebP desktop frames
        let media_conn = conn.clone();
        let is_virtual_relay =
            is_builtin_virtual_ipv4(normalize_socket_addr(conn.remote_address()).ip());
        let media_auth = authenticated.clone();
        let media_core = self.clone();
        let media_kf = keyframe_notify.clone();
        let media_force_idr = force_idr_pending.clone();
        let media_task = tokio::spawn(async move {
            let mut rx = stream_rx;
            let frame_seq = Arc::new(AtomicU32::new(1));
            let hw_encoder: Arc<Mutex<Option<Box<dyn HardwareVideoEncoder>>>> =
                Arc::new(Mutex::new(None));

            // State for legacy QUIC Datagram pipeline (`prefer_uni_stream = false`)
            let mut last_hash: Option<u64> = None;
            let mut last_motion_at = tokio::time::Instant::now();
            let mut last_tx_at = tokio::time::Instant::now();
            let mut sent_stationary_ultra = false;
            let mut stationary_h264_pframes: u8 = 0;

            loop {
                let spec = *rx.borrow_and_update();
                if !spec.enabled || !media_auth.load(Ordering::Acquire) {
                    *hw_encoder.lock() = None;
                    last_hash = None;
                    sent_stationary_ultra = false;
                    stationary_h264_pframes = 0;
                    if rx.changed().await.is_err() {
                        break;
                    }
                    continue;
                }
                if media_conn.close_reason().is_some() {
                    break;
                }

                // =========================================================================
                // Fast Path (`prefer_uni_stream = true`):
                // 3-Stage Overlapped Concurrent Pipeline (Capture Thread -> Parallel SIMD
                // Dirty-Rect / 4-Band Encoder -> Async QUIC Unidirectional Stream Sender)
                // =========================================================================
                if spec.prefer_uni_stream {
                    *hw_encoder.lock() = None;
                    run_overlapped_uni_media_pipeline(
                        media_conn.clone(),
                        is_virtual_relay,
                        media_auth.clone(),
                        media_core.capture.clone(),
                        &mut rx,
                        media_kf.clone(),
                        media_force_idr.clone(),
                        frame_seq.clone(),
                    )
                    .await;
                    if media_conn.close_reason().is_some() {
                        break;
                    }
                    continue;
                }

                let fps = spec.fps.clamp(1, 60);
                let interval = Duration::from_micros(1_000_000 / u64::from(fps));

                // =========================================================================
                // Legacy Path (`prefer_uni_stream = false`): QUIC Datagram Chunks
                // =========================================================================
                let started = tokio::time::Instant::now();

                let cap = media_core.capture.clone();
                let quic_mtu = media_conn.max_datagram_size();
                let enc_slot = hw_encoder.clone();
                let force_idr = media_force_idr.swap(false, Ordering::AcqRel);
                let prev_hash = if force_idr { None } else { last_hash };
                let settled_long_enough = last_motion_at.elapsed() >= Duration::from_millis(110);
                let due_idle_keepalive = last_tx_at.elapsed() >= Duration::from_millis(2200);
                let already_sharpened = sent_stationary_ultra;
                let cur_h264_pframes = stationary_h264_pframes;
                let frame_seq_next = frame_seq.load(Ordering::Relaxed);

                struct MediaCaptureStep {
                    hash: u64,
                    sharpened: bool,
                    h264_pframes: u8,
                    chunks: Vec<bytes::Bytes>,
                }

                let step_res =
                    tokio::task::spawn_blocking(move || -> Result<Option<MediaCaptureStep>> {
                        let want_hw_h264 = matches!(
                            spec.codec,
                            LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
                        );
                        let has_native_h264 =
                            want_hw_h264 && zerotwo_capture::is_hardware_h264_available();
                        let (_, resized_rgba) = cap.capture_raw_resized(
                            spec.monitor_id,
                            spec.max_dimension,
                            false,
                            want_hw_h264,
                        )?;
                        let cur_hash = compute_rgba_frame_hash(&resized_rgba);
                        let is_same = prev_hash == Some(cur_hash);

                        let mut effective_quality = spec.quality;
                        let mut next_sharpened = already_sharpened;
                        let mut next_pframes = cur_h264_pframes;

                        if !is_same {
                            next_sharpened = false;
                            next_pframes = 0;
                        } else if has_native_h264 {
                            // Hardware H.264: emit 3 ultra-small refining delta P-frames after motion
                            // stops before entering zero-bandwidth idle sleep.
                            if next_pframes < 3 {
                                next_pframes += 1;
                            } else if !due_idle_keepalive {
                                recycle_rgba_buffer(resized_rgba.into_raw());
                                return Ok(None);
                            }
                        } else if !already_sharpened && settled_long_enough {
                            // Intra-frame JPEG/WebP: deliver one Q97 razor-sharp stationary frame!
                            effective_quality = spec.quality.max(97);
                            next_sharpened = true;
                        } else if due_idle_keepalive {
                            effective_quality = spec.quality.max(95);
                        } else {
                            recycle_rgba_buffer(resized_rgba.into_raw());
                            return Ok(None);
                        }

                        let mut enc_guard = enc_slot.lock();
                        if force_idr && let Some(enc) = enc_guard.as_ref() {
                            enc.force_keyframe();
                        }
                        let chunks = cap.encode_rgba_to_datagram_chunks(
                            frame_seq_next,
                            &resized_rgba,
                            effective_quality,
                            spec.codec,
                            quic_mtu,
                            &mut enc_guard,
                        )?;
                        drop(enc_guard);
                        recycle_rgba_buffer(resized_rgba.into_raw());
                        Ok(Some(MediaCaptureStep {
                            hash: cur_hash,
                            sharpened: next_sharpened,
                            h264_pframes: next_pframes,
                            chunks,
                        }))
                    })
                    .await;

                if let Ok(Ok(Some(step))) = step_res {
                    if last_hash != Some(step.hash) {
                        last_motion_at = tokio::time::Instant::now();
                    }
                    last_hash = Some(step.hash);
                    sent_stationary_ultra = step.sharpened;
                    stationary_h264_pframes = step.h264_pframes;
                    last_tx_at = tokio::time::Instant::now();
                    frame_seq.fetch_add(1, Ordering::Relaxed);

                    let pace_burst = step.chunks.len() > 48;
                    for (idx, chunk) in step.chunks.into_iter().enumerate() {
                        if pace_burst && idx > 0 && idx % 36 == 0 {
                            tokio::time::sleep(Duration::from_micros(250)).await;
                        }
                        if media_conn.send_datagram(chunk).is_err() {
                            break;
                        }
                    }
                }

                let elapsed = started.elapsed();
                if elapsed < interval {
                    tokio::select! {
                        _ = tokio::time::sleep(interval - elapsed) => {}
                        _ = media_kf.notified() => {
                            last_hash = None;
                            sent_stationary_ultra = false;
                            stationary_h264_pframes = 0;
                        }
                        changed = rx.changed() => {
                            if changed.is_err() { break; }
                            last_hash = None;
                            sent_stationary_ultra = false;
                            stationary_h264_pframes = 0;
                            media_force_idr.store(true, Ordering::Release);
                        }
                    }
                }
            }
        });

        // 3. Foreground loop: accept concurrent QUIC Bidirectional RPC streams
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let core = self.clone();
            let auth_flag = authenticated.clone();
            let stream_tx = stream_tx.clone();
            let kf_notify = keyframe_notify.clone();
            let force_idr = force_idr_pending.clone();
            let peer_conn = conn.clone();
            let remote_addr = normalize_socket_addr(conn.remote_address());

            tokio::spawn(async move {
                let _ = send.set_priority(10);
                let req: RpcRequest = match read_frame(&mut recv).await {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::debug!("failed decoding RPC request from {remote_addr}: {e}");
                        return;
                    }
                };

                let is_auth_attempt = matches!(req, RpcRequest::Authenticate { .. });
                let resp = core
                    .dispatch_rpc(
                        session_id,
                        req,
                        remote_addr.to_string(),
                        &auth_flag,
                        &stream_tx,
                        &kf_notify,
                        &force_idr,
                    )
                    .await;
                let auth_rejected = is_auth_attempt
                    && matches!(&resp, RpcResponse::Error { code, .. } if code == "auth_failed");

                let _ = write_frame(&mut send, &resp).await;
                let _ = send.finish();

                if auth_rejected {
                    let _ = send.stopped().await;
                    peer_conn.close(1u32.into(), b"auth_failed");
                }
            });
        }

        dgram_task.abort();
        media_task.abort();
        if authenticated.load(Ordering::Acquire) {
            let (remaining_count, remaining_name) = {
                let mut peers = self.active_peers.lock();
                peers.retain(|(id, _)| *id != session_id);
                (peers.len(), peers.last().map(|(_, name)| name.clone()))
            };
            self.overlay_tx.send_modify(|st| {
                st.active_sessions = remaining_count;
                st.client_name = remaining_name;
                if st.active_sessions == 0 {
                    st.last_ai_action = None;
                }
                st.recompute_visibility();
            });
            if remaining_count == 0 {
                let ctrl = self.control.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    ctrl.release_all_inputs();
                })
                .await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_rpc(
        &self,
        session_id: u32,
        req: RpcRequest,
        remote_addr: String,
        authenticated: &AtomicBool,
        stream_tx: &watch::Sender<LiveStreamSpec>,
        keyframe_notify: &Notify,
        force_idr_pending: &AtomicBool,
    ) -> RpcResponse {
        // Gate all non-Authenticate calls until session is authenticated
        if let RpcRequest::Authenticate {
            pairing_token,
            client_name,
        } = req
        {
            let expected_tok = self.pairing_token();
            if constant_time_eq_hex(pairing_token.trim().as_bytes(), expected_tok.as_bytes()) {
                authenticated.store(true, Ordering::Release);
                let active_count = {
                    let mut peers = self.active_peers.lock();
                    if let Some(existing) = peers.iter_mut().find(|(id, _)| *id == session_id) {
                        existing.1 = client_name.clone();
                    } else {
                        peers.push((session_id, client_name.clone()));
                    }
                    peers.len()
                };
                self.overlay_tx.send_modify(|st| {
                    st.active_sessions = active_count;
                    st.client_name = Some(client_name.clone());
                    st.recompute_visibility();
                });
                self.record_event(AgentEventKind::ClientAuthenticated {
                    client_name,
                    remote_addr,
                });
                return RpcResponse::AuthOk {
                    system: self.build_system_info(),
                };
            } else {
                return RpcResponse::Error {
                    code: "auth_failed".into(),
                    message: "invalid pairing token".into(),
                };
            }
        }

        if !authenticated.load(Ordering::Acquire) {
            return RpcResponse::Error {
                code: "unauthorized".into(),
                message: "Authenticate handshake required before invoking RPC methods".into(),
            };
        }

        match req {
            RpcRequest::Authenticate { .. } => unreachable!(),
            RpcRequest::Ping { client_time_ms } => RpcResponse::Pong {
                client_time_ms,
                agent_time_ms: now_unix_ms(),
            },
            RpcRequest::GetSystemInfo => RpcResponse::SystemInfo(self.build_system_info()),

            RpcRequest::CaptureScreen {
                monitor_id,
                max_dimension,
                format,
                quality,
            } => {
                let cap = self.capture.clone();
                let max_dim = max_dimension.unwrap_or(1568);
                match tokio::task::spawn_blocking(move || {
                    cap.capture_frame(monitor_id, max_dim, format, quality, true, false)
                })
                .await
                {
                    Ok(Ok(frame)) => RpcResponse::ScreenFrame {
                        monitor_id: frame.monitor.id,
                        mime_type: frame.mime_type,
                        image_bytes: frame.bytes,
                        image_width: frame.image_width,
                        image_height: frame.image_height,
                        logical_x: frame.monitor.logical_x,
                        logical_y: frame.monitor.logical_y,
                        logical_width: frame.monitor.logical_width,
                        logical_height: frame.monitor.logical_height,
                        scale_factor: frame.monitor.scale_factor,
                    },
                    Ok(Err(e)) => err_resp("capture_failed", e),
                    Err(e) => err_resp("capture_join_error", e),
                }
            }

            RpcRequest::InspectUiTree {
                app_name,
                max_depth,
            } => {
                let ctrl = self.control.clone();
                match tokio::task::spawn_blocking(move || {
                    ctrl.inspect_ui_tree(app_name.as_deref(), max_depth)
                })
                .await
                {
                    Ok(Ok((app, title, nodes))) => RpcResponse::UiTree {
                        app_name: app,
                        window_title: title,
                        nodes,
                    },
                    Ok(Err(e)) => err_resp("ui_tree_failed", e),
                    Err(e) => err_resp("ui_tree_join_error", e),
                }
            }

            RpcRequest::ListWindows => {
                let ctrl = self.control.clone();
                match tokio::task::spawn_blocking(move || ctrl.list_windows()).await {
                    Ok(Ok(windows)) => RpcResponse::WindowList { windows },
                    Ok(Err(e)) => err_resp("window_list_failed", e),
                    Err(e) => err_resp("window_list_join_error", e),
                }
            }

            RpcRequest::MouseAction { command, source } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::ControlInput, source) {
                    return resp;
                }
                self.handle_mouse_action(command, source).await
            }

            RpcRequest::KeyboardAction { command, source } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::ControlInput, source) {
                    return resp;
                }
                if source == ActionSource::AiMcp {
                    let summary = match &command {
                        KeyboardCommand::TypeText { text, .. } => {
                            format!("type_text({} chars)", text.chars().count())
                        }
                        KeyboardCommand::KeyTap { key } => format!("key_tap({key})"),
                        KeyboardCommand::KeyState { key, pressed } => {
                            format!("key_state({key}, pressed={pressed})")
                        }
                        KeyboardCommand::Hotkey { keys } => format!("hotkey({})", keys.join("+")),
                    };
                    self.record_event(AgentEventKind::AiToolInvoked {
                        tool: "keyboard_input".into(),
                        summary,
                    });
                }
                let ctrl = self.control.clone();
                let res = tokio::task::spawn_blocking(move || match command {
                    KeyboardCommand::TypeText {
                        text,
                        prefer_clipboard,
                    } => ctrl.type_text(&text, prefer_clipboard),
                    KeyboardCommand::KeyTap { key } => ctrl.key_tap(&key),
                    KeyboardCommand::KeyState { key, pressed } => ctrl.key_state(&key, pressed),
                    KeyboardCommand::Hotkey { keys } => ctrl.hotkey(&keys),
                })
                .await;
                match res {
                    Ok(Ok(())) => RpcResponse::KeyboardOk,
                    Ok(Err(e)) => err_resp("keyboard_failed", e),
                    Err(e) => err_resp("keyboard_join_error", e),
                }
            }

            RpcRequest::FocusWindow {
                window_id,
                app_name,
                title_contains,
                source,
            } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::ControlInput, source) {
                    return resp;
                }
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiToolInvoked {
                        tool: "window_focus".into(),
                        summary: format!(
                            "app={:?} title={:?} id={:?}",
                            app_name, title_contains, window_id
                        ),
                    });
                }
                let ctrl = self.control.clone();
                match tokio::task::spawn_blocking(move || {
                    ctrl.focus_window(window_id, app_name.as_deref(), title_contains.as_deref())
                })
                .await
                {
                    Ok(Ok((app, title))) => RpcResponse::WindowFocused {
                        app_name: app,
                        title,
                    },
                    Ok(Err(e)) => err_resp("focus_window_failed", e),
                    Err(e) => err_resp("focus_window_join_error", e),
                }
            }

            RpcRequest::ClipboardGet => {
                if self.permission() < PermissionLevel::ControlInput {
                    return RpcResponse::Error {
                        code: "permission_denied".into(),
                        message: "ClipboardGet requires at least ControlInput permission".into(),
                    };
                }
                let ctrl = self.control.clone();
                match tokio::task::spawn_blocking(move || ctrl.clipboard_get()).await {
                    Ok(Ok(text)) => RpcResponse::ClipboardText { text },
                    Ok(Err(e)) => err_resp("clipboard_get_failed", e),
                    Err(e) => err_resp("clipboard_join_error", e),
                }
            }

            RpcRequest::ClipboardSet { text, source } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::ControlInput, source) {
                    return resp;
                }
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiToolInvoked {
                        tool: "clipboard_rw".into(),
                        summary: format!("write {} chars", text.chars().count()),
                    });
                }
                let ctrl = self.control.clone();
                match tokio::task::spawn_blocking(move || ctrl.clipboard_set(&text)).await {
                    Ok(Ok(())) => RpcResponse::ClipboardOk,
                    Ok(Err(e)) => err_resp("clipboard_set_failed", e),
                    Err(e) => err_resp("clipboard_join_error", e),
                }
            }

            RpcRequest::ExecShell {
                command,
                cwd,
                timeout_secs,
                max_output_bytes,
                source,
            } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::FullAccess, source) {
                    return resp;
                }
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiToolInvoked {
                        tool: "exec_shell".into(),
                        summary: truncate_utf8_str(&command, 100),
                    });
                }
                self.execute_shell(
                    &command,
                    cwd.as_deref(),
                    timeout_secs,
                    max_output_bytes.unwrap_or(DEFAULT_SHELL_OUTPUT_CAP),
                    source,
                )
                .await
            }

            RpcRequest::FileRead {
                path,
                offset,
                max_bytes,
            } => {
                if self.permission() < PermissionLevel::FullAccess {
                    return RpcResponse::Error {
                        code: "permission_denied".into(),
                        message: "FileRead requires FullAccess permission".into(),
                    };
                }
                self.read_file_chunk(&path, offset, max_bytes).await
            }

            RpcRequest::FileWrite {
                path,
                bytes,
                append,
                create_dirs,
                source,
            } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::FullAccess, source) {
                    return resp;
                }
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiToolInvoked {
                        tool: "fs_write".into(),
                        summary: format!("{path} ({} bytes)", bytes.len()),
                    });
                }
                self.write_file_chunk(&path, &bytes, append, create_dirs)
                    .await
            }

            RpcRequest::SetKillSwitch {
                tripped,
                reason,
                source,
            } => {
                if self.permission() < PermissionLevel::ControlInput {
                    return RpcResponse::Error {
                        code: "permission_denied".into(),
                        message: "SetKillSwitch requires at least ControlInput permission".into(),
                    };
                }
                if !tripped && source == ActionSource::AiMcp {
                    return RpcResponse::Error {
                        code: "kill_switch_locked".into(),
                        message: "AI MCP clients are forbidden from resetting the Emergency Kill Switch; a human operator must resume AI control".into(),
                    };
                }
                if tripped {
                    let why = reason
                        .clone()
                        .unwrap_or_else(|| "Emergency stop activated".to_string());
                    self.kill_switch.trip(why);
                } else {
                    self.kill_switch.reset();
                }
                let current_reason = self.kill_switch.reason();
                let current_tripped = self.kill_switch.is_tripped();
                self.record_event(AgentEventKind::KillSwitchChanged {
                    tripped: current_tripped,
                    reason: current_reason.clone(),
                });
                RpcResponse::KillSwitchState {
                    tripped: current_tripped,
                    reason: current_reason,
                }
            }

            RpcRequest::ConfigureLiveStream {
                enabled,
                monitor_id,
                fps,
                max_dimension,
                quality,
                codec,
                prefer_uni_stream,
            } => {
                let clamped_fps = fps.clamp(1, 60);
                force_idr_pending.store(true, Ordering::Release);
                let _ = stream_tx.send(LiveStreamSpec {
                    enabled,
                    monitor_id,
                    fps: clamped_fps,
                    max_dimension: max_dimension.clamp(320, 7680),
                    quality: quality.clamp(20, 100),
                    codec,
                    prefer_uni_stream,
                });
                RpcResponse::LiveStreamConfigured {
                    enabled,
                    fps: clamped_fps,
                }
            }

            RpcRequest::RequestKeyFrame => {
                force_idr_pending.store(true, Ordering::Release);
                keyframe_notify.notify_one();
                RpcResponse::KeyFrameRequested
            }

            RpcRequest::ReleaseAllInputs { source } => {
                if let Err(resp) = self.authorize_mutation(PermissionLevel::ControlInput, source) {
                    return resp;
                }
                let ctrl = self.control.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    ctrl.release_all_inputs();
                })
                .await;
                RpcResponse::InputsReleased
            }

            RpcRequest::PollEvents { since_seq } => {
                let (latest_seq, events) = self.events.lock().poll_since(since_seq);
                RpcResponse::Events { latest_seq, events }
            }

            RpcRequest::ExchangeP2pCandidates {
                controller_candidates,
            } => {
                let Some(ep) = self.host_endpoint.lock().clone() else {
                    return RpcResponse::P2pCandidates {
                        agent_candidates: Vec::new(),
                    };
                };
                let enable_stun = ep.punch_socket().is_virtual_network_relay();
                let direct_cands = ep.gather_direct_upgrade_candidates(enable_stun).await;

                // Immediately fire sustained simultaneous UDP hole-punch probes (including sequential
                // CGNAT port prediction `[port - 6 ..= port + 36]`) from our listening UDP port toward
                // the controller's direct candidates so NAT pinholes open before QUIC Initial arrives!
                let punch_targets =
                    expand_punch_targets_with_port_prediction(&controller_candidates);
                if !punch_targets.is_empty() {
                    let sock = ep.punch_socket().clone();
                    tokio::spawn(async move {
                        sock.send_hole_punch_burst(&punch_targets, 35, Duration::from_millis(65))
                            .await;
                    });
                }

                RpcResponse::P2pCandidates {
                    agent_candidates: direct_cands,
                }
            }
        }
    }

    #[allow(clippy::result_large_err)]
    fn authorize_mutation(
        &self,
        required: PermissionLevel,
        source: ActionSource,
    ) -> std::result::Result<(), RpcResponse> {
        let current_perm = self.permission();
        if current_perm < required {
            return Err(RpcResponse::Error {
                code: "permission_denied".into(),
                message: format!(
                    "operation requires {:?} permission, but agent is running in {:?} mode",
                    required, current_perm
                ),
            });
        }
        if source == ActionSource::AiMcp
            && let Err(e) = self.kill_switch.ensure_armed_for_ai()
        {
            return Err(RpcResponse::Error {
                code: "kill_switch_tripped".into(),
                message: e.to_string(),
            });
        }
        Ok(())
    }

    fn resolve_coords(
        &self,
        x: f64,
        y: f64,
        space: CoordSpace,
        monitor_id: Option<u32>,
    ) -> Result<(Option<u32>, i32, i32)> {
        if !x.is_finite() || !y.is_finite() {
            anyhow::bail!("mouse coordinates must be finite numbers");
        }
        match space {
            CoordSpace::Screenshot => {
                let (mid, lx, ly) = self
                    .capture
                    .dpi_mapper()
                    .map_screenshot_to_logical(monitor_id, x, y)?;
                Ok((Some(mid), lx, ly))
            }
            CoordSpace::Logical => Ok((monitor_id, x.round() as i32, y.round() as i32)),
        }
    }

    async fn handle_mouse_action(
        &self,
        command: MouseCommand,
        source: ActionSource,
    ) -> RpcResponse {
        let ctrl = self.control.clone();
        match command {
            MouseCommand::Move {
                x,
                y,
                coord_space,
                monitor_id,
            } => {
                let (mid, lx, ly) = match self.resolve_coords(x, y, coord_space, monitor_id) {
                    Ok(v) => v,
                    Err(e) => return err_resp("coord_mapping_failed", e),
                };
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiPointerTarget {
                        monitor_id: mid,
                        logical_x: lx,
                        logical_y: ly,
                        action: "move".into(),
                    });
                }
                match tokio::task::spawn_blocking(move || ctrl.move_mouse(lx, ly)).await {
                    Ok(Ok(())) => RpcResponse::MouseOk {
                        mapped_logical_x: lx,
                        mapped_logical_y: ly,
                    },
                    Ok(Err(e)) => err_resp("mouse_move_failed", e),
                    Err(e) => err_resp("mouse_join_error", e),
                }
            }
            MouseCommand::Click {
                x,
                y,
                button,
                double,
                coord_space,
                monitor_id,
            } => {
                let (mid, lx, ly) = match self.resolve_coords(x, y, coord_space, monitor_id) {
                    Ok(v) => v,
                    Err(e) => return err_resp("coord_mapping_failed", e),
                };
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiPointerTarget {
                        monitor_id: mid,
                        logical_x: lx,
                        logical_y: ly,
                        action: if double {
                            format!("double_click({button:?})")
                        } else {
                            format!("click({button:?})")
                        },
                    });
                }
                match tokio::task::spawn_blocking(move || ctrl.mouse_click(lx, ly, button, double))
                    .await
                {
                    Ok(Ok(())) => RpcResponse::MouseOk {
                        mapped_logical_x: lx,
                        mapped_logical_y: ly,
                    },
                    Ok(Err(e)) => err_resp("mouse_click_failed", e),
                    Err(e) => err_resp("mouse_join_error", e),
                }
            }
            MouseCommand::ButtonState {
                x,
                y,
                button,
                pressed,
                coord_space,
                monitor_id,
            } => {
                let (mid, lx, ly) = match self.resolve_coords(x, y, coord_space, monitor_id) {
                    Ok(v) => v,
                    Err(e) => return err_resp("coord_mapping_failed", e),
                };
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiPointerTarget {
                        monitor_id: mid,
                        logical_x: lx,
                        logical_y: ly,
                        action: format!("button({button:?}, pressed={pressed})"),
                    });
                }
                match tokio::task::spawn_blocking(move || {
                    ctrl.mouse_button_state(lx, ly, button, pressed)
                })
                .await
                {
                    Ok(Ok(())) => RpcResponse::MouseOk {
                        mapped_logical_x: lx,
                        mapped_logical_y: ly,
                    },
                    Ok(Err(e)) => err_resp("mouse_button_failed", e),
                    Err(e) => err_resp("mouse_join_error", e),
                }
            }
            MouseCommand::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                button,
                coord_space,
                monitor_id,
            } => {
                let (_, fx, fy) = match self.resolve_coords(from_x, from_y, coord_space, monitor_id)
                {
                    Ok(v) => v,
                    Err(e) => return err_resp("coord_mapping_failed", e),
                };
                let (mid, tx, ty) = match self.resolve_coords(to_x, to_y, coord_space, monitor_id) {
                    Ok(v) => v,
                    Err(e) => return err_resp("coord_mapping_failed", e),
                };
                if source == ActionSource::AiMcp {
                    self.record_event(AgentEventKind::AiPointerTarget {
                        monitor_id: mid,
                        logical_x: tx,
                        logical_y: ty,
                        action: format!("drag({fx},{fy} -> {tx},{ty})"),
                    });
                }
                match tokio::task::spawn_blocking(move || ctrl.mouse_drag(fx, fy, tx, ty, button))
                    .await
                {
                    Ok(Ok(())) => RpcResponse::MouseOk {
                        mapped_logical_x: tx,
                        mapped_logical_y: ty,
                    },
                    Ok(Err(e)) => err_resp("mouse_drag_failed", e),
                    Err(e) => err_resp("mouse_join_error", e),
                }
            }
            MouseCommand::Scroll {
                delta_x,
                delta_y,
                x,
                y,
                coord_space,
                monitor_id,
            } => {
                let pos = match (x, y) {
                    (Some(px), Some(py)) => {
                        match self.resolve_coords(px, py, coord_space, monitor_id) {
                            Ok((mid, lx, ly)) => {
                                if source == ActionSource::AiMcp {
                                    self.record_event(AgentEventKind::AiPointerTarget {
                                        monitor_id: mid,
                                        logical_x: lx,
                                        logical_y: ly,
                                        action: format!("scroll({delta_x},{delta_y})"),
                                    });
                                }
                                Some((lx, ly))
                            }
                            Err(e) => return err_resp("coord_mapping_failed", e),
                        }
                    }
                    _ => None,
                };
                let (ret_x, ret_y) = pos.unwrap_or((0, 0));
                match tokio::task::spawn_blocking(move || ctrl.mouse_scroll(pos, delta_x, delta_y))
                    .await
                {
                    Ok(Ok(())) => RpcResponse::MouseOk {
                        mapped_logical_x: ret_x,
                        mapped_logical_y: ret_y,
                    },
                    Ok(Err(e)) => err_resp("mouse_scroll_failed", e),
                    Err(e) => err_resp("mouse_join_error", e),
                }
            }
        }
    }

    async fn execute_shell(
        &self,
        command_str: &str,
        cwd: Option<&str>,
        timeout_secs: u64,
        max_output_bytes: usize,
        source: ActionSource,
    ) -> RpcResponse {
        if command_str.trim().is_empty() {
            return RpcResponse::Error {
                code: "invalid_command".into(),
                message: "shell command cannot be empty".into(),
            };
        }

        let cap = max_output_bytes.clamp(512, MAX_SHELL_OUTPUT_CAP);
        let timeout_dur = Duration::from_secs(timeout_secs.clamp(1, 600));

        let mut cmd = if cfg!(target_os = "windows") {
            let mut c = AsyncCommand::new("powershell");
            c.args(["-NoProfile", "-NonInteractive", "-Command", command_str]);
            c
        } else {
            let mut c = AsyncCommand::new("sh");
            c.args(["-c", command_str]);
            #[cfg(unix)]
            {
                // Isolate the shell and all forked child processes into their own dedicated
                // process group so timeouts & Emergency Kill Switch terminate the entire tree!
                c.process_group(0);
            }
            c
        };

        if let Some(dir) = cwd
            && !dir.trim().is_empty()
        {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut ks_rx = self.kill_switch.subscribe();
        if source == ActionSource::AiMcp && self.kill_switch.is_tripped() {
            return RpcResponse::Error {
                code: "kill_switch_tripped".into(),
                message: "Operation aborted by local user before shell command started".into(),
            };
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return err_resp("shell_spawn_failed", e),
        };
        let child_pid = child.id();

        let stdout_pipe = child.stdout.take().expect("piped stdout");
        let stderr_pipe = child.stderr.take().expect("piped stderr");

        let mut out_task = tokio::spawn(read_capped_stream(stdout_pipe, cap));
        let mut err_task = tokio::spawn(read_capped_stream(stderr_pipe, cap));

        let mut timed_out = false;
        let mut aborted_by_ks = false;

        let status_res = tokio::select! {
            res = child.wait() => Some(res),
            _ = tokio::time::sleep(timeout_dur) => {
                timed_out = true;
                terminate_shell_process_tree(child_pid, &mut child).await;
                None
            }
            Ok(()) = ks_rx.changed(), if source == ActionSource::AiMcp => {
                if *ks_rx.borrow() {
                    aborted_by_ks = true;
                    terminate_shell_process_tree(child_pid, &mut child).await;
                    None
                } else {
                    Some(child.wait().await)
                }
            }
        };

        if aborted_by_ks {
            out_task.abort();
            err_task.abort();
            return RpcResponse::Error {
                code: "kill_switch_tripped".into(),
                message: "Operation aborted by local user while shell command was running".into(),
            };
        }

        let (stdout_bytes, out_trunc) = if timed_out {
            match tokio::time::timeout(Duration::from_millis(120), &mut out_task).await {
                Ok(res) => res.unwrap_or_default(),
                Err(_) => {
                    out_task.abort();
                    (Vec::new(), false)
                }
            }
        } else {
            out_task.await.unwrap_or_default()
        };

        let (stderr_bytes, err_trunc) = if timed_out {
            match tokio::time::timeout(Duration::from_millis(120), &mut err_task).await {
                Ok(res) => res.unwrap_or_default(),
                Err(_) => {
                    err_task.abort();
                    (Vec::new(), false)
                }
            }
        } else {
            err_task.await.unwrap_or_default()
        };

        let exit_code = match status_res {
            Some(Ok(st)) => st.code().unwrap_or(-1),
            Some(Err(e)) => return err_resp("shell_wait_failed", e),
            None => -1,
        };

        RpcResponse::ShellOutput {
            exit_code,
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
            timed_out,
            truncated: out_trunc || err_trunc,
        }
    }

    async fn read_file_chunk(&self, path: &str, offset: u64, max_bytes: usize) -> RpcResponse {
        let limit = max_bytes.clamp(1, MAX_FILE_READ_CHUNK);
        let mut file = match fs::File::open(path).await {
            Ok(f) => f,
            Err(e) => return err_resp("file_open_failed", format!("{path}: {e}")),
        };
        let meta = match file.metadata().await {
            Ok(m) => m,
            Err(e) => return err_resp("file_stat_failed", format!("{path}: {e}")),
        };
        let total_size = meta.len();
        if offset >= total_size {
            return RpcResponse::FileData {
                bytes: Vec::new(),
                total_size,
                eof: true,
            };
        }
        if let Err(e) = file.seek(SeekFrom::Start(offset)).await {
            return err_resp("file_seek_failed", e);
        }

        let to_read = ((total_size - offset) as usize).min(limit);
        let mut buf = vec![0u8; to_read];
        let mut read_total = 0usize;
        while read_total < to_read {
            match file.read(&mut buf[read_total..]).await {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(e) => return err_resp("file_read_failed", e),
            }
        }
        buf.truncate(read_total);
        let eof = offset + (read_total as u64) >= total_size;
        RpcResponse::FileData {
            bytes: buf,
            total_size,
            eof,
        }
    }

    async fn write_file_chunk(
        &self,
        path: &str,
        bytes: &[u8],
        append: bool,
        create_dirs: bool,
    ) -> RpcResponse {
        let p = PathBuf::from(path);
        if create_dirs
            && let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = fs::create_dir_all(parent).await
        {
            return err_resp("mkdir_failed", format!("{}: {e}", parent.display()));
        }

        let open_res = if append {
            OpenOptions::new().create(true).append(true).open(&p).await
        } else {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&p)
                .await
        };

        let mut file = match open_res {
            Ok(f) => f,
            Err(e) => return err_resp("file_open_write_failed", format!("{path}: {e}")),
        };
        if let Err(e) = file.write_all(bytes).await {
            return err_resp("file_write_failed", e);
        }
        let _ = file.flush().await;
        RpcResponse::FileWriteOk {
            bytes_written: bytes.len(),
        }
    }
}

async fn read_capped_stream<R: AsyncRead + Unpin>(mut reader: R, cap: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(cap.min(8192));
    let mut truncated = false;
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < cap {
                    let room = cap - out.len();
                    let take = room.min(n);
                    out.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
    }
    (out, truncated)
}

fn truncate_utf8_str(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

fn err_resp(code: &str, err: impl std::fmt::Display) -> RpcResponse {
    RpcResponse::Error {
        code: code.to_string(),
        message: err.to_string(),
    }
}

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

/// Kill the spawned shell AND all forked descendants in its process group / Windows job tree.
async fn terminate_shell_process_tree(child_pid: Option<u32>, child: &mut tokio::process::Child) {
    #[cfg(unix)]
    if let Some(pid) = child_pid
        && pid > 0
        && let Ok(pgid) = i32::try_from(pid)
    {
        // SAFETY: `child` was spawned with `.process_group(0)`, so `-pgid` targets only its own process group.
        unsafe {
            let _ = kill(-pgid, 9 /* SIGKILL */);
        }
    }

    #[cfg(windows)]
    if let Some(pid) = child_pid {
        let _ = AsyncCommand::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }

    let _ = child.kill().await;
}

struct OutboundUniFrame {
    wire_bytes: Vec<u8>,
    frame_permit: OwnedSemaphorePermit,
    base_kb_permit: OwnedSemaphorePermit,
}

struct UniEncodeStep {
    had_motion: bool,
    pending_sharpen: u64,
    h264_pframes: u8,
    candidate_canvas: Arc<RgbaImage>,
    wire_bytes: Vec<u8>,
}

struct PipelineCleanupGuard {
    stop_flag: Arc<AtomicBool>,
    slot_cvar: Arc<Condvar>,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for PipelineCleanupGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        self.slot_cvar.notify_all();
        for h in &self.handles {
            h.abort();
        }
    }
}

/// 3-Stage Overlapped Concurrent Desktop Media Pipeline (`prefer_uni_stream = true`):
/// - **Stage 1 (`apus-cap` OS Thread)**: Captures frames at target FPS into a 1-slot buffer
///   without ever waiting for DCT encoding or QUIC network writes.
/// - **Stage 2 (Parallel SIMD Dirty-Rect / 4-Band Encoder)**: Pops the latest raw frame immediately
///   (unblocking Stage 1 to capture Frame `N+1` concurrently!), runs 8x6 dirty-tile diffing and
///   multi-core AVX2/NEON `encode_rgba_rects_parallel`, and pushes encoded bytes to Stage 3.
/// - **Stage 3 (Concurrent QUIC Uni-Stream Sender)**: Transmits `ZTM2` frames with a `6 frames /
///   512 KB` in-flight window on Direct P2P/LAN (`2 frames / 56 KB` anti-bufferbloat window on
///   `100.126.x.y` MQTT relay fallback).
#[allow(clippy::too_many_arguments)]
async fn run_overlapped_uni_media_pipeline(
    media_conn: Connection,
    is_virtual_relay: bool,
    media_auth: Arc<AtomicBool>,
    capture: CaptureService,
    rx: &mut watch::Receiver<LiveStreamSpec>,
    media_kf: Arc<Notify>,
    media_force_idr: Arc<AtomicBool>,
    frame_seq: Arc<AtomicU32>,
) {
    let max_inflight_frames = if is_virtual_relay { 2 } else { 6 };
    let max_inflight_kb = if is_virtual_relay { 56u32 } else { 512u32 };
    let inflight_frames = Arc::new(Semaphore::new(max_inflight_frames));
    let inflight_kb = Arc::new(Semaphore::new(max_inflight_kb as usize));

    let initial_spec = *rx.borrow();
    let spec_shared = Arc::new(Mutex::new(initial_spec));
    let latest_raw: Arc<Mutex<Option<Arc<RgbaImage>>>> = Arc::new(Mutex::new(None));
    let slot_cvar = Arc::new(Condvar::new());
    let raw_ready_notify = Arc::new(Notify::new());
    let stop_flag = Arc::new(AtomicBool::new(false));
    let idle_streak = Arc::new(AtomicU32::new(0));
    let prev_canvas: Arc<Mutex<Option<Arc<RgbaImage>>>> = Arc::new(Mutex::new(None));

    let (tx_wire, mut rx_wire) = mpsc::channel::<OutboundUniFrame>(3);

    // Stage 1: Dedicated OS Capture Thread
    let cap_stop = stop_flag.clone();
    let cap_latest = latest_raw.clone();
    let cap_cvar = slot_cvar.clone();
    let cap_ready = raw_ready_notify.clone();
    let cap_spec = spec_shared.clone();
    let cap_idle = idle_streak.clone();
    let cap_svc = capture;
    let spawn_ok = std::thread::Builder::new()
        .name("apus-cap".into())
        .spawn(move || {
            loop {
                if cap_stop.load(Ordering::Acquire) {
                    break;
                }
                {
                    let mut slot = cap_latest.lock();
                    while !cap_stop.load(Ordering::Acquire) && slot.is_some() {
                        cap_cvar.wait_for(&mut slot, Duration::from_millis(20));
                    }
                    if cap_stop.load(Ordering::Acquire) {
                        break;
                    }
                }

                let tick_started = std::time::Instant::now();
                let spec = *cap_spec.lock();
                let fps = spec.fps.clamp(1, 60);
                let base_interval = Duration::from_micros(1_000_000 / u64::from(fps));
                let want_hw_h264 = matches!(
                    spec.codec,
                    LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
                );
                let effective_max_dim = if is_virtual_relay {
                    spec.max_dimension.min(1440)
                } else {
                    spec.max_dimension
                };

                if let Ok((_, raw_rgba)) = cap_svc.capture_raw_resized(
                    spec.monitor_id,
                    effective_max_dim,
                    false,
                    want_hw_h264,
                ) {
                    *cap_latest.lock() = Some(Arc::new(raw_rgba));
                    cap_ready.notify_one();
                } else {
                    std::thread::sleep(Duration::from_millis(25));
                    continue;
                }

                let streak = cap_idle.load(Ordering::Relaxed);
                let target_interval = if streak > 45 {
                    base_interval.max(Duration::from_millis(24))
                } else {
                    base_interval
                };
                let elapsed = tick_started.elapsed();
                if elapsed < target_interval {
                    std::thread::sleep(target_interval - elapsed);
                }
            }
        });

    if spawn_ok.is_err() {
        return;
    }

    // Stage 3: Concurrent QUIC Unidirectional Stream Sender
    let send_conn = media_conn.clone();
    let send_inflight_kb = inflight_kb.clone();
    let send_force_idr = media_force_idr.clone();
    let sender_handle = tokio::spawn(async move {
        while let Some(pkt) = rx_wire.recv().await {
            let kb_cap = max_inflight_kb.saturating_sub(1);
            let extra_kb = ((pkt.wire_bytes.len() / 1024) as u32)
                .saturating_sub(1)
                .min(kb_cap);
            let extra_permit = if extra_kb > 0 {
                send_inflight_kb
                    .clone()
                    .acquire_many_owned(extra_kb)
                    .await
                    .ok()
            } else {
                None
            };

            let frame_permit = pkt.frame_permit;
            let base_kb_permit = pkt.base_kb_permit;
            if let Ok(mut send) = send_conn.open_uni().await {
                // Lower priority (`-1`) than interactive control/input RPC streams (`10`) so human
                // clicks, keystrokes, and PLI requests never queue behind 180 KB video keyframes.
                let _ = send.set_priority(-1);
                if send.write_all(&pkt.wire_bytes).await.is_ok() && send.finish().is_ok() {
                    tokio::spawn(async move {
                        let _ =
                            tokio::time::timeout(Duration::from_millis(1200), send.stopped()).await;
                        drop(extra_permit);
                        drop(base_kb_permit);
                        drop(frame_permit);
                    });
                    continue;
                }
            }
            send_force_idr.store(true, Ordering::Release);
            drop(extra_permit);
            drop(base_kb_permit);
            drop(frame_permit);
            if send_conn.close_reason().is_some() {
                break;
            }
        }
    });

    // Stage 2: Parallel SIMD Dirty-Rect & 4-Band Encoder
    let enc_frames_sem = inflight_frames;
    let enc_kb_sem = inflight_kb;
    let enc_latest = latest_raw;
    let enc_cvar = slot_cvar.clone();
    let enc_ready = raw_ready_notify.clone();
    let enc_spec = spec_shared.clone();
    let enc_prev = prev_canvas.clone();
    let enc_force_idr = media_force_idr.clone();
    let enc_idle = idle_streak.clone();
    let enc_frame_seq = frame_seq;
    let encoder_handle = tokio::spawn(async move {
        let hw_encoder: Arc<Mutex<Option<Box<dyn HardwareVideoEncoder>>>> =
            Arc::new(Mutex::new(None));
        let mut pending_sharpen_mask: u64 = 0;
        let mut stationary_h264_pframes: u8 = 0;
        let mut last_motion_at = tokio::time::Instant::now();

        loop {
            let Ok(frame_permit) = enc_frames_sem.clone().acquire_owned().await else {
                break;
            };
            let Ok(base_kb_permit) = enc_kb_sem.clone().acquire_many_owned(1).await else {
                break;
            };

            let cur_arc = loop {
                let notified = enc_ready.notified();
                if let Some(img) = enc_latest.lock().take() {
                    enc_cvar.notify_one();
                    break img;
                }
                notified.await;
            };

            let spec = *enc_spec.lock();
            let enc_slot = hw_encoder.clone();
            let prev_slot = enc_prev.clone();
            let force_idr = enc_force_idr.swap(false, Ordering::AcqRel);
            let settled = last_motion_at.elapsed() >= Duration::from_millis(110);
            let cur_pending_sharpen = if force_idr { 0 } else { pending_sharpen_mask };
            let cur_h264_p = if force_idr {
                0
            } else {
                stationary_h264_pframes
            };
            let next_fid = enc_frame_seq.load(Ordering::Relaxed);

            let uni_res = tokio::task::spawn_blocking(move || -> Result<Option<UniEncodeStep>> {
                let want_hw_h264 = matches!(
                    spec.codec,
                    LiveMediaCodec::H264AnnexB | LiveMediaCodec::HevcAnnexB
                );
                let (img_w, img_h) = cur_arc.dimensions();
                let prev_opt = prev_slot.lock().clone();

                let is_reset = force_idr
                    || prev_opt
                        .as_ref()
                        .is_none_or(|p| p.dimensions() != (img_w, img_h));
                let dirty_mask = if is_reset {
                    ALL_DIRTY_TILES_MASK
                } else if let Some(prev) = prev_opt.as_ref() {
                    detect_dirty_tile_mask(prev, &cur_arc)
                } else {
                    ALL_DIRTY_TILES_MASK
                };

                // 1. Hardware H.264 over reliable QUIC Unidirectional Stream (zero lost P-frames!)
                if want_hw_h264 && is_hardware_h264_available() {
                    let mut enc_guard = enc_slot.lock();
                    if enc_guard.is_none()
                        && let Ok(enc) = create_hardware_h264_encoder()
                    {
                        *enc_guard = Some(enc);
                    }
                    if let Some(enc) = enc_guard.as_mut() {
                        let mut next_p = cur_h264_p;
                        if dirty_mask != 0 {
                            next_p = 0;
                        } else if next_p < 3 {
                            next_p += 1;
                        } else {
                            if let Ok(owned) = Arc::try_unwrap(cur_arc) {
                                recycle_rgba_buffer(owned.into_raw());
                            }
                            return Ok(None);
                        }
                        if is_reset {
                            enc.force_keyframe();
                        }
                        if let Ok((is_kf, annex_b)) = enc.encode_rgba_frame(&cur_arc) {
                            let frame = UniMediaFrame {
                                frame_id: next_fid,
                                codec: enc.codec(),
                                keyframe: is_kf,
                                stationary_sharpen: false,
                                width: img_w.min(u16::MAX as u32) as u16,
                                height: img_h.min(u16::MAX as u32) as u16,
                                rects: vec![MediaRect {
                                    x: 0,
                                    y: 0,
                                    w: img_w.min(u16::MAX as u32) as u16,
                                    h: img_h.min(u16::MAX as u32) as u16,
                                    data: annex_b,
                                }],
                            };
                            return Ok(Some(UniEncodeStep {
                                had_motion: dirty_mask != 0,
                                pending_sharpen: 0,
                                h264_pframes: next_p,
                                candidate_canvas: cur_arc,
                                wire_bytes: frame.encode(),
                            }));
                        }
                    }
                    *enc_guard = None;
                } else {
                    *enc_slot.lock() = None;
                }

                // 2. Multi-Core Parallel SIMD Dirty-Rect & 4-Band JPEG / Lossless WebP Pipeline
                let (img_fmt, wire_codec) = match spec.codec {
                    LiveMediaCodec::Webp => (ImageFormat::Webp, LiveMediaCodec::Webp),
                    _ => (ImageFormat::Jpeg, LiveMediaCodec::Jpeg),
                };
                let is_lossless = img_fmt == ImageFormat::Webp;
                let fullscreen_bands = if is_virtual_relay { 2 } else { 4 };

                if is_reset {
                    let init_q = if is_lossless {
                        100
                    } else if is_virtual_relay {
                        spec.quality.clamp(48, 60)
                    } else {
                        spec.quality.clamp(62, 84)
                    };
                    let bands =
                        split_fullscreen_into_parallel_bands(img_w, img_h, fullscreen_bands);
                    let out_rects = encode_rgba_rects_parallel(&cur_arc, &bands, img_fmt, init_q)?;
                    let frame = UniMediaFrame {
                        frame_id: next_fid,
                        codec: wire_codec,
                        keyframe: true,
                        stationary_sharpen: false,
                        width: img_w.min(u16::MAX as u32) as u16,
                        height: img_h.min(u16::MAX as u32) as u16,
                        rects: out_rects,
                    };
                    return Ok(Some(UniEncodeStep {
                        had_motion: true,
                        pending_sharpen: if is_lossless { 0 } else { ALL_DIRTY_TILES_MASK },
                        h264_pframes: 0,
                        candidate_canvas: cur_arc,
                        wire_bytes: frame.encode(),
                    }));
                }

                if dirty_mask != 0 {
                    let dirty_count = dirty_mask.count_ones();
                    if dirty_count > 34 {
                        let motion_q = if is_lossless {
                            100
                        } else {
                            spec.quality.clamp(58, 76)
                        };
                        let bands =
                            split_fullscreen_into_parallel_bands(img_w, img_h, fullscreen_bands);
                        let out_rects =
                            encode_rgba_rects_parallel(&cur_arc, &bands, img_fmt, motion_q)?;
                        let frame = UniMediaFrame {
                            frame_id: next_fid,
                            codec: wire_codec,
                            keyframe: true,
                            stationary_sharpen: false,
                            width: img_w.min(u16::MAX as u32) as u16,
                            height: img_h.min(u16::MAX as u32) as u16,
                            rects: out_rects,
                        };
                        return Ok(Some(UniEncodeStep {
                            had_motion: true,
                            pending_sharpen: if is_lossless { 0 } else { ALL_DIRTY_TILES_MASK },
                            h264_pframes: 0,
                            candidate_canvas: cur_arc,
                            wire_bytes: frame.encode(),
                        }));
                    }

                    let coarse_rects = merge_tile_mask_to_rects(dirty_mask, img_w, img_h);
                    let had_coarse_debt = (cur_pending_sharpen & dirty_mask) != 0;
                    let (patch_q, next_sharpen) = if is_lossless {
                        (100, 0)
                    } else if dirty_count <= 6 && !had_coarse_debt {
                        let sharp_local_q = if is_virtual_relay {
                            spec.quality.max(88)
                        } else {
                            spec.quality.max(92)
                        };
                        (sharp_local_q, cur_pending_sharpen)
                    } else if dirty_count <= 6 {
                        // Preserve prior coarse sharpen debt so full tiles still upgrade to Q96 4:4:4 after settling!
                        (spec.quality, cur_pending_sharpen)
                    } else {
                        (spec.quality.clamp(58, 76), cur_pending_sharpen | dirty_mask)
                    };

                    // For localized edits (typing, cursor, clock, button hover), tighten each merged
                    // tile down to its exact 16px-MCU-aligned changed pixel bounds (~90% fewer pixels!).
                    let tile_rects = if dirty_count <= 6
                        && let Some(prev) = prev_opt.as_ref()
                    {
                        let tight = tighten_dirty_rects_mcu_aligned(prev, &cur_arc, &coarse_rects);
                        if tight.is_empty() {
                            coarse_rects
                        } else {
                            tight
                        }
                    } else {
                        coarse_rects
                    };

                    let out_rects =
                        encode_rgba_rects_parallel(&cur_arc, &tile_rects, img_fmt, patch_q)?;
                    let frame = UniMediaFrame {
                        frame_id: next_fid,
                        codec: wire_codec,
                        keyframe: false,
                        stationary_sharpen: false,
                        width: img_w.min(u16::MAX as u32) as u16,
                        height: img_h.min(u16::MAX as u32) as u16,
                        rects: out_rects,
                    };
                    return Ok(Some(UniEncodeStep {
                        had_motion: true,
                        pending_sharpen: next_sharpen,
                        h264_pframes: 0,
                        candidate_canvas: cur_arc,
                        wire_bytes: frame.encode(),
                    }));
                }

                // Stationary settle pass: upgrade touched tiles to Q96 4:4:4 (or 16-tile Q88 chunks on relay)
                if cur_pending_sharpen != 0 && settled {
                    let (batch_mask, remaining_mask, sharp_q) = if is_virtual_relay {
                        let mut picked = 0u64;
                        let mut count = 0u32;
                        for bit_idx in 0..48 {
                            let bit = 1u64 << bit_idx;
                            if (cur_pending_sharpen & bit) != 0 {
                                picked |= bit;
                                count += 1;
                                if count >= 16 {
                                    break;
                                }
                            }
                        }
                        (picked, cur_pending_sharpen & !picked, spec.quality.max(88))
                    } else {
                        (cur_pending_sharpen, 0u64, spec.quality.max(96))
                    };
                    let tile_rects = merge_tile_mask_to_rects(batch_mask, img_w, img_h);
                    let out_rects =
                        encode_rgba_rects_parallel(&cur_arc, &tile_rects, img_fmt, sharp_q)?;
                    let frame = UniMediaFrame {
                        frame_id: next_fid,
                        codec: wire_codec,
                        keyframe: false,
                        stationary_sharpen: true,
                        width: img_w.min(u16::MAX as u32) as u16,
                        height: img_h.min(u16::MAX as u32) as u16,
                        rects: out_rects,
                    };
                    return Ok(Some(UniEncodeStep {
                        had_motion: false,
                        pending_sharpen: remaining_mask,
                        h264_pframes: 0,
                        candidate_canvas: cur_arc,
                        wire_bytes: frame.encode(),
                    }));
                }

                if let Ok(owned) = Arc::try_unwrap(cur_arc) {
                    recycle_rgba_buffer(owned.into_raw());
                }
                Ok(None)
            })
            .await;

            match uni_res {
                Ok(Ok(Some(step))) => {
                    if step.had_motion {
                        last_motion_at = tokio::time::Instant::now();
                    }
                    pending_sharpen_mask = step.pending_sharpen;
                    stationary_h264_pframes = step.h264_pframes;
                    let old_prev = enc_prev.lock().replace(step.candidate_canvas);
                    if let Some(old_arc) = old_prev
                        && let Ok(owned) = Arc::try_unwrap(old_arc)
                    {
                        recycle_rgba_buffer(owned.into_raw());
                    }
                    enc_idle.store(0, Ordering::Relaxed);
                    enc_frame_seq.fetch_add(1, Ordering::Relaxed);

                    if tx_wire
                        .send(OutboundUniFrame {
                            wire_bytes: step.wire_bytes,
                            frame_permit,
                            base_kb_permit,
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                _ => {
                    enc_idle.fetch_add(1, Ordering::Relaxed);
                    drop(base_kb_permit);
                    drop(frame_permit);
                }
            }
        }
    });

    let _cleanup = PipelineCleanupGuard {
        stop_flag,
        slot_cvar: slot_cvar.clone(),
        handles: vec![encoder_handle, sender_handle],
    };

    loop {
        tokio::select! {
            _ = media_conn.closed() => {
                break;
            }
            _ = media_kf.notified() => {
                media_force_idr.store(true, Ordering::Release);
                idle_streak.store(0, Ordering::Relaxed);
                slot_cvar.notify_all();
            }
            changed = rx.changed() => {
                if changed.is_err() {
                    break;
                }
                let next_spec = *rx.borrow_and_update();
                if !next_spec.enabled
                    || !next_spec.prefer_uni_stream
                    || !media_auth.load(Ordering::Acquire)
                {
                    break;
                }
                *spec_shared.lock() = next_spec;
                *prev_canvas.lock() = None;
                idle_streak.store(0, Ordering::Relaxed);
                media_force_idr.store(true, Ordering::Release);
                slot_cvar.notify_all();
            }
        }
    }
}
