//! Unified controlled-agent hosting, hot-reloadable permissions/tokens, ticket export,
//! and cross-platform OS login auto-start (`HKCU\...\Run` on Windows, `LaunchAgents` on macOS).

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use zerotwo_control::{
    HostStatusOverlayProcess, KillSwitch, check_platform_permissions,
    spawn_physical_kill_switch_monitor,
};
use zerotwo_net::{
    DEFAULT_PUBLIC_MQTT_BROKER, LanAdvertiseConfig, LanDiscoveryResponder,
    MqttRendezvousTransport, NodeIdentity, PortMapStatus, VirtualMeshConfig, ZeroTwoEndpoint,
};
pub use zerotwo_net::{
    PersistedMeshSettings, legacy_zerotwo_mesh_settings_path, load_mesh_settings_from,
    load_persisted_mesh_settings, mesh_settings_path, save_mesh_settings_to,
    save_persisted_mesh_settings,
};
use zerotwo_proto::{
    AgentEventKind, CandidateAddr, CandidateKind, DEFAULT_AGENT_PORT, DEFAULT_LAN_DISCOVERY_PORT,
    OverlayProvider, PermissionLevel, QUIC_CLOSE_CODE_HOST_SHUTDOWN,
    QUIC_CLOSE_REASON_HOST_SHUTDOWN, now_unix_ms,
};

use crate::{AgentConfig, AgentCore, detect_hostname};

/// Default `~/.apusdesk` configuration directory (automatically migrating existing identity,
/// pairing token, and virtual mesh config from legacy `~/.zerotwo` on first launch).
pub fn default_config_dir() -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(std::env::temp_dir);
    let dir = home.join(".apusdesk");
    let legacy_dir = home.join(".zerotwo");
    if legacy_dir.is_dir() {
        let _ = fs::create_dir_all(&dir);
        for file_name in ["agent_identity.json", "agent_token", "mesh_settings.json"] {
            let dst = dir.join(file_name);
            let src = legacy_dir.join(file_name);
            if !dst.exists() && src.is_file() {
                let _ = fs::copy(&src, &dst);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
                }
            }
        }
    }
    dir
}

pub fn generate_and_save_token(path: &Path) -> Result<String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    let mut tok = String::with_capacity(16);
    for _ in 0..16 {
        let idx = rand::Rng::gen_range(&mut rng, 0..ALPHABET.len());
        tok.push(ALPHABET[idx] as char);
    }
    fs::write(path, &tok)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(tok)
}

/// Load persistent 16-character pairing token from `path`, or create & save one (`0600` on Unix).
pub fn load_or_create_token(path: &Path) -> Result<String> {
    if path.exists() {
        let existing = fs::read_to_string(path)?.trim().to_string();
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
    generate_and_save_token(path)
}

/// Snapshot written to `~/.zerotwo/local_agent.json` whenever an agent starts or updates its token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAgentDescriptor {
    pub pid: u32,
    pub hostname: String,
    pub bound_port: u16,
    pub pairing_token: String,
    pub cert_fingerprint: String,
    pub rendezvous_enabled: bool,
    pub rendezvous_room: String,
    pub symmetric_nat_hint: bool,
    pub screen_recording_granted: bool,
    pub accessibility_granted: bool,
    pub candidates: Vec<CandidateAddr>,
    pub ticket: String,
    pub updated_at_ms: u64,
}

impl LocalAgentDescriptor {
    /// Preferred direct `IP:Port`:
    /// 1. Built-in automatic Virtual IPv4 (`100.126.x.y:19020` — guaranteed cross-NAT connectivity!)
    /// 2. External Virtual Overlay IP (Tailscale / ZeroTier / EasyTier / WireGuard)
    /// 3. Physical LAN IP
    pub fn preferred_direct_addr(&self) -> Option<String> {
        self.candidates
            .iter()
            .find(|c| {
                matches!(
                    c.kind,
                    CandidateKind::VirtualOverlay {
                        provider: OverlayProvider::ZeroTwoMesh
                    }
                )
            })
            .or_else(|| {
                self.candidates
                    .iter()
                    .find(|c| matches!(c.kind, CandidateKind::VirtualOverlay { .. }))
            })
            .or_else(|| {
                self.candidates
                    .iter()
                    .find(|c| matches!(c.kind, CandidateKind::Lan))
            })
            .or_else(|| self.candidates.first())
            .map(|c| c.addr.to_string())
    }
}

pub fn local_agent_descriptor_path() -> PathBuf {
    default_config_dir().join("local_agent.json")
}

pub fn save_local_agent_artifacts(desc: &LocalAgentDescriptor, write_beside_exe: bool) {
    let cfg_dir = default_config_dir();
    let _ = fs::create_dir_all(&cfg_dir);

    let json_path = cfg_dir.join("local_agent.json");
    let tmp_path = cfg_dir.join("local_agent.json.tmp");
    if let Ok(bytes) = serde_json::to_vec_pretty(desc)
        && fs::write(&tmp_path, bytes).is_ok()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        let _ = fs::rename(&tmp_path, &json_path);
    }

    let direct_line = desc
        .preferred_direct_addr()
        .unwrap_or_else(|| format!("127.0.0.1:{}", desc.bound_port));
    let summary = format!(
        "==================================================================\r\n\
         ApusDesk 被控端连接信息（自动生成）\r\n\
         ==================================================================\r\n\
         主机名称          : {}\r\n\
         UDP 监听端口      : {}\r\n\
         P2P 跨网打洞监听  : {}\r\n\
         首选直连 IP:端口  : {}\r\n\
         配对密钥 (Token)  : {}\r\n\
         TLS 证书指纹      : {}\r\n\
         ------------------------------------------------------------------\r\n\
         P2P 连接码（复制粘贴到主控端 ApusDesk -> P2P 连接码打洞）：\r\n\
         {}\r\n\
         ==================================================================\r\n",
        desc.hostname,
        desc.bound_port,
        if desc.rendezvous_enabled {
            "已自动开启 (无服务器跨 NAT 打洞)"
        } else {
            "未开启"
        },
        direct_line,
        desc.pairing_token,
        desc.cert_fingerprint,
        desc.ticket,
    );

    let _ = fs::write(cfg_dir.join("ApusDesk-Connection-Info.txt"), &summary);

    if write_beside_exe
        && let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let in_macos_bundle = exe_dir.to_string_lossy().contains(".app/Contents/MacOS");
        if !in_macos_bundle {
            let _ = fs::write(exe_dir.join("ApusDesk-Connection-Info.txt"), &summary);
        }
    }
}

pub fn load_local_agent_descriptor() -> Option<LocalAgentDescriptor> {
    let bytes = fs::read(local_agent_descriptor_path()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn current_executable_string() -> String {
    std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "ApusDesk".to_string())
}

// ---------------------------------------------------------------------------
// Cross-Platform Login Auto-Start (Windows HKCU\...\Run & macOS LaunchAgents)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
const WIN_RUN_REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(target_os = "windows")]
const WIN_RUN_VALUE_NAME: &str = "ApusDeskAgent";
#[cfg(target_os = "windows")]
const LEGACY_WIN_RUN_VALUE_NAME: &str = "ZeroTwoAgent";

#[cfg(target_os = "macos")]
fn macos_launch_agent_plist_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| {
        h.join("Library")
            .join("LaunchAgents")
            .join("dev.darling.apusdesk.agent.plist")
    })
}

#[cfg(target_os = "macos")]
fn legacy_macos_launch_agent_plist_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| {
        h.join("Library")
            .join("LaunchAgents")
            .join("dev.darling.zerotwo.agent.plist")
    })
}

/// Resolve the current unified ZeroTwo executable path for OS login auto-start (`--background`).
pub fn preferred_autostart_executable() -> Result<PathBuf> {
    std::env::current_exe().context("cannot determine current executable path")
}

static AUTOSTART_STATUS_CACHE: Mutex<Option<(std::time::Instant, bool)>> = Mutex::new(None);

fn query_os_autostart_enabled() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new("reg")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["query", WIN_RUN_REG_KEY, "/v", WIN_RUN_VALUE_NAME])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(target_os = "macos")]
    {
        macos_launch_agent_plist_path()
            .map(|p| p.is_file())
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        false
    }
}

/// Check whether OS login auto-start is currently registered for ZeroTwo.
///
/// Caches the result for 60s (and invalidates immediately on `set_autostart_enabled`) so frequent
/// UI status polls never spawn background `reg.exe` processes on Windows.
pub fn is_autostart_enabled() -> bool {
    {
        let guard = AUTOSTART_STATUS_CACHE.lock();
        if let Some((at, enabled)) = *guard
            && at.elapsed() < Duration::from_secs(60)
        {
            return enabled;
        }
    }
    let actual = query_os_autostart_enabled();
    *AUTOSTART_STATUS_CACHE.lock() = Some((std::time::Instant::now(), actual));
    actual
}

/// Enable or disable OS login silent background auto-start (`--background`).
pub fn set_autostart_enabled(enabled: bool) -> Result<bool> {
    let result = set_autostart_enabled_inner(enabled)?;
    *AUTOSTART_STATUS_CACHE.lock() = Some((std::time::Instant::now(), result));
    Ok(result)
}

fn set_autostart_enabled_inner(enabled: bool) -> Result<bool> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = Command::new("reg")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "delete",
                WIN_RUN_REG_KEY,
                "/v",
                LEGACY_WIN_RUN_VALUE_NAME,
                "/f",
            ])
            .output();
        if enabled {
            let exe = preferred_autostart_executable()?;
            let cmd_val = format!("\"{}\" --minimized", exe.display());
            let out = Command::new("reg")
                .creation_flags(CREATE_NO_WINDOW)
                .args([
                    "add",
                    WIN_RUN_REG_KEY,
                    "/v",
                    WIN_RUN_VALUE_NAME,
                    "/t",
                    "REG_SZ",
                    "/d",
                    &cmd_val,
                    "/f",
                ])
                .output()
                .context("failed running reg.exe to configure Windows auto-start")?;
            if !out.status.success() {
                anyhow::bail!(
                    "reg add failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Ok(true)
        } else {
            let _ = Command::new("reg")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["delete", WIN_RUN_REG_KEY, "/v", WIN_RUN_VALUE_NAME, "/f"])
                .output();
            Ok(false)
        }
    }
    #[cfg(target_os = "macos")]
    {
        let plist_path = macos_launch_agent_plist_path()
            .ok_or_else(|| anyhow::anyhow!("cannot locate ~/Library/LaunchAgents"))?;
        if let Some(legacy_plist) = legacy_macos_launch_agent_plist_path()
            && legacy_plist.exists()
        {
            let _ = fs::remove_file(legacy_plist);
        }
        if enabled {
            let exe = preferred_autostart_executable()?;
            if let Some(parent) = plist_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let log_path = default_config_dir().join("agent-autostart.log");
            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>dev.darling.apusdesk.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>--background</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardErrorPath</key>
  <string>{}</string>
</dict>
</plist>
"#,
                exe.display(),
                log_path.display()
            );
            fs::write(&plist_path, plist)?;
            Ok(true)
        } else {
            if plist_path.exists() {
                let _ = fs::remove_file(&plist_path);
            }
            Ok(false)
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = enabled;
        Ok(false)
    }
}

// ---------------------------------------------------------------------------
// Integrated Controlled-Side Agent Host (Used by Unified ZeroTwo App)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct HostedAgentOptions {
    pub port: u16,
    pub permission: PermissionLevel,
    pub enable_stun: bool,
    pub enable_rendezvous: bool,
    pub mqtt_broker: String,
    pub mesh_key: String,
    pub enable_lan_discovery: bool,
    pub discovery_port: u16,
    pub enable_overlay: bool,
    pub write_info_beside_exe: bool,
}

impl Default for HostedAgentOptions {
    fn default() -> Self {
        let mesh = load_persisted_mesh_settings();
        let broker = mesh.effective_broker();
        Self {
            port: DEFAULT_AGENT_PORT,
            permission: PermissionLevel::FullAccess,
            enable_stun: true,
            enable_rendezvous: true,
            mqtt_broker: if broker.is_empty() {
                DEFAULT_PUBLIC_MQTT_BROKER.to_string()
            } else {
                broker
            },
            mesh_key: mesh.mesh_key,
            enable_lan_discovery: true,
            discovery_port: DEFAULT_LAN_DISCOVERY_PORT,
            enable_overlay: true,
            write_info_beside_exe: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostedAgentStatus {
    pub enabled: bool,
    /// `"integrated"` (hosted inside ZeroTwo), `"external_daemon"`, or `"paused"`.
    pub mode: String,
    pub permission: PermissionLevel,
    pub active_controllers: Vec<String>,
    pub local_kill_switch_tripped: bool,
    pub executable_path: String,
    pub descriptor: Option<LocalAgentDescriptor>,
    pub preferred_addr: Option<String>,
    pub autostart_enabled: bool,
}

impl HostedAgentStatus {
    pub fn paused(permission: PermissionLevel) -> Self {
        Self {
            enabled: false,
            mode: "paused".to_string(),
            permission,
            active_controllers: Vec::new(),
            local_kill_switch_tripped: false,
            executable_path: current_executable_string(),
            descriptor: None,
            preferred_addr: None,
            autostart_enabled: is_autostart_enabled(),
        }
    }
}

pub struct HostedAgentHandle {
    endpoint: ZeroTwoEndpoint,
    core: AgentCore,
    descriptor: Arc<Mutex<LocalAgentDescriptor>>,
    write_info_beside_exe: bool,
    serve_task: JoinHandle<()>,
    hotkey_task: JoinHandle<()>,
    heal_task: JoinHandle<()>,
    lan_responder: Option<LanDiscoveryResponder>,
    overlay_proc: Option<HostStatusOverlayProcess>,
    closed: AtomicBool,
}

impl HostedAgentHandle {
    /// Start the integrated controlled-side ZeroTwo Agent on `opts.port` (`19020`), or seamlessly
    /// attach if another ZeroTwo instance already holds UDP `19020`.
    pub async fn start_or_attach(
        opts: HostedAgentOptions,
    ) -> Result<(HostedAgentStatus, Option<Self>)> {
        let cfg_dir = default_config_dir();
        let identity = NodeIdentity::load_or_generate(&cfg_dir.join("agent_identity.json"))
            .context("failed loading or generating agent identity")?;
        let pairing_token = load_or_create_token(&cfg_dir.join("agent_token"))?;

        let endpoint = match ZeroTwoEndpoint::bind(opts.port, identity.clone()) {
            Ok(ep) => ep,
            Err(bind_err) => {
                if let Some(existing) = load_local_agent_descriptor() {
                    let preferred_addr = existing.preferred_direct_addr();
                    return Ok((
                        HostedAgentStatus {
                            enabled: true,
                            mode: "external_daemon".to_string(),
                            permission: opts.permission,
                            active_controllers: Vec::new(),
                            local_kill_switch_tripped: false,
                            executable_path: current_executable_string(),
                            descriptor: Some(existing),
                            preferred_addr,
                            autostart_enabled: is_autostart_enabled(),
                        },
                        None,
                    ));
                }
                return Err(bind_err).context(format!(
                    "failed binding UDP port {} and no existing local_agent.json found",
                    opts.port
                ));
            }
        };

        let bound_port = endpoint.bound_port()?;
        let hostname = detect_hostname();
        let mesh_cfg = VirtualMeshConfig::new(&opts.mqtt_broker, &opts.mesh_key);
        endpoint.set_virtual_mesh_config(mesh_cfg.clone());

        // Automatically mount ZeroTwo's built-in Virtual IPv4 (`100.126.x.y:19020`) BEFORE gathering candidates!
        if opts.enable_rendezvous {
            match endpoint
                .enable_builtin_virtual_ipv4_with_config(&mesh_cfg)
                .await
            {
                Ok(vaddr) => {
                    tracing::info!(
                        "Automatically mounted built-in Virtual Overlay IPv4: {} (broker {})",
                        vaddr,
                        mesh_cfg.broker
                    );
                }
                Err(e) => {
                    tracing::warn!("Built-in Virtual Overlay IPv4 mount skipped: {e:#}");
                }
            }
        }

        let (candidates, stun_report) = endpoint
            .gather_candidates(opts.enable_stun, None)
            .await
            .unwrap_or_default();
        let ticket = endpoint.build_ticket(&hostname, &pairing_token, candidates.clone());
        let encoded_ticket = ticket.encode()?;

        let mut rendezvous_active = false;
        if opts.enable_rendezvous {
            match MqttRendezvousTransport::connect(&opts.mqtt_broker, true).await {
                Ok(mqtt) => {
                    if endpoint
                        .spawn_rendezvous_responder(mqtt, hostname.clone(), opts.enable_stun)
                        .await
                        .is_ok()
                    {
                        rendezvous_active = true;
                        tracing::info!(
                            "Integrated serverless X25519 rendezvous active on {} (room {})",
                            opts.mqtt_broker,
                            identity.rendezvous_room
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        "Serverless MQTT rendezvous unavailable (direct/LAN still active): {e:#}"
                    );
                }
            }
        }

        let perms = check_platform_permissions();
        let descriptor = LocalAgentDescriptor {
            pid: std::process::id(),
            hostname: hostname.clone(),
            bound_port,
            pairing_token: pairing_token.clone(),
            cert_fingerprint: identity.fingerprint_hex.clone(),
            rendezvous_enabled: rendezvous_active,
            rendezvous_room: identity.rendezvous_room.clone(),
            symmetric_nat_hint: stun_report.symmetric_nat_hint,
            screen_recording_granted: perms.screen_recording_granted,
            accessibility_granted: perms.accessibility_granted,
            candidates,
            ticket: encoded_ticket,
            updated_at_ms: now_unix_ms(),
        };
        save_local_agent_artifacts(&descriptor, opts.write_info_beside_exe);

        let mut agent_cfg = AgentConfig::new(pairing_token, opts.permission, bound_port);
        agent_cfg.hostname = hostname.clone();
        agent_cfg.allow_ipv6 = endpoint.punch_socket().is_dual_stack_ipv6();

        let lan_responder = if opts.enable_lan_discovery {
            LanDiscoveryResponder::spawn(LanAdvertiseConfig {
                discovery_port: opts.discovery_port,
                device_name: hostname,
                quic_port: bound_port,
                cert_fingerprint: identity.fingerprint_hex,
                permission: opts.permission,
                allow_ipv6: agent_cfg.allow_ipv6,
            })
            .ok()
        } else {
            None
        };

        let kill_switch = KillSwitch::new();
        let core = AgentCore::new_native(agent_cfg, kill_switch.clone());
        let overlay_proc = if opts.enable_overlay {
            HostStatusOverlayProcess::spawn(core.subscribe_overlay_state())
        } else {
            None
        };

        let core_for_hotkey = core.clone();
        let ks_for_hotkey = kill_switch.clone();
        let hotkey_task = spawn_physical_kill_switch_monitor(kill_switch, move || {
            let reason = ks_for_hotkey.reason();
            core_for_hotkey.record_event(AgentEventKind::KillSwitchChanged {
                tripped: true,
                reason,
            });
            tracing::warn!("PHYSICAL EMERGENCY STOP (Ctrl+Alt+Esc) DETECTED — AI MCP frozen!");
        });

        let descriptor_arc = Arc::new(Mutex::new(descriptor));

        // Background self-healing & UPnP/NAT-PMP ticket-refresh daemon:
        // 1) As soon as background UPnP IGD / NAT-PMP / PCP finishes mapping on the home router,
        //    immediately refreshes `local_agent.json` & `ticket` with the public port forward!
        // 2) If the host booted offline (`--background` before Wi-Fi/DHCP came up) or suffered a
        //    startup broker timeout, automatically retries mounting built-in Virtual IPv4
        //    (`100.126.x.y`) and serverless rendezvous until online!
        let heal_ep = endpoint.clone();
        let heal_desc = descriptor_arc.clone();
        let heal_opts = opts.clone();
        let heal_host = detect_hostname();
        let heal_task = tokio::spawn(async move {
            let mut portmap_rx = heal_ep.port_mapper().map(|pm| pm.subscribe());
            let mut last_synced_map: Option<(std::net::Ipv4Addr, u16)> = None;

            let refresh_descriptor =
                |ep: &ZeroTwoEndpoint,
                 desc: &Arc<Mutex<LocalAgentDescriptor>>,
                 opts: &HostedAgentOptions,
                 rv_flag: Option<bool>,
                 fresh_cands: Vec<zerotwo_proto::CandidateAddr>,
                 fresh_stun: zerotwo_net::StunProbeReport| {
                    let mut d = desc.lock();
                    let rebuilt =
                        ep.build_ticket(&d.hostname, &d.pairing_token, fresh_cands.clone());
                    if let Ok(enc) = rebuilt.encode() {
                        d.ticket = enc;
                    }
                    d.candidates = fresh_cands;
                    d.symmetric_nat_hint = fresh_stun.symmetric_nat_hint;
                    if let Some(rv) = rv_flag {
                        d.rendezvous_enabled = rv;
                    }
                    d.updated_at_ms = now_unix_ms();
                    save_local_agent_artifacts(&d, opts.write_info_beside_exe);
                };

            let initial_status = portmap_rx
                .as_mut()
                .map(|rx| rx.borrow_and_update().clone());
            if let Some(PortMapStatus::Mapped(m)) = initial_status {
                let pair = (m.external_ip, m.external_port);
                last_synced_map = Some(pair);
                if let Ok((fresh_cands, fresh_stun)) =
                    heal_ep.gather_candidates(heal_opts.enable_stun, None).await
                {
                    refresh_descriptor(
                        &heal_ep,
                        &heal_desc,
                        &heal_opts,
                        None,
                        fresh_cands,
                        fresh_stun,
                    );
                }
            }

            let mut rv_mounted =
                !heal_opts.enable_rendezvous || heal_desc.lock().rendezvous_enabled;

            loop {
                let vip_mounted =
                    !heal_opts.enable_rendezvous || heal_ep.punch_socket().virtual_addr().is_some();
                let need_mesh_heal = !(vip_mounted && rv_mounted);

                if !need_mesh_heal && portmap_rx.is_none() {
                    break;
                }

                tokio::select! {
                    pm_changed = async {
                        match portmap_rx.as_mut() {
                            Some(rx) => rx.changed().await.is_ok(),
                            None => std::future::pending::<bool>().await,
                        }
                    } => {
                        if !pm_changed {
                            portmap_rx = None;
                            continue;
                        }
                        let maybe_mapped = portmap_rx.as_mut().and_then(|rx| match rx.borrow_and_update().clone() {
                            PortMapStatus::Mapped(m) => Some((m.external_ip, m.external_port)),
                            _ => None,
                        });
                        if let Some(pair) = maybe_mapped
                            && last_synced_map != Some(pair)
                        {
                            last_synced_map = Some(pair);
                            if let Ok((fresh_cands, fresh_stun)) =
                                heal_ep.gather_candidates(heal_opts.enable_stun, None).await
                            {
                                refresh_descriptor(
                                    &heal_ep,
                                    &heal_desc,
                                    &heal_opts,
                                    None,
                                    fresh_cands,
                                    fresh_stun,
                                );
                            }
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(6)), if need_mesh_heal => {
                        heal_ep.trigger_port_map_refresh();
                        let heal_mesh_cfg =
                            VirtualMeshConfig::new(&heal_opts.mqtt_broker, &heal_opts.mesh_key);
                        let mut changed = false;
                        if heal_ep.punch_socket().virtual_addr().is_none()
                            && heal_ep
                                .enable_builtin_virtual_ipv4_with_config(&heal_mesh_cfg)
                                .await
                                .is_ok()
                        {
                            changed = true;
                        }
                        if !rv_mounted
                            && let Ok(mqtt) =
                                MqttRendezvousTransport::connect(&heal_opts.mqtt_broker, true).await
                            && heal_ep
                                .spawn_rendezvous_responder(
                                    mqtt,
                                    heal_host.clone(),
                                    heal_opts.enable_stun,
                                )
                                .await
                                .is_ok()
                        {
                            rv_mounted = true;
                            changed = true;
                        }
                        if changed
                            && let Ok((fresh_cands, fresh_stun)) =
                                heal_ep.gather_candidates(heal_opts.enable_stun, None).await
                        {
                            refresh_descriptor(
                                &heal_ep,
                                &heal_desc,
                                &heal_opts,
                                Some(rv_mounted),
                                fresh_cands,
                                fresh_stun,
                            );
                        }
                    }
                }
            }
        });

        let ep_for_serve = endpoint.clone();
        let core_for_serve = core.clone();
        let serve_task = tokio::spawn(async move {
            core_for_serve.serve_endpoint(ep_for_serve).await;
        });

        let handle = Self {
            endpoint,
            core,
            descriptor: descriptor_arc,
            write_info_beside_exe: opts.write_info_beside_exe,
            serve_task,
            hotkey_task,
            heal_task,
            lan_responder,
            overlay_proc,
            closed: AtomicBool::new(false),
        };
        let status = handle.live_status();
        Ok((status, Some(handle)))
    }

    pub fn core(&self) -> &AgentCore {
        &self.core
    }

    pub fn endpoint(&self) -> &ZeroTwoEndpoint {
        &self.endpoint
    }

    pub fn live_status(&self) -> HostedAgentStatus {
        let desc = self.descriptor.lock().clone();
        let preferred_addr = desc.preferred_direct_addr();
        HostedAgentStatus {
            enabled: true,
            mode: "integrated".to_string(),
            permission: self.core.permission(),
            active_controllers: self.core.active_controller_names(),
            local_kill_switch_tripped: self.core.kill_switch().is_tripped(),
            executable_path: current_executable_string(),
            descriptor: Some(desc),
            preferred_addr,
            autostart_enabled: is_autostart_enabled(),
        }
    }

    pub fn set_permission(&self, level: PermissionLevel) -> HostedAgentStatus {
        self.core.set_permission(level);
        self.live_status()
    }

    pub fn regenerate_token(&self) -> Result<HostedAgentStatus> {
        let new_tok = generate_and_save_token(&default_config_dir().join("agent_token"))?;
        self.core.set_pairing_token(new_tok.clone());
        {
            let mut desc = self.descriptor.lock();
            let rebuilt =
                self.endpoint
                    .build_ticket(&desc.hostname, &new_tok, desc.candidates.clone());
            desc.pairing_token = new_tok;
            desc.ticket = rebuilt.encode()?;
            desc.updated_at_ms = now_unix_ms();
            save_local_agent_artifacts(&desc, self.write_info_beside_exe);
        }
        Ok(self.live_status())
    }

    pub fn shutdown_sync(&mut self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.heal_task.abort();
        self.hotkey_task.abort();
        self.serve_task.abort();
        if let Some(resp) = self.lan_responder.take() {
            resp.shutdown();
        }
        let closed_sessions = self.core.shutdown_active_sessions();
        self.endpoint.quinn_endpoint().close(
            QUIC_CLOSE_CODE_HOST_SHUTDOWN.into(),
            QUIC_CLOSE_REASON_HOST_SHUTDOWN,
        );
        if closed_sessions > 0 {
            // If invoked synchronously from the UI main thread (`RunEvent::Exit` / `Drop`) while
            // background multi-thread Tokio workers drive `quinn` & `MqttVirtualSwitchFabric`,
            // allow a brief 55ms flush window so `APPLICATION_CLOSE` (`0x0202`) hits the wire.
            let can_block_briefly = match tokio::runtime::Handle::try_current() {
                Ok(h) => h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread,
                Err(_) => true,
            };
            if can_block_briefly {
                std::thread::sleep(Duration::from_millis(55));
            }
        }
        self.endpoint.shutdown_port_mapping_sync();
        let _ = self.overlay_proc.take();
    }

    pub async fn shutdown(mut self) {
        self.closed.store(true, Ordering::Release);
        self.heal_task.abort();
        self.hotkey_task.abort();
        self.serve_task.abort();
        if let Some(resp) = self.lan_responder.take() {
            resp.shutdown();
        }
        self.endpoint.quinn_endpoint().close(
            QUIC_CLOSE_CODE_HOST_SHUTDOWN.into(),
            QUIC_CLOSE_REASON_HOST_SHUTDOWN,
        );
        self.core.graceful_shutdown().await;
        self.endpoint.shutdown_port_mapping().await;
        if let Some(overlay) = self.overlay_proc.take() {
            overlay.shutdown().await;
        }
    }
}

impl Drop for HostedAgentHandle {
    fn drop(&mut self) {
        self.shutdown_sync();
    }
}
