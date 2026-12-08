//! Automatic zero-CLI controlled-agent hosting, persistent credentials, ticket export,
//! and cross-platform OS login auto-start (`HKCU\...\Run` on Windows, `LaunchAgents` on macOS).

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::process::Command;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use zerotwo_control::{
    HostStatusOverlayProcess, KillSwitch, check_platform_permissions,
    spawn_physical_kill_switch_monitor,
};
use zerotwo_net::{
    DEFAULT_PUBLIC_MQTT_BROKER, LanAdvertiseConfig, LanDiscoveryResponder, MqttRendezvousTransport,
    NodeIdentity, ZeroTwoEndpoint,
};
use zerotwo_proto::{
    AgentEventKind, CandidateAddr, CandidateKind, DEFAULT_AGENT_PORT, DEFAULT_LAN_DISCOVERY_PORT,
    PermissionLevel, now_unix_ms,
};

use crate::{AgentConfig, AgentCore, detect_hostname};

/// Default `~/.zerotwo` configuration directory.
pub fn default_config_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join(".zerotwo")
}

/// Load persistent 16-character pairing token from `path`, or create & save one (`0600` on Unix).
pub fn load_or_create_token(path: &Path) -> Result<String> {
    if path.exists() {
        let existing = fs::read_to_string(path)?.trim().to_string();
        if !existing.is_empty() {
            return Ok(existing);
        }
    }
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

/// Snapshot written to `~/.zerotwo/local_agent.json` whenever an agent (daemon or GUI-embedded) starts.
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
    /// Preferred direct `IP:Port` (Virtual Overlay IP first, then LAN IP, then first candidate).
    pub fn preferred_direct_addr(&self) -> Option<String> {
        self.candidates
            .iter()
            .find(|c| matches!(c.kind, CandidateKind::VirtualOverlay { .. }))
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

    // 1. Atomic JSON descriptor for ZeroTwo GUI / CLI coordination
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

    // 2. Human-readable connection summary file (`ZeroTwo-Connection-Info.txt`)
    let direct_line = desc
        .preferred_direct_addr()
        .unwrap_or_else(|| format!("127.0.0.1:{}", desc.bound_port));
    let summary = format!(
        "==================================================================\r\n\
         ZeroTwo Controlled-Side Agent Connection Info (Auto-Generated)\r\n\
         ==================================================================\r\n\
         Host Name         : {}\r\n\
         UDP Listen Port   : {}\r\n\
         P2P Rendezvous    : {}\r\n\
         Preferred IP:Port : {}\r\n\
         Pairing Token     : {}\r\n\
         TLS SHA-256 Pin   : {}\r\n\
         ------------------------------------------------------------------\r\n\
         P2P Connection Ticket (paste into ZeroTwo GUI -> P2P Ticket / STUN):\r\n\
         {}\r\n\
         ==================================================================\r\n",
        desc.hostname,
        desc.bound_port,
        if desc.rendezvous_enabled {
            "ENABLED (Automatic Cross-NAT Hole Punching)"
        } else {
            "Disabled"
        },
        direct_line,
        desc.pairing_token,
        desc.cert_fingerprint,
        desc.ticket,
    );

    let _ = fs::write(cfg_dir.join("ZeroTwo-Connection-Info.txt"), &summary);

    if write_beside_exe
        && let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        // Skip writing inside read-only/signed macOS `.app/Contents/MacOS` bundle directories
        let in_macos_bundle = exe_dir.to_string_lossy().contains(".app/Contents/MacOS");
        if !in_macos_bundle {
            let _ = fs::write(exe_dir.join("ZeroTwo-Connection-Info.txt"), &summary);
        }
    }
}

pub fn load_local_agent_descriptor() -> Option<LocalAgentDescriptor> {
    let bytes = fs::read(local_agent_descriptor_path()).ok()?;
    serde_json::from_slice(&bytes).ok()
}

// ---------------------------------------------------------------------------
// Cross-Platform Login Auto-Start (Windows HKCU\...\Run & macOS LaunchAgents)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
const WIN_RUN_REG_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(target_os = "windows")]
const WIN_RUN_VALUE_NAME: &str = "ZeroTwoAgent";

#[cfg(target_os = "macos")]
fn macos_launch_agent_plist_path() -> Option<PathBuf> {
    dirs::home_dir().map(|h| {
        h.join("Library")
            .join("LaunchAgents")
            .join("dev.darling.zerotwo.agent.plist")
    })
}

/// Resolve the preferred binary executable for background auto-start:
/// prefers sibling `zerotwo-daemon(.exe)` if co-located next to `ZeroTwo(.exe)`, otherwise `current_exe()`.
pub fn preferred_autostart_executable() -> Result<PathBuf> {
    let cur = std::env::current_exe().context("cannot determine current executable path")?;
    if let Some(dir) = cur.parent() {
        #[cfg(target_os = "windows")]
        let daemon_candidate = dir.join("zerotwo-daemon.exe");
        #[cfg(not(target_os = "windows"))]
        let daemon_candidate = dir.join("zerotwo-daemon");

        if daemon_candidate.is_file() {
            return Ok(daemon_candidate);
        }
    }
    Ok(cur)
}

/// Check whether OS login auto-start is currently registered for ZeroTwo Agent.
pub fn is_autostart_enabled() -> bool {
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

/// Enable or disable OS login silent background auto-start (`--background`).
pub fn set_autostart_enabled(enabled: bool) -> Result<bool> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if enabled {
            let exe = preferred_autostart_executable()?;
            let cmd_val = format!("\"{}\" --background", exe.display());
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
  <string>dev.darling.zerotwo.agent</string>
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
// Embedded / Background Agent Hosting Handle (Used by GUI & Headless Modes)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct HostedAgentOptions {
    pub port: u16,
    pub permission: PermissionLevel,
    pub enable_stun: bool,
    pub enable_rendezvous: bool,
    pub mqtt_broker: String,
    pub enable_lan_discovery: bool,
    pub discovery_port: u16,
    pub enable_overlay: bool,
    pub write_info_beside_exe: bool,
}

impl Default for HostedAgentOptions {
    fn default() -> Self {
        Self {
            port: DEFAULT_AGENT_PORT,
            permission: PermissionLevel::FullAccess,
            enable_stun: true,
            enable_rendezvous: true,
            mqtt_broker: DEFAULT_PUBLIC_MQTT_BROKER.to_string(),
            enable_lan_discovery: true,
            discovery_port: DEFAULT_LAN_DISCOVERY_PORT,
            enable_overlay: true,
            write_info_beside_exe: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostedAgentStatus {
    /// `"embedded"` (hosted inside current process) or `"external_daemon"` (attached to existing `:19020` daemon).
    pub mode: String,
    pub descriptor: LocalAgentDescriptor,
    pub preferred_addr: Option<String>,
    pub autostart_enabled: bool,
}

pub struct HostedAgentHandle {
    endpoint: ZeroTwoEndpoint,
    serve_task: JoinHandle<()>,
    hotkey_task: JoinHandle<()>,
    lan_responder: Option<LanDiscoveryResponder>,
    overlay_proc: Option<HostStatusOverlayProcess>,
}

impl HostedAgentHandle {
    /// Start an embedded background ZeroTwo Agent on `opts.port` (`19020`), or seamlessly attach
    /// to an already-running `zerotwo-daemon` if UDP `19020` is already bound on this host.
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
                // If an external `zerotwo-daemon` is already bound to `:19020`, read its live descriptor!
                if let Some(existing) = load_local_agent_descriptor() {
                    let preferred_addr = existing.preferred_direct_addr();
                    return Ok((
                        HostedAgentStatus {
                            mode: "external_daemon".to_string(),
                            descriptor: existing,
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
                            "Auto-hosted serverless X25519 rendezvous active on {} (room {})",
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

        let ep_for_serve = endpoint.clone();
        let serve_task = tokio::spawn(async move {
            core.serve_endpoint(ep_for_serve).await;
        });

        let preferred_addr = descriptor.preferred_direct_addr();
        let status = HostedAgentStatus {
            mode: "embedded".to_string(),
            descriptor,
            preferred_addr,
            autostart_enabled: is_autostart_enabled(),
        };

        Ok((
            status,
            Some(Self {
                endpoint,
                serve_task,
                hotkey_task,
                lan_responder,
                overlay_proc,
            }),
        ))
    }

    pub fn shutdown_sync(&mut self) {
        self.hotkey_task.abort();
        self.serve_task.abort();
        if let Some(resp) = self.lan_responder.take() {
            resp.shutdown();
        }
        self.endpoint
            .quinn_endpoint()
            .close(0u32.into(), b"hosted_agent_shutdown");
        let _ = self.overlay_proc.take();
    }

    pub async fn shutdown(mut self) {
        self.hotkey_task.abort();
        self.serve_task.abort();
        if let Some(resp) = self.lan_responder.take() {
            resp.shutdown();
        }
        self.endpoint
            .quinn_endpoint()
            .close(0u32.into(), b"hosted_agent_shutdown");
        if let Some(overlay) = self.overlay_proc.take() {
            overlay.shutdown().await;
        }
    }
}
