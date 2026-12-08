//! `zerotwo-daemon`: Lightweight single-binary controlled-side P2P QUIC + AI MCP Agent.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use serde_json::json;
use tracing_subscriber::EnvFilter;
use zerotwo_agent::{AgentConfig, AgentCore, detect_hostname};
use zerotwo_control::{
    HostStatusOverlayProcess, INTERNAL_OVERLAY_HELPER_FLAG, KillSwitch, check_platform_permissions,
    init_platform_dpi_awareness, request_screen_capture_permission,
    run_native_overlay_helper_from_stdin, spawn_physical_kill_switch_monitor,
};
use zerotwo_net::{
    DEFAULT_PUBLIC_MQTT_BROKER, LanAdvertiseConfig, LanDiscoveryResponder, MqttRendezvousTransport,
    NodeIdentity, ZeroTwoEndpoint,
};
use zerotwo_proto::{
    AgentEventKind, CandidateKind, DEFAULT_AGENT_PORT, DEFAULT_LAN_DISCOVERY_PORT, PermissionLevel,
};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PermissionArg {
    Full,
    Input,
    Observe,
}

impl From<PermissionArg> for PermissionLevel {
    fn from(val: PermissionArg) -> Self {
        match val {
            PermissionArg::Full => PermissionLevel::FullAccess,
            PermissionArg::Input => PermissionLevel::ControlInput,
            PermissionArg::Observe => PermissionLevel::ObserveOnly,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "zerotwo-daemon",
    version,
    about = "ZeroTwo Controlled-Side P2P QUIC Remote Desktop & AI MCP Agent"
)]
struct Args {
    /// UDP port to bind for QUIC P2P, LAN, Virtual Overlay IP, and STUN hole punching (`0` = random).
    #[arg(short, long, default_value_t = DEFAULT_AGENT_PORT, env = "ZEROTWO_PORT")]
    port: u16,

    /// Pairing secret token required to authenticate sessions (auto-generated & persisted if omitted).
    #[arg(short, long, env = "ZEROTWO_TOKEN")]
    token: Option<String>,

    /// Maximum remote permission level granted to authenticated controllers.
    #[arg(long, value_enum, default_value_t = PermissionArg::Full, env = "ZEROTWO_PERMISSION")]
    permission: PermissionArg,

    /// Skip public STUN Binding probes (use for offline LAN / Virtual Overlay IP environments).
    #[arg(long)]
    no_stun: bool,

    /// Enable serverless X25519-encrypted MQTT rendezvous listener for automatic cross-NAT hole punching.
    #[arg(long)]
    rendezvous: bool,

    /// Public MQTT-over-TLS broker (`host:port`) used when `--rendezvous` is enabled.
    #[arg(long, default_value = DEFAULT_PUBLIC_MQTT_BROKER)]
    mqtt_broker: String,

    /// Trigger macOS system TCC dialog requesting Screen Recording permission at startup.
    #[arg(long)]
    request_permissions: bool,

    /// Path to persistent TLS + X25519 identity file.
    #[arg(long)]
    identity_file: Option<PathBuf>,

    /// Output startup ticket and discovered endpoints as single-line JSON on stdout.
    #[arg(long)]
    json: bool,

    /// Disable automatic local-network (LAN multicast/broadcast) zero-config device advertisement.
    #[arg(long)]
    no_lan_discovery: bool,

    /// UDP port used for LAN zero-config discovery queries (`19021` by default).
    #[arg(long, default_value_t = DEFAULT_LAN_DISCOVERY_PORT)]
    discovery_port: u16,

    /// Disable the native controlled-host top floating status indicator bar.
    #[arg(long)]
    no_overlay: bool,
}

fn default_config_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join(".zerotwo")
}

fn load_or_create_token(path: &Path) -> Result<String> {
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

fn main() -> Result<()> {
    // Must execute on the raw OS Main Thread before starting Tokio when running as the AppKit/Win32 overlay helper!
    if std::env::args().any(|a| a == INTERNAL_OVERLAY_HELPER_FLAG) {
        std::process::exit(run_native_overlay_helper_from_stdin());
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed building Tokio runtime")?
        .block_on(async_main())
}

async fn async_main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    init_platform_dpi_awareness();
    let args = Args::parse();

    if args.request_permissions {
        let _ = request_screen_capture_permission();
    }

    let cfg_dir = default_config_dir();
    let identity_path = args
        .identity_file
        .unwrap_or_else(|| cfg_dir.join("agent_identity.json"));
    let identity = NodeIdentity::load_or_generate(&identity_path)
        .context("failed loading or generating node identity")?;

    let pairing_token = match args.token {
        Some(t) if !t.trim().is_empty() => t.trim().to_string(),
        _ => load_or_create_token(&cfg_dir.join("agent_token"))?,
    };

    let endpoint = ZeroTwoEndpoint::bind(args.port, identity.clone())?;
    let bound_port = endpoint.bound_port()?;
    let hostname = detect_hostname();

    let (candidates, stun_report) = endpoint.gather_candidates(!args.no_stun, None).await?;
    let ticket = endpoint.build_ticket(&hostname, &pairing_token, candidates.clone());
    let encoded_ticket = ticket.encode()?;

    if args.rendezvous {
        match MqttRendezvousTransport::connect(&args.mqtt_broker, true).await {
            Ok(mqtt) => {
                endpoint
                    .spawn_rendezvous_responder(mqtt, hostname.clone(), !args.no_stun)
                    .await?;
                tracing::info!(
                    "Serverless X25519 rendezvous active on {} (room {})",
                    args.mqtt_broker,
                    identity.rendezvous_room
                );
            }
            Err(e) => {
                tracing::warn!("Failed connecting serverless MQTT rendezvous broker: {e:#}");
            }
        }
    }

    let perms = check_platform_permissions();

    if args.json {
        let payload = json!({
            "hostname": hostname,
            "bound_port": bound_port,
            "cert_fingerprint": identity.fingerprint_hex,
            "pairing_token": pairing_token,
            "permission": PermissionLevel::from(args.permission),
            "screen_recording_granted": perms.screen_recording_granted,
            "accessibility_granted": perms.accessibility_granted,
            "symmetric_nat_hint": stun_report.symmetric_nat_hint,
            "candidates": candidates,
            "ticket": encoded_ticket,
        });
        println!("{}", serde_json::to_string(&payload)?);
    } else {
        eprintln!("==================================================================");
        eprintln!("  ZeroTwo P2P QUIC + AI MCP Agent  |  Host: {hostname}");
        eprintln!("==================================================================");
        eprintln!("  UDP Listen Port   : {bound_port}");
        eprintln!(
            "  Permission Mode   : {:?}",
            PermissionLevel::from(args.permission)
        );
        eprintln!("  Pairing Token     : {pairing_token}");
        eprintln!("  TLS SHA-256 Pin   : {}", identity.fingerprint_hex);
        if cfg!(target_os = "macos") {
            eprintln!(
                "  macOS Permissions : ScreenRecording={} | Accessibility={}",
                if perms.screen_recording_granted {
                    "GRANTED"
                } else {
                    "MISSING (enable in System Settings)"
                },
                if perms.accessibility_granted {
                    "GRANTED"
                } else {
                    "MISSING (enable in System Settings)"
                }
            );
        }
        eprintln!("------------------------------------------------------------------");
        eprintln!("  Discovered P2P & Virtual Overlay Endpoints:");
        for c in &candidates {
            eprintln!("    - {:<34} {}", c.kind.display_label(), c.addr);
        }
        let virtual_cands: Vec<_> = candidates
            .iter()
            .filter(|c| matches!(c.kind, CandidateKind::VirtualOverlay { .. }))
            .collect();
        if !virtual_cands.is_empty() {
            eprintln!("------------------------------------------------------------------");
            eprintln!("  Virtual Overlay Direct Connect (Zero-Signaling / Symmetric-NAT Bypass):");
            for vc in virtual_cands {
                eprintln!(
                    "    zerotwo-cli --direct {} --token {} info",
                    vc.addr, pairing_token
                );
            }
        } else if stun_report.symmetric_nat_hint {
            eprintln!("  [!] Symmetric NAT detected on IPv4. If remote peer is also behind");
            eprintln!("      Symmetric NAT without IPv6, enable Tailscale/ZeroTier/EasyTier!");
        }
        eprintln!("------------------------------------------------------------------");
        eprintln!("  Connection Ticket:");
        println!("{encoded_ticket}");
        eprintln!("------------------------------------------------------------------");
        eprintln!("  MCP Client Config (Claude / Cursor / Antigravity):");
        eprintln!(
            r#"  {{
    "mcpServers": {{
      "zerotwo": {{
        "command": "zerotwo-cli",
        "args": ["--ticket", "{encoded_ticket}", "mcp"]
      }}
    }}
  }}"#
        );
        eprintln!("==================================================================");
    }

    let mut agent_cfg = AgentConfig::new(pairing_token, args.permission.into(), bound_port);
    agent_cfg.hostname = hostname.clone();
    agent_cfg.allow_ipv6 = endpoint.punch_socket().is_dual_stack_ipv6();

    let lan_responder = if !args.no_lan_discovery {
        match LanDiscoveryResponder::spawn(LanAdvertiseConfig {
            discovery_port: args.discovery_port,
            device_name: hostname,
            quic_port: bound_port,
            cert_fingerprint: identity.fingerprint_hex.clone(),
            permission: args.permission.into(),
            allow_ipv6: agent_cfg.allow_ipv6,
        }) {
            Ok(resp) => {
                tracing::info!(
                    "LAN zero-config auto-discovery active on UDP port {}",
                    resp.bound_port()
                );
                Some(resp)
            }
            Err(e) => {
                tracing::warn!("LAN zero-config discovery responder unavailable: {e:#}");
                None
            }
        }
    } else {
        None
    };

    let kill_switch = KillSwitch::new();
    let core = AgentCore::new_native(agent_cfg, kill_switch.clone());
    let overlay_proc = if !args.no_overlay {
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
            reason: reason.clone(),
        });
        tracing::warn!(
            "PHYSICAL EMERGENCY STOP (Ctrl+Alt+Esc) DETECTED ON LOCAL HOST — AI MCP control frozen!"
        );
    });

    tokio::select! {
        () = core.serve_endpoint(endpoint.clone()) => {}
        () = wait_for_termination_signal() => {
            tracing::info!("Shutting down ZeroTwo daemon...");
            endpoint.quinn_endpoint().close(0u32.into(), b"daemon_shutdown");
        }
    }
    hotkey_task.abort();
    if let Some(resp) = lan_responder {
        resp.shutdown();
    }
    if let Some(overlay) = overlay_proc {
        overlay.shutdown().await;
    }

    Ok(())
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
