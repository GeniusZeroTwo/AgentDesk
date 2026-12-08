(() => {
  const tauri = window.__TAURI__;
  const invoke = tauri ? tauri.core.invoke : async () => { throw new Error("Tauri runtime unavailable"); };
  const listen = tauri ? tauri.event.listen : async () => () => {};

  const state = {
    mode: "direct",
    connected: false,
    killSwitchTripped: false,
    monitors: [],
    monitor: { id: 0, logical_x: 0, logical_y: 0, logical_width: 1440, logical_height: 900 },
    framesThisSec: 0,
    aiTarget: null,
    hwDecoder: null,
    hwCodecConfigured: null,
    hwConsecutiveErrors: 0,
    h264AwaitingKeyframe: true,
    lastH264FrameId: null,
    lastPliSentAt: 0,
    lastPointerSentAt: 0,
    decodingFrame: false,
    pendingFrame: null,
    lastRenderedFrameId: null,
    heldKeys: new Set(),
    codeToHeldKey: new Map(),
    heldButtons: new Set(),
    lastLeftDown: null,
    pendingDoubleDown: null,
    suppressNextDblClick: false,
  };

  const el = (id) => document.getElementById(id);
  const desktopCanvas = el("desktop-canvas");
  const desktopCtx = desktopCanvas.getContext("2d", { alpha: false });
  const overlayCanvas = el("overlay-canvas");
  const overlayCtx = overlayCanvas.getContext("2d");

  function switchTab(mode) {
    state.mode = mode;
    const isDirect = mode === "direct";
    el("tab-direct").classList.toggle("active", isDirect);
    el("tab-ticket").classList.toggle("active", !isDirect);
    el("pane-direct").classList.toggle("hidden", !isDirect);
    el("pane-ticket").classList.toggle("hidden", isDirect);
  }

  // Mode switching: Virtual Overlay / LAN Direct IP vs P2P Ticket
  el("tab-direct").addEventListener("click", () => switchTab("direct"));
  el("tab-ticket").addEventListener("click", () => switchTab("ticket"));

  function selectedMonitorId() {
    const raw = el("monitor-select").value;
    if (raw !== "") {
      const parsed = Number(raw);
      if (Number.isFinite(parsed)) return parsed;
    }
    if (state.monitors.length > 0 && typeof state.monitor?.id === "number") {
      return state.monitor.id;
    }
    return null;
  }

  function selectedCodec() {
    const chosen = el("codec-select").value || "h264_annex_b";
    if (chosen === "h264_annex_b" && !("VideoDecoder" in window)) {
      return "jpeg";
    }
    return chosen;
  }

  function showError(msg) {
    const box = el("conn-error");
    if (!msg) {
      box.classList.add("hidden");
      box.textContent = "";
    } else {
      box.textContent = msg;
      box.classList.remove("hidden");
    }
  }

  function setKillSwitchUi(tripped) {
    state.killSwitchTripped = tripped;
    const btn = el("kill-switch-btn");
    const badge = el("status-badge");
    if (tripped) {
      btn.textContent = "RESUME AI CONTROL";
      btn.classList.add("armed-resume");
      badge.textContent = "AI HALTED (Kill Switch)";
      badge.className = "badge badge-halted";
    } else if (state.connected) {
      btn.textContent = "EMERGENCY STOP AI";
      btn.classList.remove("armed-resume");
      badge.textContent = "Connected";
      badge.className = "badge badge-ok";
    }
  }

  function pushAuditLine(text, isAiTarget = false) {
    const feed = el("audit-feed");
    if (feed.querySelector(".muted")) feed.innerHTML = "";
    const li = document.createElement("li");
    li.className = isAiTarget ? "audit-item ai-target" : "audit-item";
    const ts = new Date().toLocaleTimeString();
    li.textContent = `[${ts}] ${text}`;
    feed.prepend(li);
    while (feed.children.length > 40) {
      feed.removeChild(feed.lastChild);
    }
  }

  function stripSocketAddrPort(addrStr) {
    if (!addrStr) return "";
    if (addrStr.startsWith("[")) {
      const end = addrStr.indexOf("]");
      return end > 1 ? addrStr.slice(1, end) : addrStr;
    }
    const lastColon = addrStr.lastIndexOf(":");
    return lastColon > 0 ? addrStr.slice(0, lastColon) : addrStr;
  }

  function seqIsNewer(candidate, reference) {
    if (reference === null || reference === undefined) return true;
    const diff = (candidate - reference) >>> 0;
    return diff !== 0 && diff < 0x80000000;
  }

  function clearPendingDoubleDown() {
    if (state.pendingDoubleDown) {
      clearTimeout(state.pendingDoubleDown.timer);
      state.pendingDoubleDown = null;
    }
  }

  function flushPendingDoubleDown() {
    if (!state.pendingDoubleDown) return;
    const pending = state.pendingDoubleDown;
    clearTimeout(pending.timer);
    state.pendingDoubleDown = null;
    state.suppressNextDblClick = true;
    if (!state.connected || !el("human-control-toggle").checked) return;
    state.heldButtons.add("left");
    invoke("send_mouse_button", {
      monitorId: pending.monitorId,
      logicalX: pending.lx,
      logicalY: pending.ly,
      button: "left",
      pressed: true,
      double: false,
    }).catch(() => {});
  }

  function releaseAllHeldInputs() {
    clearPendingDoubleDown();
    state.suppressNextDblClick = false;
    const hadHeld = state.heldKeys.size > 0 || state.heldButtons.size > 0;
    state.heldKeys.clear();
    state.codeToHeldKey.clear();
    state.heldButtons.clear();
    if (state.connected && hadHeld) {
      invoke("release_all_inputs").catch(() => {});
    }
  }

  function closeHardwareDecoder() {
    if (state.hwDecoder) {
      try {
        if (state.hwDecoder.state !== "closed") {
          state.hwDecoder.close();
        }
      } catch (_) {}
      state.hwDecoder = null;
    }
    state.hwCodecConfigured = null;
    state.h264AwaitingKeyframe = true;
    state.lastH264FrameId = null;
  }

  function requestPliKeyframe() {
    if (!state.connected) return;
    const now = performance.now();
    if (now - state.lastPliSentAt < 120) return;
    state.lastPliSentAt = now;
    invoke("request_keyframe").catch(() => {});
  }

  function resetDisconnectedUi(reasonText = null) {
    clearPendingDoubleDown();
    state.suppressNextDblClick = false;
    state.heldKeys.clear();
    state.codeToHeldKey.clear();
    state.heldButtons.clear();
    state.hwConsecutiveErrors = 0;
    closeHardwareDecoder();
    state.connected = false;
    state.pendingFrame = null;
    state.lastRenderedFrameId = null;
    el("status-badge").textContent = "Disconnected";
    el("status-badge").className = "badge badge-idle";
    el("path-badge").textContent = "Path: —";
    el("codec-metric").textContent = "Codec: —";
    el("kill-switch-btn").disabled = true;
    el("disconnect-btn").classList.add("hidden");
    el("connect-btn").classList.remove("hidden");
    el("empty-overlay").classList.remove("hidden");
    if (reasonText) pushAuditLine(reasonText);
  }

  // Probe local Virtual Overlay IPs & IPC Hub path on startup
  async function initProbe() {
    try {
      const res = await invoke("probe_local_network");
      el("ipc-path-box").textContent = res.ipc_hub_path;
      const list = el("local-ips-list");
      list.innerHTML = "";
      if (!res.candidates || res.candidates.length === 0) {
        list.innerHTML = '<li class="muted">No external interfaces detected</li>';
      } else {
        for (const c of res.candidates) {
          const li = document.createElement("li");
          li.className = "ip-item";
          const kindLabel = c.kind.kind === "virtual_overlay"
            ? `Virtual (${c.kind.provider})`
            : c.kind.kind;
          const ipSpan = document.createElement("span");
          ipSpan.textContent = stripSocketAddrPort(c.addr);
          const kindSpan = document.createElement("span");
          kindSpan.className = "ip-kind";
          kindSpan.textContent = kindLabel;
          li.appendChild(ipSpan);
          li.appendChild(kindSpan);
          list.appendChild(li);
        }
      }
    } catch (e) {
      console.warn("probe_local_network:", e);
    }
  }

  // LAN Zero-Config Auto-Discovery
  async function scanLanPeers() {
    const btn = el("scan-lan-btn");
    const list = el("lan-peers-list");
    btn.disabled = true;
    btn.textContent = "Scanning...";
    try {
      const peers = await invoke("discover_lan_devices", { waitMs: 550 });
      list.innerHTML = "";
      if (!peers || peers.length === 0) {
        list.innerHTML = '<li class="muted">No LAN agents found (click Scan to retry)</li>';
      } else {
        for (const p of peers) {
          const li = document.createElement("li");
          li.className = "lan-peer-item";
          li.title = "Click to fill IP:Port and pin TLS SHA-256 certificate fingerprint";

          const top = document.createElement("div");
          top.className = "lan-peer-top";
          const nameSpan = document.createElement("span");
          nameSpan.textContent = p.device_name;
          const osSpan = document.createElement("span");
          osSpan.className = "ip-kind";
          osSpan.textContent = `${p.os}/${p.arch}`;
          top.appendChild(nameSpan);
          top.appendChild(osSpan);

          const sub = document.createElement("div");
          sub.className = "lan-peer-sub";
          sub.textContent = `${p.primary_addr} · TLS Pin ${p.cert_fingerprint.slice(0, 12)}…`;

          li.appendChild(top);
          li.appendChild(sub);
          li.addEventListener("click", () => {
            switchTab("direct");
            el("direct-addr").value = p.primary_addr;
            el("direct-fp").value = p.cert_fingerprint;
            showError(null);
            pushAuditLine(`Selected LAN agent '${p.device_name}' (${p.primary_addr}) with pinned mTLS fingerprint`);
            el("direct-token").focus();
          });
          list.appendChild(li);
        }
      }
    } catch (e) {
      list.innerHTML = '<li class="muted">LAN scan unavailable</li>';
      console.warn("discover_lan_devices:", e);
    } finally {
      btn.disabled = false;
      btn.textContent = "Scan";
    }
  }

  el("scan-lan-btn").addEventListener("click", scanLanPeers);

  // Connect / Disconnect
  el("connect-btn").addEventListener("click", async () => {
    showError(null);
    el("connect-btn").disabled = true;
    el("connect-btn").textContent = "Dialing QUIC...";
    try {
      closeHardwareDecoder();
      const info = await invoke("connect_session", {
        params: {
          mode: state.mode,
          ticket: el("ticket-input").value,
          direct_addr: el("direct-addr").value,
          token: el("direct-token").value,
          fingerprint: el("direct-fp").value,
          rendezvous: el("rendezvous-check").checked,
          mqtt_broker: null,
          fps: Number(el("fps-select").value),
          max_dimension: Number(el("res-select").value),
          quality: 72,
          codec: selectedCodec(),
        },
      });

      state.connected = true;
      state.lastRenderedFrameId = null;
      state.pendingFrame = null;
      state.h264AwaitingKeyframe = true;
      state.lastH264FrameId = null;

      const monSelect = el("monitor-select");
      monSelect.innerHTML = "";
      if (info.system && info.system.monitors && info.system.monitors.length > 0) {
        state.monitors = info.system.monitors;
        const primary = info.system.monitors.find((m) => m.is_primary) || info.system.monitors[0];
        state.monitor = primary;
        for (const m of info.system.monitors) {
          const opt = document.createElement("option");
          opt.value = String(m.id);
          opt.textContent = `${m.name} (${m.logical_width}x${m.logical_height} @ ${m.scale_factor}x)${m.is_primary ? " ★" : ""}`;
          if (m.id === primary.id) opt.selected = true;
          monSelect.appendChild(opt);
        }
      } else {
        state.monitors = [];
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "Primary Display";
        monSelect.appendChild(opt);
      }
      el("empty-overlay").classList.add("hidden");
      el("connect-btn").classList.add("hidden");
      el("disconnect-btn").classList.remove("hidden");
      el("kill-switch-btn").disabled = false;
      el("path-badge").textContent = `${info.device_name} · ${info.path_label}`;
      el("rtt-metric").textContent = `RTT: ${info.rtt_ms} ms`;
      el("ipc-path-box").textContent = info.ipc_hub_path;
      setKillSwitchUi(Boolean(info.system && info.system.kill_switch_tripped));
      pushAuditLine(`QUIC mTLS tunnel established via ${info.path_label} (${info.remote_addr})`);
    } catch (err) {
      showError(String(err));
    } finally {
      el("connect-btn").disabled = false;
      el("connect-btn").textContent = "Connect QUIC Tunnel";
    }
  });

  el("disconnect-btn").addEventListener("click", async () => {
    releaseAllHeldInputs();
    await invoke("disconnect_session").catch(() => {});
    resetDisconnectedUi("Disconnected by operator");
  });

  // Dynamic Display, Codec, FPS & Resolution tuning (camelCase args for Tauri v2 command binding)
  const onQualityChange = () => {
    const selectedMonId = selectedMonitorId();
    if (selectedMonId !== null && state.monitors.length > 0) {
      const found = state.monitors.find((m) => m.id === selectedMonId);
      if (found) state.monitor = found;
    }
    const chosenCodec = selectedCodec();
    if (chosenCodec !== "h264_annex_b" && chosenCodec !== "hevc_annex_b") {
      closeHardwareDecoder();
    }
    state.h264AwaitingKeyframe = true;
    state.lastH264FrameId = null;
    if (!state.connected) return;
    invoke("update_stream_quality", {
      monitorId: selectedMonId,
      fps: Number(el("fps-select").value),
      maxDimension: Number(el("res-select").value),
      quality: 72,
      codec: chosenCodec,
    }).catch((e) => showError(String(e)));
  };
  el("monitor-select").addEventListener("change", onQualityChange);
  el("codec-select").addEventListener("change", onQualityChange);
  el("fps-select").addEventListener("change", onQualityChange);
  el("res-select").addEventListener("change", onQualityChange);

  // Emergency AI Kill Switch button + Ctrl+Alt+Esc global shortcut
  async function toggleKillSwitch(forceTrip = null) {
    if (!state.connected) return;
    const target = forceTrip !== null ? forceTrip : !state.killSwitchTripped;
    try {
      const tripped = await invoke("set_kill_switch", {
        tripped: target,
        reason: target ? "Human operator triggered Emergency Stop in ZeroTwo GUI" : null,
      });
      setKillSwitchUi(tripped);
      pushAuditLine(tripped ? "EMERGENCY KILL SWITCH ACTIVATED — AI frozen" : "AI control resumed", tripped);
    } catch (e) {
      showError(String(e));
    }
  }

  el("kill-switch-btn").addEventListener("click", () => toggleKillSwitch(null));
  window.addEventListener("keydown", (ev) => {
    if (ev.ctrlKey && ev.altKey && ev.key === "Escape") {
      ev.preventDefault();
      toggleKillSwitch(true);
    }
  });

  el("copy-mcp-btn").addEventListener("click", async () => {
    const snippet = JSON.stringify(
      {
        mcpServers: {
          zerotwo: {
            command: "zerotwo-cli",
            args: ["mcp"],
          },
        },
      },
      null,
      2
    );
    await navigator.clipboard.writeText(snippet).catch(() => {});
    el("copy-mcp-btn").textContent = "Copied!";
    setTimeout(() => { el("copy-mcp-btn").textContent = "Copy MCP JSON Config"; }, 1400);
  });

  // Parse exact RFC 6381 `avc1.PPCCLL` codec string from H.264 Annex-B SPS NAL unit (type 7)
  function extractAvcCodecFromAnnexB(bytes) {
    const hex2 = (n) => n.toString(16).padStart(2, "0");
    for (let i = 0; i + 7 < bytes.length; i++) {
      let nalStart = -1;
      if (bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 1) {
        nalStart = i + 3;
      } else if (bytes[i] === 0 && bytes[i + 1] === 0 && bytes[i + 2] === 0 && bytes[i + 3] === 1) {
        nalStart = i + 4;
      }
      if (nalStart >= 0 && nalStart + 3 < bytes.length) {
        const nalType = bytes[nalStart] & 0x1f;
        if (nalType === 7) {
          const profile = bytes[nalStart + 1];
          const constraints = bytes[nalStart + 2];
          const level = bytes[nalStart + 3];
          return `avc1.${hex2(profile)}${hex2(constraints)}${hex2(level)}`;
        }
        i = nalStart;
      }
    }
    return "avc1.42e02a";
  }

  // WebCodecs hardware H.264/HEVC decoder + GPU ImageBitmap JPEG/WebP renderer
  function ensureWebCodecsDecoder(codecKind, annexBBytes, isKeyframe, frameWidth, frameHeight) {
    if (!("VideoDecoder" in window)) return null;
    let codecStr = state.hwCodecConfigured ? state.hwCodecConfigured.split(":")[0] : null;
    if (codecKind === "h264_annex_b") {
      if (isKeyframe || !codecStr) {
        codecStr = extractAvcCodecFromAnnexB(annexBBytes);
      }
    } else {
      codecStr = "hvc1.1.6.L93.B0";
    }
    const configKey = `${codecStr}:${frameWidth || 0}x${frameHeight || 0}`;

    if (state.hwDecoder && state.hwCodecConfigured === configKey && state.hwDecoder.state === "configured") {
      return state.hwDecoder;
    }
    if (!isKeyframe) {
      return null;
    }
    try {
      if (state.hwDecoder && state.hwDecoder.state !== "closed") {
        state.hwDecoder.close();
      }
      state.hwDecoder = new VideoDecoder({
        output: (videoFrame) => {
          state.hwConsecutiveErrors = 0;
          state.framesThisSec++;
          if (desktopCanvas.width !== videoFrame.displayWidth || desktopCanvas.height !== videoFrame.displayHeight) {
            desktopCanvas.width = videoFrame.displayWidth;
            desktopCanvas.height = videoFrame.displayHeight;
            overlayCanvas.width = videoFrame.displayWidth;
            overlayCanvas.height = videoFrame.displayHeight;
          }
          desktopCtx.drawImage(videoFrame, 0, 0);
          videoFrame.close();
        },
        error: (e) => {
          console.warn("WebCodecs VideoDecoder error:", e);
          state.hwConsecutiveErrors++;
          closeHardwareDecoder();
          if (state.hwConsecutiveErrors >= 3 && el("codec-select").value === "h264_annex_b") {
            state.hwConsecutiveErrors = 0;
            el("codec-select").value = "jpeg";
            pushAuditLine("WebCodecs H.264 decode unsupported on this host — switched stream to JPEG fallback");
            onQualityChange();
            return;
          }
          requestPliKeyframe();
        },
      });
      state.hwDecoder.configure({
        codec: codecStr,
        optimizeForLatency: true,
        hardwareAcceleration: "prefer-hardware",
      });
      state.hwCodecConfigured = configKey;
      return state.hwDecoder;
    } catch (e) {
      console.warn("WebCodecs configure fallback:", e);
      closeHardwareDecoder();
      if (el("codec-select").value === "h264_annex_b") {
        el("codec-select").value = "jpeg";
        onQualityChange();
      }
      return null;
    }
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  async function processNextBitmapFrame() {
    if (state.decodingFrame) return;
    state.decodingFrame = true;
    try {
      while (state.pendingFrame) {
        const f = state.pendingFrame;
        state.pendingFrame = null;
        if (!seqIsNewer(f.frame_id, state.lastRenderedFrameId)) {
          continue;
        }
        const bytes = b64ToBytes(f.data_b64);
        const mime = f.codec === "webp" ? "image/webp" : "image/jpeg";
        const bmp = await createImageBitmap(new Blob([bytes], { type: mime }));
        if (seqIsNewer(f.frame_id, state.lastRenderedFrameId)) {
          state.lastRenderedFrameId = f.frame_id;
          state.framesThisSec++;
          if (desktopCanvas.width !== bmp.width || desktopCanvas.height !== bmp.height) {
            desktopCanvas.width = bmp.width;
            desktopCanvas.height = bmp.height;
            overlayCanvas.width = bmp.width;
            overlayCanvas.height = bmp.height;
          }
          desktopCtx.drawImage(bmp, 0, 0);
        }
        bmp.close();
      }
    } catch (e) {
      console.warn("frame decode error:", e);
    } finally {
      state.decodingFrame = false;
    }
  }

  listen("zerotwo://frame", (event) => {
    const f = event.payload;
    el("rtt-metric").textContent = `RTT: ${f.rtt_ms} ms`;

    if (f.codec === "h264_annex_b" || f.codec === "hevc_annex_b") {
      if (selectedCodec() !== "h264_annex_b" && selectedCodec() !== "hevc_annex_b") {
        // Ignore in-flight trailing H.264 packets right after operator switched codec to JPEG/WebP
        return;
      }
      el("codec-metric").textContent = f.codec === "h264_annex_b" ? "Codec: H.264 HW" : "Codec: HEVC HW";
      if (!seqIsNewer(f.frame_id, state.lastRenderedFrameId)) return;

      if (!f.keyframe) {
        const expectedNextId = state.lastH264FrameId !== null ? ((state.lastH264FrameId + 1) >>> 0) : null;
        if (state.h264AwaitingKeyframe || expectedNextId === null || f.frame_id !== expectedNextId) {
          state.h264AwaitingKeyframe = true;
          requestPliKeyframe();
          return;
        }
      }

      const bytes = b64ToBytes(f.data_b64);
      const dec = ensureWebCodecsDecoder(f.codec, bytes, f.keyframe, f.width, f.height);
      if (!dec) {
        state.h264AwaitingKeyframe = true;
        requestPliKeyframe();
        return;
      }
      try {
        dec.decode(
          new EncodedVideoChunk({
            type: f.keyframe ? "key" : "delta",
            timestamp: Math.round(performance.now() * 1000),
            data: bytes,
          })
        );
        state.h264AwaitingKeyframe = false;
        state.lastH264FrameId = f.frame_id;
        state.lastRenderedFrameId = f.frame_id;
      } catch (e) {
        console.warn("EncodedVideoChunk decode exception:", e);
        closeHardwareDecoder();
        requestPliKeyframe();
      }
      return;
    }

    el("codec-metric").textContent = f.codec === "webp" ? "Codec: WebP" : "Codec: JPEG";
    // Coalesce bitmap frames into a 1-slot latest-frame buffer (zero out-of-order tearing or memory backlog)
    if (!state.pendingFrame || seqIsNewer(f.frame_id, state.pendingFrame.frame_id)) {
      state.pendingFrame = f;
    }
    processNextBitmapFrame();
  });

  listen("zerotwo://session-closed", () => {
    if (state.connected) {
      resetDisconnectedUi("Remote QUIC session closed");
    }
  });

  // Render AI Co-Pilot Red Target Reticle Overlay
  listen("zerotwo://agent-events", (event) => {
    for (const ev of event.payload.events) {
      const k = ev.kind;
      if (k.type === "ai_pointer_target") {
        state.aiTarget = {
          monitorId: k.monitor_id,
          lx: k.logical_x,
          ly: k.logical_y,
          action: k.action,
          expiresAt: performance.now() + 2600,
        };
        pushAuditLine(`AI Mouse ${k.action} @ (${k.logical_x}, ${k.logical_y})`, true);
      } else if (k.type === "ai_tool_invoked") {
        pushAuditLine(`AI ${k.tool}: ${k.summary}`);
      } else if (k.type === "kill_switch_changed") {
        setKillSwitchUi(k.tripped);
      }
    }
  });

  function renderOverlayLoop() {
    overlayCtx.clearRect(0, 0, overlayCanvas.width, overlayCanvas.height);
    if (
      state.aiTarget &&
      performance.now() < state.aiTarget.expiresAt &&
      (state.aiTarget.monitorId === null ||
        state.aiTarget.monitorId === undefined ||
        state.aiTarget.monitorId === state.monitor.id)
    ) {
      const m = state.monitor;
      const normX = (state.aiTarget.lx - m.logical_x) / Math.max(1, m.logical_width);
      const normY = (state.aiTarget.ly - m.logical_y) / Math.max(1, m.logical_height);
      const cx = normX * overlayCanvas.width;
      const cy = normY * overlayCanvas.height;

      const pulse = 18 + 6 * Math.sin(performance.now() / 110);
      overlayCtx.save();
      overlayCtx.strokeStyle = "#ff386c";
      overlayCtx.lineWidth = 2.5;
      overlayCtx.strokeRect(cx - pulse, cy - pulse, pulse * 2, pulse * 2);

      overlayCtx.beginPath();
      overlayCtx.moveTo(cx - pulse - 8, cy);
      overlayCtx.lineTo(cx + pulse + 8, cy);
      overlayCtx.moveTo(cx, cy - pulse - 8);
      overlayCtx.lineTo(cx, cy + pulse + 8);
      overlayCtx.stroke();

      overlayCtx.fillStyle = "rgba(255, 56, 108, 0.9)";
      overlayCtx.font = "bold 13px sans-serif";
      const label = `AI: ${state.aiTarget.action} (${state.aiTarget.lx}, ${state.aiTarget.ly})`;
      overlayCtx.fillRect(cx + pulse + 6, cy - 12, overlayCtx.measureText(label).width + 12, 22);
      overlayCtx.fillStyle = "#fff";
      overlayCtx.fillText(label, cx + pulse + 12, cy + 4);
      overlayCtx.restore();
    }
    requestAnimationFrame(renderOverlayLoop);
  }
  requestAnimationFrame(renderOverlayLoop);

  setInterval(() => {
    el("fps-metric").textContent = `${state.framesThisSec} FPS`;
    state.framesThisSec = 0;
  }, 1000);

  // Human Remote Desktop Mouse & Keyboard Input Forwarding
  function canvasEventToLogical(ev) {
    const rect = desktopCanvas.getBoundingClientRect();
    const nx = Math.min(1, Math.max(0, (ev.clientX - rect.left) / Math.max(1, rect.width)));
    const ny = Math.min(1, Math.max(0, (ev.clientY - rect.top) / Math.max(1, rect.height)));
    const m = state.monitor;
    const w = Math.max(1, m.logical_width);
    const h = Math.max(1, m.logical_height);
    const rawX = Math.round(m.logical_x + nx * w);
    const rawY = Math.round(m.logical_y + ny * h);
    return {
      lx: Math.min(m.logical_x + w - 1, Math.max(m.logical_x, rawX)),
      ly: Math.min(m.logical_y + h - 1, Math.max(m.logical_y, rawY)),
    };
  }

  function handlePointerMove(ev) {
    if (!state.connected || !el("human-control-toggle").checked) return;
    if (ev.target !== desktopCanvas && state.heldButtons.size === 0 && !state.pendingDoubleDown) {
      return;
    }
    const { lx, ly } = canvasEventToLogical(ev);

    // If user starts dragging during a 2nd click (`double-click-drag`), flush the deferred press immediately
    if (
      state.pendingDoubleDown &&
      Math.hypot(lx - state.pendingDoubleDown.lx, ly - state.pendingDoubleDown.ly) > 4
    ) {
      flushPendingDoubleDown();
    }

    const now = performance.now();
    if (now - state.lastPointerSentAt < 14) return; // Cap ~70Hz unreliable QUIC datagrams
    state.lastPointerSentAt = now;
    const monId = selectedMonitorId();
    invoke("send_fast_pointer", {
      monitorId: monId !== null ? monId : 0,
      logicalX: lx,
      logicalY: ly,
    }).catch(() => {});
  }

  desktopCanvas.addEventListener("mousemove", handlePointerMove);
  window.addEventListener("mousemove", (ev) => {
    if (ev.target !== desktopCanvas && (state.heldButtons.size > 0 || state.pendingDoubleDown)) {
      handlePointerMove(ev);
    }
  });

  desktopCanvas.addEventListener("contextmenu", (ev) => ev.preventDefault());

  desktopCanvas.addEventListener("mousedown", (ev) => {
    el("stage-container").focus();
    if (!state.connected || !el("human-control-toggle").checked) return;
    const rawCoords = canvasEventToLogical(ev);
    const monId = selectedMonitorId();
    const button = ev.button === 2 ? "right" : ev.button === 1 ? "middle" : "left";

    // Coalesce 2nd left click into `dblclick` unless the user holds/drags (`double-click-drag`)
    if (
      button === "left" &&
      ev.detail >= 2 &&
      ev.detail % 2 === 0 &&
      state.lastLeftDown &&
      performance.now() - state.lastLeftDown.at < 500 &&
      Math.hypot(rawCoords.lx - state.lastLeftDown.lx, rawCoords.ly - state.lastLeftDown.ly) <= 6
    ) {
      clearPendingDoubleDown();
      state.suppressNextDblClick = false;
      const snappedX = state.lastLeftDown.lx;
      const snappedY = state.lastLeftDown.ly;
      const timer = setTimeout(() => {
        flushPendingDoubleDown();
      }, 210);
      state.pendingDoubleDown = { monitorId: monId, lx: snappedX, ly: snappedY, timer };
      return;
    }

    if (button === "left") {
      state.suppressNextDblClick = false;
      state.lastLeftDown = { lx: rawCoords.lx, ly: rawCoords.ly, at: performance.now() };
    }
    state.heldButtons.add(button);
    invoke("send_mouse_button", {
      monitorId: monId,
      logicalX: rawCoords.lx,
      logicalY: rawCoords.ly,
      button,
      pressed: true,
      double: false,
    }).catch(() => {});
  });

  function handleMouseUp(ev) {
    if (!state.connected || !el("human-control-toggle").checked) return;
    const button = ev.button === 2 ? "right" : ev.button === 1 ? "middle" : "left";
    if (button === "left" && state.pendingDoubleDown) {
      // If released outside canvas, browser won't fire `dblclick` on desktopCanvas — flush single click cleanly
      if (ev.target !== desktopCanvas) {
        const pending = state.pendingDoubleDown;
        clearPendingDoubleDown();
        invoke("send_mouse_button", {
          monitorId: pending.monitorId,
          logicalX: pending.lx,
          logicalY: pending.ly,
          button: "left",
          pressed: null,
          double: true,
        }).catch(() => {});
      }
      return;
    }
    if (ev.target !== desktopCanvas && !state.heldButtons.has(button)) {
      return;
    }
    state.heldButtons.delete(button);
    const { lx, ly } = canvasEventToLogical(ev);
    invoke("send_mouse_button", {
      monitorId: selectedMonitorId(),
      logicalX: lx,
      logicalY: ly,
      button,
      pressed: false,
      double: false,
    }).catch(() => {});
  }

  desktopCanvas.addEventListener("mouseup", handleMouseUp);
  window.addEventListener("mouseup", (ev) => {
    if (ev.target !== desktopCanvas) {
      handleMouseUp(ev);
    }
  });

  desktopCanvas.addEventListener("dblclick", (ev) => {
    if (!state.connected || !el("human-control-toggle").checked) return;
    if (ev.button !== 0) return;
    ev.preventDefault();
    if (state.suppressNextDblClick) {
      // 2nd click was already flushed as a hold or double-click-drag selection — do not destroy selection!
      state.suppressNextDblClick = false;
      return;
    }
    let target = canvasEventToLogical(ev);
    let monId = selectedMonitorId();
    if (state.pendingDoubleDown) {
      target = { lx: state.pendingDoubleDown.lx, ly: state.pendingDoubleDown.ly };
      monId = state.pendingDoubleDown.monitorId;
      clearPendingDoubleDown();
    }
    state.heldButtons.delete("left");
    invoke("send_mouse_button", {
      monitorId: monId,
      logicalX: target.lx,
      logicalY: target.ly,
      button: "left",
      pressed: null,
      double: true,
    }).catch(() => {});
  });

  desktopCanvas.addEventListener("wheel", (ev) => {
    if (!state.connected || !el("human-control-toggle").checked) return;
    ev.preventDefault();
    const { lx, ly } = canvasEventToLogical(ev);
    const dx = Math.abs(ev.deltaX) > 1 ? (ev.deltaX > 0 ? 2 : -2) : 0;
    const dy = Math.abs(ev.deltaY) > 1 ? (ev.deltaY > 0 ? -2 : 2) : 0;
    if (dx === 0 && dy === 0) return;
    invoke("send_mouse_wheel", {
      monitorId: selectedMonitorId(),
      logicalX: lx,
      logicalY: ly,
      deltaX: dx,
      deltaY: dy,
    }).catch(() => {});
  }, { passive: false });

  function mapDomKey(ev) {
    const map = {
      Enter: "enter",
      Escape: "escape",
      Backspace: "backspace",
      Tab: "tab",
      " ": "space",
      Delete: "delete",
      ArrowUp: "up",
      ArrowDown: "down",
      ArrowLeft: "left",
      ArrowRight: "right",
      Home: "home",
      End: "end",
      PageUp: "pageup",
      PageDown: "pagedown",
      CapsLock: "capslock",
      Meta: "cmd",
      Control: "ctrl",
      Alt: "alt",
      Shift: "shift",
      F1: "f1",
      F2: "f2",
      F3: "f3",
      F4: "f4",
      F5: "f5",
      F6: "f6",
      F7: "f7",
      F8: "f8",
      F9: "f9",
      F10: "f10",
      F11: "f11",
      F12: "f12",
    };
    if (map[ev.key]) return map[ev.key];
    if (ev.key.length === 1) return ev.key.toLowerCase();
    return null;
  }

  const MODIFIER_KEYS = new Set(["cmd", "ctrl", "alt", "shift"]);

  el("stage-container").addEventListener("keydown", (ev) => {
    if (!state.connected || !el("human-control-toggle").checked) return;
    if (ev.ctrlKey && ev.altKey && ev.key === "Escape") return;
    const k = mapDomKey(ev);
    if (!k) return;
    ev.preventDefault();
    if (ev.repeat && MODIFIER_KEYS.has(k)) return;
    if (ev.code && !state.codeToHeldKey.has(ev.code)) {
      state.codeToHeldKey.set(ev.code, k);
    }
    state.heldKeys.add(k);
    invoke("send_key_event", { key: k, pressed: true }).catch(() => {});
  });

  el("stage-container").addEventListener("keyup", (ev) => {
    if (!state.connected || !el("human-control-toggle").checked) return;
    let k = null;
    if (ev.code && state.codeToHeldKey.has(ev.code)) {
      k = state.codeToHeldKey.get(ev.code);
      state.codeToHeldKey.delete(ev.code);
    } else {
      k = mapDomKey(ev);
    }
    if (!k) return;
    ev.preventDefault();
    state.heldKeys.delete(k);
    invoke("send_key_event", { key: k, pressed: false }).catch(() => {});

    // macOS AppKit/WKWebView suppresses `keyup` for non-modifier keys pressed while `Command` (Meta)
    // is held down (e.g. Cmd+C / Cmd+V). Flush any lingering non-modifier keys when `cmd` releases.
    if (k === "cmd") {
      for (const [code, heldKey] of Array.from(state.codeToHeldKey.entries())) {
        if (!MODIFIER_KEYS.has(heldKey)) {
          state.codeToHeldKey.delete(code);
          state.heldKeys.delete(heldKey);
          invoke("send_key_event", { key: heldKey, pressed: false }).catch(() => {});
        }
      }
      for (const heldKey of Array.from(state.heldKeys)) {
        if (!MODIFIER_KEYS.has(heldKey)) {
          state.heldKeys.delete(heldKey);
          invoke("send_key_event", { key: heldKey, pressed: false }).catch(() => {});
        }
      }
    }
  });

  // Prevent stuck remote modifier keys or held mouse buttons on window/canvas focus loss
  window.addEventListener("blur", releaseAllHeldInputs);
  el("stage-container").addEventListener("blur", releaseAllHeldInputs);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) releaseAllHeldInputs();
  });
  el("human-control-toggle").addEventListener("change", (ev) => {
    if (!ev.target.checked) releaseAllHeldInputs();
  });

  let selfAgentTicket = "";
  let selfAgentToken = "";

  async function initLocalHostedAgent() {
    try {
      const info = await invoke("get_hosted_agent_info");
      const d = info.descriptor;
      selfAgentTicket = d.ticket || "";
      selfAgentToken = d.pairing_token || "";

      const badge = el("self-agent-badge");
      badge.textContent = d.rendezvous_enabled
        ? `Ready :${d.bound_port} + P2P`
        : `Ready :${d.bound_port}`;
      badge.className = "badge badge-ok";

      el("self-direct-addr").textContent = info.preferred_addr || `0.0.0.0:${d.bound_port}`;
      el("self-token").textContent = selfAgentToken;
      el("copy-self-ticket-btn").disabled = !selfAgentTicket;
      el("self-autostart-check").checked = Boolean(info.autostart_enabled);
    } catch (e) {
      const badge = el("self-agent-badge");
      badge.textContent = "Unavailable";
      badge.className = "badge badge-idle";
      console.warn("get_hosted_agent_info:", e);
    }
  }

  el("self-token").addEventListener("click", async () => {
    if (!selfAgentToken) return;
    try {
      await navigator.clipboard.writeText(selfAgentToken);
      pushAuditLine("Copied this device's Pairing Token to clipboard");
    } catch (_) {}
  });

  el("copy-self-ticket-btn").addEventListener("click", async () => {
    if (!selfAgentTicket) return;
    const btn = el("copy-self-ticket-btn");
    try {
      await navigator.clipboard.writeText(selfAgentTicket);
      const orig = btn.textContent;
      btn.textContent = "Copied zt1_ Ticket!";
      setTimeout(() => { btn.textContent = orig; }, 1600);
      pushAuditLine("Copied this device's P2P Connection Ticket (zt1_...) to clipboard");
    } catch (_) {}
  });

  el("self-autostart-check").addEventListener("change", async (ev) => {
    const want = ev.target.checked;
    try {
      const actual = await invoke("set_agent_autostart", { enabled: want });
      ev.target.checked = Boolean(actual);
      pushAuditLine(actual ? "Enabled silent background Auto-Start on OS login" : "Disabled OS login Auto-Start");
    } catch (e) {
      ev.target.checked = !want;
      showError(`Auto-Start setup failed: ${e}`);
    }
  });

  initLocalHostedAgent();
  initProbe();
  scanLanPeers();
})();
