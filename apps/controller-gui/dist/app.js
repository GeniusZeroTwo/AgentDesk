(() => {
  const tauri = window.__TAURI__;
  const invoke = tauri ? tauri.core.invoke : async () => { throw new Error("Tauri runtime unavailable"); };
  const listen = tauri ? tauri.event.listen : async () => () => {};

  const VALID_VIEW_MODES = new Set(["fit", "stretch", "cover", "original", "zoom150"]);
  const VIEW_MODE_SHORT_LABELS = {
    fit: "显示: 等比 ▾",
    stretch: "显示: 铺满 ▾",
    cover: "显示: 裁切 ▾",
    original: "显示: 1:1 ▾",
    zoom150: "显示: 150% ▾",
  };
  const VIEW_MODE_AUDIT_NAMES = {
    fit: "等比自适应",
    stretch: "拉伸铺满窗口",
    cover: "等比裁切铺满",
    original: "原始尺寸 1:1",
    zoom150: "放大视图 150%",
  };

  function readSavedViewMode() {
    try {
      const saved = localStorage.getItem("apusdesk.viewMode");
      if (saved && VALID_VIEW_MODES.has(saved)) return saved;
    } catch (_) {}
    return "fit";
  }

  function readSavedAutoFitWindow() {
    try {
      return localStorage.getItem("apusdesk.autoFitWindow") === "1";
    } catch (_) {
      return false;
    }
  }

  const IS_LOCAL_MAC = /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent || "");
  const MAC_CMD_AS_CTRL_KEYS = new Set([
    "c",
    "v",
    "x",
    "a",
    "z",
    "y",
    "s",
    "f",
    "w",
    "t",
    "n",
    "r",
    "p",
  ]);
  const QUALITY_SHORT_LABELS = {
    92: "画质: 超清 ▾",
    82: "画质: 高清 ▾",
    68: "画质: 流畅 ▾",
  };

  const MCP_GUARD_MODES = new Set([
    "ask_approval",
    "block_high_risk",
    "observe_only",
    "disabled",
    "full_trusted",
  ]);
  const MCP_GUARD_SHORT_LABELS = {
    ask_approval: "AI防护: 审批 ▾",
    block_high_risk: "AI防护: 禁终端 ▾",
    observe_only: "AI防护: 只读 ▾",
    disabled: "AI防护: 已断开 ▾",
    full_trusted: "AI防护: 信任 ▾",
  };
  const MCP_GUARD_AUDIT_NAMES = {
    ask_approval: "高危操作弹窗确认",
    block_high_risk: "禁远端终端与文件读写",
    observe_only: "纯只读视觉观察",
    disabled: "彻底断开 AI MCP 桥接",
    full_trusted: "完全信任被控端",
  };

  function readSavedMcpGuardMode() {
    try {
      const v = localStorage.getItem("apusdesk.mcpGuardMode");
      if (v && MCP_GUARD_MODES.has(v)) return v;
    } catch (_) {}
    return "ask_approval";
  }

  function readSavedBool(key, defaultVal) {
    try {
      const v = localStorage.getItem(key);
      if (v === "1") return true;
      if (v === "0") return false;
    } catch (_) {}
    return defaultVal;
  }

  const state = {
    mode: "direct",
    connected: false,
    reconnecting: false,
    manualDisconnect: false,
    reconnectWakeResolve: null,
    lastConnectParams: null,
    preferredMonitorId: null,
    remoteOs: "",
    isFullscreen: false,
    viewMode: readSavedViewMode(),
    autoFitWindow: readSavedAutoFitWindow(),
    sharpenCanvas: readSavedBool("apusdesk.sharpenCanvas", true),
    clipboardSyncEnabled: readSavedBool("apusdesk.clipboardSync", true),
    allowRemoteClipboardPull: readSavedBool("apusdesk.allowRemoteCbPull", true),
    mcpGuardMode: readSavedMcpGuardMode(),
    approvalQueue: [],
    approvalTimer: null,
    securityToastTimer: null,
    macCmdAsCtrl: readSavedBool("apusdesk.macCmdAsCtrl", true),
    pendingMacMeta: null,
    pointerClientX: 0,
    pointerClientY: 0,
    pointerInWindow: false,
    hudPinned: false,
    hudCollapseTimer: null,
    tokenHidden: false,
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
    bitmapFrameQueue: [],
    hasRenderedFrame: false,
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
  desktopCtx.imageSmoothingEnabled = true;
  desktopCtx.imageSmoothingQuality = "high";
  const overlayCanvas = el("overlay-canvas");
  const overlayCtx = overlayCanvas.getContext("2d");

  const providerNameMap = {
    zero_two_mesh: "内置虚拟网",
    tailscale: "Tailscale",
    zero_tier: "ZeroTier",
    zerotier: "ZeroTier",
    easy_tier: "EasyTier",
    easytier: "EasyTier",
    wire_guard: "WireGuard",
    wireguard: "WireGuard",
    generic_tun: "虚拟网卡",
  };

  // ==================== 左侧主控台导航切换 ====================
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-nav");
      document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b === btn));
      ["home", "settings", "ai"].forEach((page) => {
        el(`nav-page-${page}`).classList.toggle("hidden", page !== target);
      });
    });
  });

  // ==================== 拨号模式切换（设备地址直连 vs 连接码） ====================
  function switchTab(mode) {
    state.mode = mode;
    const isDirect = mode === "direct";
    el("tab-direct").classList.toggle("active", isDirect);
    el("tab-ticket").classList.toggle("active", !isDirect);
    el("pane-direct").classList.toggle("hidden", !isDirect);
    el("pane-ticket").classList.toggle("hidden", isDirect);
  }
  el("tab-direct").addEventListener("click", () => switchTab("direct"));
  el("tab-ticket").addEventListener("click", () => switchTab("ticket"));

  // ==================== 设置页画质预设 <-> 顶部悬浮栏实时画质双向同步 ====================
  function selectedQuality() {
    const q = Number(el("quality-select")?.value);
    return Number.isFinite(q) && q >= 25 ? q : 92;
  }

  function updateQualityHudLabel() {
    const q = selectedQuality();
    const btn = el("hud-quality-btn");
    if (btn) {
      btn.textContent = QUALITY_SHORT_LABELS[q] || "画质: 超清 ▾";
    }
  }

  function applySharpenCanvasPref(enabled) {
    state.sharpenCanvas = Boolean(enabled);
    try {
      localStorage.setItem("apusdesk.sharpenCanvas", state.sharpenCanvas ? "1" : "0");
    } catch (_) {}
    desktopCanvas.classList.toggle("canvas-sharpen", state.sharpenCanvas);
    if (el("sharpen-canvas-check")) {
      el("sharpen-canvas-check").checked = state.sharpenCanvas;
    }
  }

  function syncQualityPresets(fromPreset) {
    const pairs = [
      ["preset-quality-select", "quality-select"],
      ["preset-codec-select", "codec-select"],
      ["preset-fps-select", "fps-select"],
      ["preset-res-select", "res-select"],
    ];
    for (const [pId, sId] of pairs) {
      if (!el(pId) || !el(sId)) continue;
      if (fromPreset) {
        el(sId).value = el(pId).value;
      } else {
        el(pId).value = el(sId).value;
      }
    }
    updateQualityHudLabel();
  }

  [
    "preset-quality-select",
    "preset-codec-select",
    "preset-fps-select",
    "preset-res-select",
  ].forEach((id) => {
    el(id).addEventListener("change", () => {
      syncQualityPresets(true);
      onQualityChange();
    });
  });

  applySharpenCanvasPref(state.sharpenCanvas);
  updateQualityHudLabel();
  el("sharpen-canvas-check").addEventListener("change", (ev) => {
    applySharpenCanvasPref(ev.target.checked);
  });

  // ==================== 画面比例显示模式 & 主控窗口比例贴合 ====================
  function formatAspectRatio(w, h) {
    if (!w || !h) return "—";
    const ratio = w / h;
    const known = [
      [16 / 9, "16:9"],
      [16 / 10, "16:10"],
      [4 / 3, "4:3"],
      [21 / 9, "21:9"],
      [32 / 9, "32:9"],
      [3 / 2, "3:2"],
      [5 / 4, "5:4"],
      [9 / 16, "9:16"],
      [10 / 16, "10:16"],
      [3 / 4, "3:4"],
    ];
    for (const [target, label] of known) {
      if (Math.abs(ratio - target) < 0.025) return label;
    }
    const gcd = (a, b) => (b === 0 ? a : gcd(b, a % b));
    const g = gcd(Math.round(w), Math.round(h)) || 1;
    const rw = Math.round(w / g);
    const rh = Math.round(h / g);
    if (rw <= 40 && rh <= 40) return `${rw}:${rh}`;
    return `${ratio.toFixed(2)}:1`;
  }

  function getRemoteLogicalSize() {
    const mw = Number(state.monitor?.logical_width);
    const mh = Number(state.monitor?.logical_height);
    if (Number.isFinite(mw) && mw > 0 && Number.isFinite(mh) && mh > 0) {
      return { w: mw, h: mh };
    }
    return {
      w: Math.max(1, desktopCanvas.width || 1280),
      h: Math.max(1, desktopCanvas.height || 800),
    };
  }

  function applyViewModeLayout(centerScroll = false) {
    const stage = el("stage-container");
    const wrap = el("canvas-wrap");
    if (!stage || !wrap) return;

    const { w: remoteW, h: remoteH } = getRemoteLogicalSize();
    const stageW = Math.max(1, window.innerWidth || stage.clientWidth || 1280);
    const stageH = Math.max(1, window.innerHeight || stage.clientHeight || 800);

    let displayW = stageW;
    let displayH = stageH;

    switch (state.viewMode) {
      case "stretch": {
        displayW = stageW;
        displayH = stageH;
        break;
      }
      case "cover": {
        const s = Math.max(stageW / remoteW, stageH / remoteH);
        displayW = Math.max(1, Math.round(remoteW * s));
        displayH = Math.max(1, Math.round(remoteH * s));
        break;
      }
      case "original": {
        displayW = Math.max(1, Math.round(remoteW));
        displayH = Math.max(1, Math.round(remoteH));
        break;
      }
      case "zoom150": {
        displayW = Math.max(1, Math.round(remoteW * 1.5));
        displayH = Math.max(1, Math.round(remoteH * 1.5));
        break;
      }
      case "fit":
      default: {
        const s = Math.min(stageW / remoteW, stageH / remoteH);
        displayW = Math.max(1, Math.round(remoteW * s));
        displayH = Math.max(1, Math.round(remoteH * s));
        break;
      }
    }

    const isCover = state.viewMode === "cover" && (displayW > stageW + 1 || displayH > stageH + 1);
    const isScrollable =
      (state.viewMode === "original" || state.viewMode === "zoom150") &&
      (displayW > stageW + 1 || displayH > stageH + 1);

    stage.classList.toggle("stage-cover-pan", isCover);
    stage.classList.toggle("stage-scrollable", isScrollable);
    wrap.style.width = `${displayW}px`;
    wrap.style.height = `${displayH}px`;

    if (centerScroll && (isCover || isScrollable)) {
      requestAnimationFrame(() => {
        stage.scrollLeft = Math.max(0, Math.round((displayW - stage.clientWidth) / 2));
        stage.scrollTop = Math.max(0, Math.round((displayH - stage.clientHeight) / 2));
      });
    }

    const viewBtn = el("hud-view-btn");
    if (viewBtn) {
      viewBtn.textContent = VIEW_MODE_SHORT_LABELS[state.viewMode] || "显示: 等比 ▾";
    }
    const resLabel = el("hud-remote-res-label");
    if (resLabel) {
      resLabel.textContent = `被控端分辨率: ${remoteW} × ${remoteH} (${formatAspectRatio(remoteW, remoteH)})`;
    }
    const presetSel = el("preset-viewmode-select");
    if (presetSel && presetSel.value !== state.viewMode) {
      presetSel.value = state.viewMode;
    }
    document.querySelectorAll(".view-mode-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-view-mode") === state.viewMode);
    });
  }

  function setViewMode(nextMode, announce = false) {
    if (!VALID_VIEW_MODES.has(nextMode)) return;
    state.viewMode = nextMode;
    try {
      localStorage.setItem("apusdesk.viewMode", nextMode);
    } catch (_) {}
    applyViewModeLayout(true);
    if (announce && state.connected) {
      pushAuditLine(`已切换画面显示模式为「${VIEW_MODE_AUDIT_NAMES[nextMode] || nextMode}」`);
    }
  }

  function setAutoFitWindowPref(enabled) {
    state.autoFitWindow = Boolean(enabled);
    try {
      localStorage.setItem("apusdesk.autoFitWindow", state.autoFitWindow ? "1" : "0");
    } catch (_) {}
    if (el("auto-fit-window-check")) el("auto-fit-window-check").checked = state.autoFitWindow;
    if (el("settings-auto-fit-window-check")) {
      el("settings-auto-fit-window-check").checked = state.autoFitWindow;
    }
  }

  async function fitControllerWindowToRemote(scale = 1.0, center = false) {
    const { w, h } = getRemoteLogicalSize();
    try {
      if (state.viewMode !== "fit") {
        setViewMode("fit", false);
      }
      const resized = await invoke("fit_window_to_remote", {
        remoteWidth: Math.round(w),
        remoteHeight: Math.round(h),
        scale,
        center,
      });
      await updateFullscreenUi(false);
      applyViewModeLayout(true);
      setTimeout(() => applyViewModeLayout(false), 60);
      if (Array.isArray(resized) && resized.length === 2) {
        const pct = Math.round(scale * 100);
        pushAuditLine(
          `主控窗口已按被控比例 (${w}×${h}, ${pct}%) 贴合调整为 ${resized[0]}×${resized[1]}`
        );
      }
    } catch (e) {
      console.warn("fit_window_to_remote:", e);
    }
  }

  el("preset-viewmode-select").value = state.viewMode;
  setAutoFitWindowPref(state.autoFitWindow);
  applyViewModeLayout(false);

  el("preset-viewmode-select").addEventListener("change", (ev) => {
    setViewMode(ev.target.value, true);
  });

  el("auto-fit-window-check").addEventListener("change", (ev) => {
    setAutoFitWindowPref(ev.target.checked);
    if (state.autoFitWindow && state.connected && !state.isFullscreen) {
      fitControllerWindowToRemote(1.0, false);
    }
  });

  el("settings-auto-fit-window-check").addEventListener("change", (ev) => {
    setAutoFitWindowPref(ev.target.checked);
  });

  window.addEventListener("resize", () => applyViewModeLayout(false));
  document.addEventListener("fullscreenchange", () => applyViewModeLayout(false));

  // ==================== 顶部自动收起式悬浮控制条交互 ====================
  const hud = el("floating-hud");
  const qualityPopover = el("hud-quality-popover");
  const viewPopover = el("hud-view-popover");
  const clipboardPopover = el("hud-clipboard-popover");
  const shieldPopover = el("hud-shield-popover");

  function anyHudPopoverOpen() {
    return (
      !qualityPopover.classList.contains("hidden") ||
      !viewPopover.classList.contains("hidden") ||
      !clipboardPopover.classList.contains("hidden") ||
      !shieldPopover.classList.contains("hidden")
    );
  }

  function closeAllHudPopovers() {
    qualityPopover.classList.add("hidden");
    viewPopover.classList.add("hidden");
    clipboardPopover.classList.add("hidden");
    shieldPopover.classList.add("hidden");
  }

  function clearHudCollapseTimer() {
    if (state.hudCollapseTimer) {
      clearTimeout(state.hudCollapseTimer);
      state.hudCollapseTimer = null;
    }
  }

  function expandHud() {
    clearHudCollapseTimer();
    hud.classList.remove("collapsed");
  }

  function scheduleHudCollapse(delayMs = 1100) {
    clearHudCollapseTimer();
    if (state.hudPinned || anyHudPopoverOpen()) return;
    state.hudCollapseTimer = setTimeout(() => {
      if (!state.hudPinned && !anyHudPopoverOpen()) {
        hud.classList.add("collapsed");
      }
    }, delayMs);
  }

  el("hud-mini-tab").addEventListener("mouseenter", expandHud);
  el("hud-mini-tab").addEventListener("click", expandHud);
  hud.addEventListener("mouseenter", clearHudCollapseTimer);
  hud.addEventListener("mouseleave", () => scheduleHudCollapse(950));

  el("hud-pin-btn").addEventListener("click", () => {
    state.hudPinned = !state.hudPinned;
    el("hud-pin-btn").classList.toggle("active-pin", state.hudPinned);
    if (state.hudPinned) {
      expandHud();
    } else {
      scheduleHudCollapse(1200);
    }
    el("stage-container").focus();
  });

  el("hud-view-btn").addEventListener("click", (ev) => {
    ev.stopPropagation();
    qualityPopover.classList.add("hidden");
    clipboardPopover.classList.add("hidden");
    shieldPopover.classList.add("hidden");
    viewPopover.classList.toggle("hidden");
  });

  document.querySelectorAll(".view-mode-opt").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.getAttribute("data-view-mode");
      setViewMode(mode, true);
      viewPopover.classList.add("hidden");
      scheduleHudCollapse(850);
      el("stage-container").focus();
    });
  });

  document.querySelectorAll(".win-scale-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const scale = Number(btn.getAttribute("data-win-scale")) || 1.0;
      viewPopover.classList.add("hidden");
      await fitControllerWindowToRemote(scale, false);
      scheduleHudCollapse(850);
      el("stage-container").focus();
    });
  });

  el("hud-quality-btn").addEventListener("click", (ev) => {
    ev.stopPropagation();
    viewPopover.classList.add("hidden");
    clipboardPopover.classList.add("hidden");
    shieldPopover.classList.add("hidden");
    qualityPopover.classList.toggle("hidden");
  });

  el("hud-clipboard-btn").addEventListener("click", (ev) => {
    ev.stopPropagation();
    viewPopover.classList.add("hidden");
    qualityPopover.classList.add("hidden");
    shieldPopover.classList.add("hidden");
    clipboardPopover.classList.toggle("hidden");
  });

  el("hud-shield-btn").addEventListener("click", (ev) => {
    ev.stopPropagation();
    viewPopover.classList.add("hidden");
    qualityPopover.classList.add("hidden");
    clipboardPopover.classList.add("hidden");
    shieldPopover.classList.toggle("hidden");
  });

  // ==================== 双向剪贴板同步控制 & 反投毒单向隔离 & 主控 AI 防火墙 ====================
  function currentClipboardStatusText() {
    if (!state.clipboardSyncEnabled) {
      return "已暂停自动同步（可手动推拉）";
    }
    return state.allowRemoteClipboardPull
      ? "✓ 双向实时同步中（反投毒已开启）"
      : "🛡️ 仅本机 → 远端单向同步（禁止远端写回）";
  }

  function applyClipboardSyncPref(enabled) {
    state.clipboardSyncEnabled = Boolean(enabled);
    try {
      localStorage.setItem("apusdesk.clipboardSync", state.clipboardSyncEnabled ? "1" : "0");
    } catch (_) {}
    if (el("hud-clipboard-sync-check")) {
      el("hud-clipboard-sync-check").checked = state.clipboardSyncEnabled;
    }
    if (el("settings-clipboard-sync-check")) {
      el("settings-clipboard-sync-check").checked = state.clipboardSyncEnabled;
    }
    const stEl = el("hud-clipboard-status");
    if (stEl) {
      stEl.textContent = currentClipboardStatusText();
    }
    invoke("set_clipboard_sync_enabled", { enabled: state.clipboardSyncEnabled }).catch(() => {});
  }

  function applyAllowRemoteClipboardPullPref(allowed, announce = false) {
    state.allowRemoteClipboardPull = Boolean(allowed);
    try {
      localStorage.setItem(
        "apusdesk.allowRemoteCbPull",
        state.allowRemoteClipboardPull ? "1" : "0"
      );
    } catch (_) {}
    if (el("hud-allow-remote-cb-pull-check")) {
      el("hud-allow-remote-cb-pull-check").checked = state.allowRemoteClipboardPull;
    }
    if (el("settings-allow-remote-cb-pull-check")) {
      el("settings-allow-remote-cb-pull-check").checked = state.allowRemoteClipboardPull;
    }
    const stEl = el("hud-clipboard-status");
    if (stEl) {
      stEl.textContent = currentClipboardStatusText();
    }
    invoke("set_allow_remote_clipboard_pull", {
      allowed: state.allowRemoteClipboardPull,
    }).catch(() => {});
    if (announce) {
      pushAuditLine(
        state.allowRemoteClipboardPull
          ? "已允许远端剪贴板同步回本机（自动剥离终端转义与恶意脚本载荷）"
          : "已开启严格单向剪贴板隔离：禁止远端内容写回本机"
      );
    }
  }

  function applyMcpGuardModePref(mode, announce = false) {
    if (!MCP_GUARD_MODES.has(mode)) return;
    state.mcpGuardMode = mode;
    try {
      localStorage.setItem("apusdesk.mcpGuardMode", mode);
    } catch (_) {}
    if (el("hud-shield-btn")) {
      el("hud-shield-btn").textContent = MCP_GUARD_SHORT_LABELS[mode] || "AI防护: 审批 ▾";
    }
    if (el("settings-mcp-guard-select") && el("settings-mcp-guard-select").value !== mode) {
      el("settings-mcp-guard-select").value = mode;
    }
    document.querySelectorAll(".shield-mode-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-guard-mode") === mode);
    });
    if (mode !== "ask_approval") {
      state.approvalQueue.length = 0;
      renderActiveApprovalBanner();
    }
    invoke("set_controller_mcp_guard_mode", { mode }).catch(() => {});
    if (announce) {
      pushAuditLine(`主控端 AI 防火墙已切换为「${MCP_GUARD_AUDIT_NAMES[mode] || mode}」`);
    }
  }

  function showSecurityToast(msg) {
    const box = el("security-toast");
    if (!box || !msg) return;
    box.textContent = msg;
    box.classList.remove("hidden");
    if (state.securityToastTimer) {
      clearTimeout(state.securityToastTimer);
    }
    state.securityToastTimer = setTimeout(() => {
      box.classList.add("hidden");
    }, 4200);
  }

  function renderActiveApprovalBanner() {
    const banner = el("mcp-approval-banner");
    if (!banner) return;
    if (state.approvalTimer) {
      clearInterval(state.approvalTimer);
      state.approvalTimer = null;
    }
    if (state.approvalQueue.length === 0) {
      banner.classList.add("hidden");
      return;
    }
    const cur = state.approvalQueue[0];
    const extra = state.approvalQueue.length > 1 ? ` (队列共 ${state.approvalQueue.length} 项)` : "";
    el("mcp-approval-title").textContent = `${cur.title}${extra}`;
    el("mcp-approval-detail").textContent = cur.detail || "";
    const updateCountdown = () => {
      const rem = Math.max(0, Math.ceil((cur.expiresAt - Date.now()) / 1000));
      el("mcp-approval-timer").textContent = `${rem}s 后自动拒绝`;
    };
    updateCountdown();
    state.approvalTimer = setInterval(updateCountdown, 500);
    banner.classList.remove("hidden");
  }

  async function submitMcpApprovalDecision(decision) {
    if (state.approvalQueue.length === 0) return;
    const cur = state.approvalQueue.shift();
    renderActiveApprovalBanner();
    await invoke("resolve_mcp_approval", { id: cur.id, decision }).catch(() => {});
    if (decision === "allow_once") {
      pushAuditLine(`已批准 AI 高危操作: ${cur.title}`);
    } else if (decision === "deny_and_trip_kill_switch") {
      setKillSwitchUi(true);
      pushAuditLine(`🛡️ 已拒绝 AI 高危操作「${cur.title}」并立即触发紧急急停！`, true);
    } else {
      pushAuditLine(`🛡️ 已拒绝本次 AI 高危操作: ${cur.title}`);
    }
    if (state.connected) {
      el("stage-container").focus();
    }
  }

  el("mcp-approve-allow-btn").addEventListener("click", () => {
    submitMcpApprovalDecision("allow_once");
  });
  el("mcp-approve-deny-btn").addEventListener("click", () => {
    submitMcpApprovalDecision("deny_once");
  });
  el("mcp-approve-kill-btn").addEventListener("click", () => {
    submitMcpApprovalDecision("deny_and_trip_kill_switch");
  });

  document.querySelectorAll(".shield-mode-opt").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.getAttribute("data-guard-mode");
      applyMcpGuardModePref(mode, true);
      shieldPopover.classList.add("hidden");
      scheduleHudCollapse(850);
      if (state.connected) el("stage-container").focus();
    });
  });

  el("settings-mcp-guard-select").addEventListener("change", (ev) => {
    applyMcpGuardModePref(ev.target.value, true);
  });

  listen("zerotwo://mcp-approval-request", (event) => {
    const p = event.payload;
    if (!p) return;
    state.approvalQueue.push({
      id: p.id,
      title: p.title,
      detail: p.detail,
      expiresAt: Date.now() + (Number(p.timeout_secs) || 30) * 1000,
    });
    pushAuditLine(`🛡️ 主控安全盾挂起 AI 高危请求: ${p.title}`);
    renderActiveApprovalBanner();
  });

  listen("zerotwo://mcp-approval-expired", (event) => {
    const p = event.payload;
    if (!p) return;
    state.approvalQueue = state.approvalQueue.filter((item) => item.id !== p.id);
    renderActiveApprovalBanner();
    pushAuditLine(`🛡️ AI 高危请求超时未确认，已自动拒绝: ${p.title}`);
  });

  listen("zerotwo://security-alert", (event) => {
    const msg = event.payload?.message;
    if (msg) {
      showSecurityToast(msg);
      pushAuditLine(msg, true);
    }
  });

  function applyMacCmdCtrlPref(enabled) {
    state.macCmdAsCtrl = Boolean(enabled);
    try {
      localStorage.setItem("apusdesk.macCmdAsCtrl", state.macCmdAsCtrl ? "1" : "0");
    } catch (_) {}
    if (el("hud-mac-cmd-ctrl-check")) {
      el("hud-mac-cmd-ctrl-check").checked = state.macCmdAsCtrl;
    }
  }

  applyClipboardSyncPref(state.clipboardSyncEnabled);
  applyAllowRemoteClipboardPullPref(state.allowRemoteClipboardPull, false);
  applyMcpGuardModePref(state.mcpGuardMode, false);
  applyMacCmdCtrlPref(state.macCmdAsCtrl);

  el("hud-clipboard-sync-check").addEventListener("change", (ev) => {
    applyClipboardSyncPref(ev.target.checked);
  });
  el("settings-clipboard-sync-check").addEventListener("change", (ev) => {
    applyClipboardSyncPref(ev.target.checked);
  });
  el("hud-allow-remote-cb-pull-check").addEventListener("change", (ev) => {
    applyAllowRemoteClipboardPullPref(ev.target.checked, true);
  });
  el("settings-allow-remote-cb-pull-check").addEventListener("change", (ev) => {
    applyAllowRemoteClipboardPullPref(ev.target.checked, true);
  });
  el("hud-mac-cmd-ctrl-check").addEventListener("change", (ev) => {
    applyMacCmdCtrlPref(ev.target.checked);
  });

  function flashClipboardStatus(msg) {
    const stEl = el("hud-clipboard-status");
    if (!stEl) return;
    stEl.textContent = msg;
    setTimeout(() => {
      stEl.textContent = currentClipboardStatusText();
    }, 1800);
  }

  el("cb-push-btn").addEventListener("click", async () => {
    try {
      const chars = await invoke("sync_local_clipboard_to_remote", { force: true });
      flashClipboardStatus(chars > 0 ? `✓ 已同步 ${chars} 字到远端` : "本机剪贴板为空");
    } catch (e) {
      flashClipboardStatus(`同步失败: ${e}`);
    }
    el("stage-container").focus();
  });

  el("cb-pull-btn").addEventListener("click", async () => {
    try {
      const chars = await invoke("pull_remote_clipboard_to_local", { force: true });
      flashClipboardStatus(chars > 0 ? `✓ 已提取远端 ${chars} 字到本机` : "远端剪贴板为空");
    } catch (e) {
      flashClipboardStatus(`提取失败: ${e}`);
    }
    el("stage-container").focus();
  });

  el("cb-type-btn").addEventListener("click", async () => {
    clipboardPopover.classList.add("hidden");
    el("stage-container").focus();
    try {
      const chars = await invoke("type_local_clipboard_to_remote");
      pushAuditLine(`已将本机剪贴板 (${chars} 字) 模拟键入到远端窗口`);
    } catch (e) {
      pushAuditLine(`模拟键入剪贴板失败: ${e}`);
    }
  });

  listen("zerotwo://clipboard-synced", (event) => {
    const p = event.payload;
    if (!p) return;
    if (p.direction === "to_remote") {
      flashClipboardStatus(`↑ 已自动同步 ${p.chars} 字到远端`);
    } else if (p.direction === "to_local") {
      flashClipboardStatus(`↓ 已自动同步远端 ${p.chars} 字到本机`);
    }
  });

  window.addEventListener("focus", () => {
    if (state.connected && state.clipboardSyncEnabled) {
      invoke("sync_local_clipboard_to_remote", { force: false }).catch(() => {});
    }
  });

  el("hud-refresh-idr-btn").addEventListener("click", () => {
    requestPliKeyframe();
    qualityPopover.classList.add("hidden");
    el("stage-container").focus();
  });

  window.addEventListener("mousedown", (ev) => {
    if (anyHudPopoverOpen() && !hud.contains(ev.target)) {
      closeAllHudPopovers();
      scheduleHudCollapse(600);
    }
  });

  // 支持沿屏幕顶边左右拖动悬浮控制栏，彻底避免遮挡远端任意标签页
  (() => {
    let dragging = false;
    let startX = 0;
    let startLeftPx = 0;
    el("hud-drag-handle").addEventListener("mousedown", (ev) => {
      dragging = true;
      startX = ev.clientX;
      startLeftPx = hud.getBoundingClientRect().left + hud.offsetWidth / 2;
      ev.preventDefault();
    });
    window.addEventListener("mousemove", (ev) => {
      if (!dragging) return;
      const minX = 140;
      const maxX = Math.max(minX, window.innerWidth - 140);
      const next = Math.min(maxX, Math.max(minX, startLeftPx + (ev.clientX - startX)));
      hud.style.left = `${(next / Math.max(1, window.innerWidth)) * 100}%`;
    });
    window.addEventListener("mouseup", () => {
      dragging = false;
    });
  })();

  // 原生全屏模式切换
  async function updateFullscreenUi(nextVal) {
    state.isFullscreen = Boolean(nextVal);
    el("hud-fullscreen-btn").textContent = state.isFullscreen ? "退出全屏" : "全屏";
    setTimeout(() => applyViewModeLayout(false), 50);
  }

  el("hud-fullscreen-btn").addEventListener("click", async () => {
    try {
      const next = await invoke("toggle_fullscreen");
      await updateFullscreenUi(next);
    } catch (_) {
      if (!document.fullscreenElement) {
        await document.documentElement.requestFullscreen().catch(() => {});
        await updateFullscreenUi(true);
      } else {
        await document.exitFullscreen().catch(() => {});
        await updateFullscreenUi(false);
      }
    }
    el("stage-container").focus();
  });

  function enterImmersiveSessionView(deviceName, rttMs) {
    document.body.classList.add("in-session");
    el("session-view").classList.remove("hidden");
    invoke("set_remote_session_menu_mode", { inSession: true }).catch(() => {});
    el("hud-mini-title").textContent = deviceName || "远程桌面";
    el("hud-mini-rtt").textContent = `${rttMs} ms`;
    closeAllHudPopovers();
    applyViewModeLayout(true);
    expandHud();
    // 连接成功后短暂展示 2.2 秒工具条，随后自动收起为顶部微胶囊，把 100% 画面留给远程桌面
    scheduleHudCollapse(2200);
    setTimeout(() => el("stage-container").focus(), 30);
  }

  async function exitImmersiveSessionView() {
    clearHudCollapseTimer();
    closeAllHudPopovers();
    await invoke("set_remote_session_menu_mode", { inSession: false }).catch(() => {});
    if (state.isFullscreen) {
      await invoke("set_fullscreen_mode", { fullscreen: false }).catch(() => {});
      if (document.fullscreenElement) {
        await document.exitFullscreen().catch(() => {});
      }
      await updateFullscreenUi(false);
    }
    el("session-view").classList.add("hidden");
    document.body.classList.remove("in-session");
    await invoke("ensure_launcher_window_size").catch(() => {});
  }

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
    const dot = el("status-badge");
    const miniDot = el("hud-mini-dot");
    if (tripped) {
      btn.textContent = "恢复 AI";
      btn.classList.add("armed-resume");
      dot.className = "hud-dot-halted";
      miniDot.className = "hud-dot-halted";
      expandHud();
    } else {
      btn.textContent = "急停 AI";
      btn.classList.remove("armed-resume");
      dot.className = "hud-dot-ok";
      miniDot.className = "hud-dot";
    }
  }

  function pushAuditLine(text, isAiTarget = false) {
    const feed = el("audit-feed");
    if (feed.querySelector(".muted-empty")) feed.innerHTML = "";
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
    state.pendingMacMeta = null;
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

  async function resetDisconnectedUi(reasonText = null) {
    clearPendingDoubleDown();
    state.suppressNextDblClick = false;
    state.heldKeys.clear();
    state.codeToHeldKey.clear();
    state.heldButtons.clear();
    state.hwConsecutiveErrors = 0;
    closeHardwareDecoder();
    state.connected = false;
    state.pendingFrame = null;
    state.bitmapFrameQueue = [];
    state.hasRenderedFrame = false;
    state.lastRenderedFrameId = null;
    state.approvalQueue.length = 0;
    renderActiveApprovalBanner();
    await exitImmersiveSessionView();
    refreshConnectionHistory();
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
        list.innerHTML = '<li class="muted-empty">未检测到可用外部网卡</li>';
      } else {
        const kindNameMap = {
          lan: "局域网",
          public_ipv6: "公网 IPv6",
          stun_reflexive: "STUN 公网映射",
        };
        for (const c of res.candidates) {
          const li = document.createElement("li");
          li.className = "ip-item";
          const prov = c.kind.provider ? (providerNameMap[c.kind.provider] || c.kind.provider) : "";
          const kindLabel = c.kind.kind === "virtual_overlay"
            ? `虚拟组网 (${prov})`
            : (kindNameMap[c.kind.kind] || c.kind.kind);
          const ipSpan = document.createElement("span");
          ipSpan.textContent = c.addr;
          const rightWrap = document.createElement("span");
          rightWrap.className = "ip-item-right";
          const kindSpan = document.createElement("span");
          kindSpan.className = "ip-kind";
          kindSpan.textContent = kindLabel;
          const copyBtn = document.createElement("button");
          copyBtn.className = "icon-btn";
          copyBtn.style.padding = "2px 7px";
          copyBtn.style.fontSize = "11px";
          copyBtn.textContent = "复制";
          copyBtn.title = `一键复制 ${c.addr}`;
          copyBtn.addEventListener("click", async () => {
            await navigator.clipboard.writeText(c.addr).catch(() => {});
            copyBtn.textContent = "已复制";
            setTimeout(() => { copyBtn.textContent = "复制"; }, 1200);
          });
          rightWrap.appendChild(kindSpan);
          rightWrap.appendChild(copyBtn);
          li.appendChild(ipSpan);
          li.appendChild(rightWrap);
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
    btn.textContent = "扫描中...";
    try {
      const peers = await invoke("discover_lan_devices", { waitMs: 550 });
      list.innerHTML = "";
      if (!peers || peers.length === 0) {
        list.innerHTML = '<li class="muted-empty">暂未发现其他局域网设备（跨网请直接在上方输入虚拟组网 IP 连接）</li>';
      } else {
        for (const p of peers) {
          const isSelf = Boolean(selfCertFingerprint && p.cert_fingerprint === selfCertFingerprint);
          const li = document.createElement("li");
          li.className = "lan-peer-item";
          li.title = isSelf ? "这是当前电脑本机" : "点击自动填入地址并绑定证书指纹";

          const top = document.createElement("div");
          top.className = "lan-peer-top";
          const nameSpan = document.createElement("span");
          nameSpan.textContent = isSelf ? `${p.device_name} (本机)` : p.device_name;
          const osSpan = document.createElement("span");
          osSpan.className = "ip-kind";
          osSpan.textContent = `${p.os}/${p.arch}`;
          top.appendChild(nameSpan);
          top.appendChild(osSpan);

          const sub = document.createElement("div");
          sub.className = "lan-peer-sub";
          sub.textContent = `${p.primary_addr}`;

          li.appendChild(top);
          li.appendChild(sub);
          li.addEventListener("click", () => {
            switchTab("direct");
            el("direct-addr").value = p.primary_addr;
            el("direct-fp").value = p.cert_fingerprint;
            showError(null);
            pushAuditLine(`已选中局域网设备 '${p.device_name}' (${p.primary_addr})`);
            el("direct-token").focus();
          });
          list.appendChild(li);
        }
      }
    } catch (e) {
      list.innerHTML = '<li class="muted-empty">局域网扫描暂不可用</li>';
      console.warn("discover_lan_devices:", e);
    } finally {
      btn.disabled = false;
      btn.textContent = "刷新列表";
    }
  }

  el("scan-lan-btn").addEventListener("click", scanLanPeers);

  // ==================== 发起远程桌面连接 & 断线自动重连状态机 ====================
  function wakeReconnectWaiter() {
    if (state.reconnectWakeResolve) {
      const resolve = state.reconnectWakeResolve;
      state.reconnectWakeResolve = null;
      resolve();
    }
  }

  function waitReconnectDelay(ms) {
    return new Promise((resolve) => {
      let timer = null;
      state.reconnectWakeResolve = () => {
        if (timer) clearTimeout(timer);
        state.reconnectWakeResolve = null;
        resolve();
      };
      timer = setTimeout(() => {
        state.reconnectWakeResolve = null;
        resolve();
      }, ms);
    });
  }

  function applyConnectedSessionInfo(info, isReconnect) {
    state.connected = true;
    state.reconnecting = false;
    state.manualDisconnect = false;
    state.lastRenderedFrameId = null;
    state.pendingFrame = null;
    state.bitmapFrameQueue = [];
    state.hasRenderedFrame = false;
    state.h264AwaitingKeyframe = true;
    state.lastH264FrameId = null;
    state.remoteOs = (info.system?.os || "").toLowerCase();

    el("reconnect-overlay").classList.add("hidden");

    const monSelect = el("monitor-select");
    monSelect.innerHTML = "";
    let needResendMonitorStream = false;
    if (info.system && info.system.monitors && info.system.monitors.length > 0) {
      state.monitors = info.system.monitors;
      const primary = info.system.monitors.find((m) => m.is_primary) || info.system.monitors[0];
      const preferred =
        isReconnect && state.preferredMonitorId !== null
          ? info.system.monitors.find((m) => m.id === state.preferredMonitorId)
          : null;
      const chosen = preferred || primary;
      state.monitor = chosen;
      if (preferred && preferred.id !== primary.id) {
        needResendMonitorStream = true;
      }
      for (const m of info.system.monitors) {
        const opt = document.createElement("option");
        opt.value = String(m.id);
        opt.textContent = `${m.name} (${m.logical_width}x${m.logical_height})`;
        if (m.id === chosen.id) opt.selected = true;
        monSelect.appendChild(opt);
      }
      monSelect.classList.toggle("hidden", info.system.monitors.length <= 1);
    } else {
      state.monitors = [];
      monSelect.classList.add("hidden");
    }

    const hostTitle = info.device_name || info.remote_addr;
    const isRelay = String(info.remote_addr || "").startsWith("100.126.");
    const routeTag = isRelay ? "中继" : "直连";
    const badgedTitle = `${hostTitle} · ${routeTag}`;
    el("path-badge").textContent = badgedTitle;
    el("path-badge").title = `${hostTitle} (${info.remote_addr || ""} · ${info.path_label || routeTag})`;
    el("hud-mini-title").textContent = badgedTitle;
    el("rtt-metric").textContent = `${info.rtt_ms} ms`;
    el("hud-mini-rtt").textContent = `${info.rtt_ms} ms`;
    el("ipc-path-box").textContent = info.ipc_hub_path;
    setKillSwitchUi(Boolean(info.system && info.system.kill_switch_tripped));

    if (needResendMonitorStream) {
      invoke("update_stream_quality", {
        monitorId: state.monitor.id,
        fps: Number(el("fps-select").value),
        maxDimension: Number(el("res-select").value),
        quality: selectedQuality(),
        codec: selectedCodec(),
      }).catch(() => {});
    }

    if (isReconnect) {
      applyViewModeLayout(false);
      pushAuditLine(`网络已恢复，已自动重新连接 ${hostTitle} (${info.path_label})`);
      scheduleHudCollapse(1600);
      setTimeout(() => el("stage-container").focus(), 30);
    } else {
      pushAuditLine(`已连接远程桌面 ${hostTitle}：${info.path_label} (${info.remote_addr})`);
      enterImmersiveSessionView(hostTitle, info.rtt_ms);
      if (state.autoFitWindow && !state.isFullscreen) {
        fitControllerWindowToRemote(1.0, true);
      }
    }
  }

  async function cancelReconnectAndExit(reasonText = "已退出远控连接") {
    state.manualDisconnect = true;
    state.reconnecting = false;
    wakeReconnectWaiter();
    el("reconnect-overlay").classList.add("hidden");
    releaseAllHeldInputs();
    await invoke("disconnect_session").catch(() => {});
    await resetDisconnectedUi(reasonText);
  }

  async function runAutoReconnectLoop() {
    if (state.reconnecting || state.manualDisconnect || !state.lastConnectParams) return;
    state.reconnecting = true;
    state.connected = false;

    clearPendingDoubleDown();
    state.suppressNextDblClick = false;
    state.heldKeys.clear();
    state.codeToHeldKey.clear();
    state.heldButtons.clear();
    closeHardwareDecoder();

    el("status-badge").className = "hud-dot-warn";
    el("hud-mini-dot").className = "hud-dot-warn";
    el("reconnect-overlay").classList.remove("hidden");
    pushAuditLine("检测到连接中断，正在自动重连...");

    for (let attempt = 1; !state.manualDisconnect; attempt++) {
      const backoffMs = attempt === 1 ? 650 : Math.min(5000, 700 + attempt * 950);
      el("reconnect-title").textContent = `连接中断，正在自动重连 (第 ${attempt} 次)...`;
      el("reconnect-sub").textContent =
        attempt === 1
          ? "正在立即尝试恢复加密远控通道..."
          : `正在等待网络恢复（约 ${Math.ceil(backoffMs / 1000)} 秒后自动重试，也可点击“立即重连”）`;
      el("reconnect-now-btn").disabled = false;

      await waitReconnectDelay(backoffMs);
      if (state.manualDisconnect) break;

      el("reconnect-title").textContent = `正在重连远程设备 (第 ${attempt} 次)...`;
      el("reconnect-sub").textContent = "正在握手并恢复画面流，请稍候...";
      el("reconnect-now-btn").disabled = true;

      const dialParams = {
        ...state.lastConnectParams,
        fps: Number(el("fps-select").value),
        max_dimension: Number(el("res-select").value),
        quality: selectedQuality(),
        codec: selectedCodec(),
      };

      try {
        const info = await invoke("connect_session", { params: dialParams });
        if (state.manualDisconnect) {
          await invoke("disconnect_session").catch(() => {});
          break;
        }
        applyConnectedSessionInfo(info, true);
        return;
      } catch (err) {
        el("reconnect-now-btn").disabled = false;
        if (state.manualDisconnect) break;
        const msg = String(err);
        if (msg.includes("authentication rejected")) {
          await cancelReconnectAndExit("自动重连终止：对方配对密钥已变更");
          showError("对方配对密钥已刷新或变更，请输入新配对密钥后重新连接。");
          return;
        }
        el("reconnect-sub").textContent = `第 ${attempt} 次重连暂未响应，即将自动继续重试...`;
      }
    }
    el("reconnect-overlay").classList.add("hidden");
    state.reconnecting = false;
  }

  el("reconnect-now-btn").addEventListener("click", () => {
    wakeReconnectWaiter();
  });
  el("reconnect-cancel-btn").addEventListener("click", () => {
    cancelReconnectAndExit("已取消自动重连并返回主界面");
  });

  // ==================== 历史连接记录（一键直连 / 星标置顶 / 行内备注 / 删除） ====================
  ["remember-secret-check", "remember-ticket-check"].forEach((id, idx) => {
    const otherId = idx === 0 ? "remember-ticket-check" : "remember-secret-check";
    el(id).addEventListener("change", () => {
      el(otherId).checked = el(id).checked;
    });
  });

  function formatRelativeTime(unixMs) {
    if (!unixMs) return "";
    const diffSec = Math.max(0, Math.floor((Date.now() - unixMs) / 1000));
    if (diffSec < 60) return "刚刚";
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
    const d = new Date(unixMs);
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function formatOsBadge(osStr) {
    const low = (osStr || "").toLowerCase();
    if (low.includes("win")) return "Windows";
    if (low.includes("mac") || low.includes("darwin")) return "macOS";
    if (low.includes("linux")) return "Linux";
    return "远程主机";
  }

  async function dialWithExplicitParams(params) {
    showError(null);
    state.manualDisconnect = false;
    state.reconnecting = false;
    const btns = [el("connect-btn"), el("connect-ticket-btn")];
    btns.forEach((b) => { b.disabled = true; b.textContent = "正在连接..."; });
    try {
      closeHardwareDecoder();
      const info = await invoke("connect_session", { params });
      state.lastConnectParams = { ...params };
      state.preferredMonitorId = null;
      refreshConnectionHistory();
      applyConnectedSessionInfo(info, false);
    } catch (err) {
      showError(String(err));
    } finally {
      btns.forEach((b) => { b.disabled = false; b.textContent = "远程连接"; });
    }
  }

  async function connectFromHistoryEntry(entry, triggerBtn) {
    const hasDirectSecret = entry.mode === "direct" && entry.direct_addr && entry.token;
    const hasTicketSecret = entry.mode !== "direct" && entry.ticket;

    // 同步回填到上方拨号表单，方便查看
    if (entry.mode === "direct") {
      switchTab("direct");
      el("direct-addr").value = entry.direct_addr || "";
      el("direct-token").value = entry.token || "";
      el("direct-fp").value = entry.cert_fingerprint || "";
    } else {
      switchTab("ticket");
      el("ticket-input").value = entry.ticket || "";
      el("rendezvous-check").checked = Boolean(entry.rendezvous);
    }

    if (!hasDirectSecret && !hasTicketSecret) {
      showError(null);
      if (entry.mode === "direct") {
        el("direct-token").focus();
      } else {
        el("ticket-input").focus();
      }
      return;
    }

    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "连接中...";
    }
    try {
      await dialWithExplicitParams({
        mode: entry.mode,
        ticket: entry.ticket || null,
        direct_addr: entry.direct_addr || null,
        token: entry.token || null,
        fingerprint: entry.cert_fingerprint || null,
        rendezvous: entry.rendezvous !== false,
        mqtt_broker: null,
        fps: Number(el("fps-select").value),
        max_dimension: Number(el("res-select").value),
        quality: selectedQuality(),
        codec: selectedCodec(),
        remember_secret: true,
      });
    } finally {
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = "一键连接";
      }
    }
  }

  function renderConnectionHistory(entries) {
    const card = el("history-card");
    const list = el("history-list");
    const countEl = el("history-count");
    if (!Array.isArray(entries) || entries.length === 0) {
      card.classList.add("hidden");
      list.innerHTML = "";
      countEl.textContent = "0";
      return;
    }

    card.classList.remove("hidden");
    countEl.textContent = String(entries.length);
    list.innerHTML = "";

    for (const entry of entries) {
      const li = document.createElement("li");
      li.className = entry.pinned ? "history-tile is-pinned" : "history-tile";

      const top = document.createElement("div");
      top.className = "hist-top";

      const titleWrap = document.createElement("div");
      titleWrap.className = "hist-title-wrap";

      const osBadge = document.createElement("span");
      osBadge.className = "os-badge";
      osBadge.textContent = formatOsBadge(entry.os);

      const displayName = entry.alias || entry.device_name || entry.direct_addr || "远程设备";
      const nameSpan = document.createElement("span");
      nameSpan.className = "hist-name";
      nameSpan.textContent = displayName;
      nameSpan.title = entry.alias
        ? `${entry.alias} (主机名: ${entry.device_name})`
        : displayName;

      titleWrap.appendChild(osBadge);
      titleWrap.appendChild(nameSpan);

      const tools = document.createElement("div");
      tools.className = "hist-tools";

      const pinBtn = document.createElement("button");
      pinBtn.className = entry.pinned ? "tool-mini-btn pinned-star" : "tool-mini-btn";
      pinBtn.textContent = entry.pinned ? "★" : "☆";
      pinBtn.title = entry.pinned ? "取消置顶" : "置顶常用设备";
      pinBtn.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        const updated = await invoke("toggle_pin_connection_history", { id: entry.id }).catch(() => null);
        if (updated) renderConnectionHistory(updated);
      });

      const editBtn = document.createElement("button");
      editBtn.className = "tool-mini-btn";
      editBtn.textContent = "✎";
      editBtn.title = "设置设备备注名称（如：移动云电脑）";
      editBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        if (titleWrap.querySelector("input")) return;
        const inp = document.createElement("input");
        inp.type = "text";
        inp.className = "hist-rename-input";
        inp.value = entry.alias || entry.device_name || "";
        inp.placeholder = "输入备注名称，回车保存";
        nameSpan.classList.add("hidden");
        titleWrap.appendChild(inp);
        inp.focus();
        inp.select();

        let committed = false;
        const commitRename = async (cancel = false) => {
          if (committed) return;
          committed = true;
          if (cancel) {
            inp.remove();
            nameSpan.classList.remove("hidden");
            return;
          }
          const nextAlias = inp.value.trim();
          const updated = await invoke("rename_connection_history", {
            id: entry.id,
            alias: nextAlias.length > 0 && nextAlias !== entry.device_name ? nextAlias : null,
          }).catch(() => null);
          if (updated) {
            renderConnectionHistory(updated);
          } else {
            inp.remove();
            nameSpan.classList.remove("hidden");
          }
        };

        inp.addEventListener("keydown", (ke) => {
          if (ke.key === "Enter") {
            ke.preventDefault();
            commitRename(false);
          } else if (ke.key === "Escape") {
            ke.preventDefault();
            commitRename(true);
          }
        });
        inp.addEventListener("blur", () => commitRename(false));
      });

      const delBtn = document.createElement("button");
      delBtn.className = "tool-mini-btn del-btn";
      delBtn.textContent = "✕";
      delBtn.title = "删除此条历史记录";
      delBtn.addEventListener("click", async (ev) => {
        ev.stopPropagation();
        const updated = await invoke("delete_connection_history", { id: entry.id }).catch(() => null);
        if (updated) renderConnectionHistory(updated);
      });

      tools.appendChild(pinBtn);
      tools.appendChild(editBtn);
      tools.appendChild(delBtn);
      top.appendChild(titleWrap);
      top.appendChild(tools);

      const mid = document.createElement("div");
      mid.className = "hist-mid";
      const addrSpan = document.createElement("span");
      addrSpan.className = "hist-addr";
      addrSpan.textContent = entry.mode === "direct"
        ? (entry.direct_addr || "IP 直连")
        : `连接码 · ${entry.direct_addr || "P2P"}`;
      const timeSpan = document.createElement("span");
      timeSpan.className = "hist-time";
      timeSpan.textContent = formatRelativeTime(entry.last_connected_ms);
      mid.appendChild(addrSpan);
      mid.appendChild(timeSpan);

      const foot = document.createElement("div");
      foot.className = "hist-foot";
      const hasSecret =
        (entry.mode === "direct" && Boolean(entry.token)) ||
        (entry.mode !== "direct" && Boolean(entry.ticket));
      const secretTag = document.createElement("span");
      secretTag.className = hasSecret ? "saved-tag" : "saved-tag no-secret";
      secretTag.textContent = hasSecret ? "已保存密钥" : "需输入密钥";

      const dialBtn = document.createElement("button");
      dialBtn.className = "btn-quick-dial";
      dialBtn.textContent = hasSecret ? "一键连接" : "填入地址";
      dialBtn.addEventListener("click", () => connectFromHistoryEntry(entry, hasSecret ? dialBtn : null));

      foot.appendChild(secretTag);
      foot.appendChild(dialBtn);

      li.appendChild(top);
      li.appendChild(mid);
      li.appendChild(foot);
      list.appendChild(li);
    }
  }

  async function refreshConnectionHistory() {
    try {
      const entries = await invoke("list_connection_history");
      renderConnectionHistory(entries);
    } catch (e) {
      console.warn("list_connection_history:", e);
    }
  }

  el("clear-history-btn").addEventListener("click", async () => {
    const updated = await invoke("clear_connection_history").catch(() => null);
    if (updated) renderConnectionHistory(updated);
  });

  async function startRemoteConnection() {
    const params = {
      mode: state.mode,
      ticket: el("ticket-input").value,
      direct_addr: el("direct-addr").value,
      token: el("direct-token").value,
      fingerprint: el("direct-fp").value,
      rendezvous: el("rendezvous-check").checked,
      mqtt_broker: null,
      fps: Number(el("fps-select").value),
      max_dimension: Number(el("res-select").value),
      quality: selectedQuality(),
      codec: selectedCodec(),
      remember_secret: el("remember-secret-check").checked,
    };
    await dialWithExplicitParams(params);
  }

  // 支持直接把“100.126.x.x:19020 配对密钥”一次性粘贴进地址框并自动拆分填充两项
  function trySplitAddrAndTokenInput() {
    const raw = el("direct-addr").value.trim();
    const parts = raw.split(/[\s,|]+/).filter(Boolean);
    if (parts.length >= 2 && parts[0].includes(":")) {
      el("direct-addr").value = parts[0];
      el("direct-token").value = parts[1];
    }
  }
  el("direct-addr").addEventListener("input", trySplitAddrAndTokenInput);
  el("direct-addr").addEventListener("paste", () => setTimeout(trySplitAddrAndTokenInput, 0));

  el("connect-btn").addEventListener("click", startRemoteConnection);
  el("connect-ticket-btn").addEventListener("click", startRemoteConnection);
  [el("direct-addr"), el("direct-token")].forEach((inp) => {
    inp.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") {
        ev.preventDefault();
        startRemoteConnection();
      }
    });
  });

  el("disconnect-btn").addEventListener("click", async () => {
    await cancelReconnectAndExit("已主动断开远控连接");
  });

  // Dynamic Display, Codec, FPS & Resolution tuning
  const onQualityChange = () => {
    syncQualityPresets(false);
    const selectedMonId = selectedMonitorId();
    if (selectedMonId !== null) {
      state.preferredMonitorId = selectedMonId;
    }
    if (selectedMonId !== null && state.monitors.length > 0) {
      const found = state.monitors.find((m) => m.id === selectedMonId);
      if (found) {
        const changedMon = !state.monitor || state.monitor.id !== found.id;
        state.monitor = found;
        applyViewModeLayout(true);
        if (changedMon && state.connected && state.autoFitWindow && !state.isFullscreen) {
          fitControllerWindowToRemote(1.0, false);
        }
      }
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
      quality: selectedQuality(),
      codec: chosenCodec,
    }).catch((e) => console.warn("update_stream_quality:", e));
    el("stage-container").focus();
  };
  el("monitor-select").addEventListener("change", onQualityChange);
  el("quality-select").addEventListener("change", onQualityChange);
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
        reason: target ? "主控端点击紧急停止按钮" : null,
      });
      setKillSwitchUi(tripped);
      pushAuditLine(tripped ? "已触发紧急停止 — AI 操作已冻结！" : "已解除急停 — 恢复 AI 控制权限", tripped);
    } catch (e) {
      console.warn("set_kill_switch:", e);
    }
    el("stage-container").focus();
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
          apusdesk: {
            command: selfExecutablePath || "ApusDesk",
            args: ["mcp"],
          },
        },
      },
      null,
      2
    );
    await navigator.clipboard.writeText(snippet).catch(() => {});
    el("copy-mcp-btn").textContent = "已复制 MCP 配置！";
    setTimeout(() => { el("copy-mcp-btn").textContent = "复制 MCP 配置 (JSON)"; }, 1400);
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
          state.hasRenderedFrame = true;
          if (desktopCanvas.width !== videoFrame.displayWidth || desktopCanvas.height !== videoFrame.displayHeight) {
            desktopCanvas.width = videoFrame.displayWidth;
            desktopCanvas.height = videoFrame.displayHeight;
            desktopCtx.imageSmoothingEnabled = true;
            desktopCtx.imageSmoothingQuality = "high";
            overlayCanvas.width = videoFrame.displayWidth;
            overlayCanvas.height = videoFrame.displayHeight;
            applyViewModeLayout(false);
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
            pushAuditLine("被控端未启用 H.264 硬件编码，已自动切换至 JPEG 低延迟流");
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
      while (state.bitmapFrameQueue.length > 0) {
        const first = state.bitmapFrameQueue[0];

        // Fast Path: Coalesce all queued ZTM2 dirty-rect / multi-band frames of matching geometry,
        // cull earlier rectangles 100% occluded by newer rectangles BEFORE base64/JPEG decoding,
        // and decode all surviving patches in one parallel WebView worker batch!
        if (Array.isArray(first.rects) && first.rects.length > 0) {
          const mime = first.codec === "webp" ? "image/webp" : "image/jpeg";
          const targetW = first.width;
          const targetH = first.height;
          const rawRects = [];
          let latestId = state.lastRenderedFrameId;
          let motionCount = 0;

          while (state.bitmapFrameQueue.length > 0) {
            const peek = state.bitmapFrameQueue[0];
            if (
              !Array.isArray(peek.rects) ||
              peek.rects.length === 0 ||
              peek.codec !== first.codec ||
              peek.width !== targetW ||
              peek.height !== targetH
            ) {
              break;
            }
            const f = state.bitmapFrameQueue.shift();
            if (!f.keyframe && !seqIsNewer(f.frame_id, latestId)) {
              continue;
            }
            latestId = f.frame_id;
            if (!f.stationary_sharpen) {
              motionCount++;
            }
            for (const r of f.rects) {
              rawRects.push(r);
            }
          }

          if (rawRects.length === 0) {
            continue;
          }

          const survivingRects = [];
          for (let i = 0; i < rawRects.length; i++) {
            const r = rawRects[i];
            let occluded = false;
            for (let j = i + 1; j < rawRects.length; j++) {
              const later = rawRects[j];
              if (
                later.x <= r.x &&
                later.y <= r.y &&
                later.x + later.w >= r.x + r.w &&
                later.y + later.h >= r.y + r.h
              ) {
                occluded = true;
                break;
              }
            }
            if (!occluded) {
              survivingRects.push(r);
            }
          }

          const decoded = await Promise.all(
            survivingRects.map(async (r) => {
              const bytes = b64ToBytes(r.data_b64);
              const bmp = await createImageBitmap(new Blob([bytes], { type: mime }));
              return { r, bmp };
            })
          );

          if (targetW > 0 && targetH > 0) {
            if (desktopCanvas.width !== targetW || desktopCanvas.height !== targetH) {
              desktopCanvas.width = targetW;
              desktopCanvas.height = targetH;
              desktopCtx.imageSmoothingEnabled = true;
              desktopCtx.imageSmoothingQuality = "high";
              overlayCanvas.width = targetW;
              overlayCanvas.height = targetH;
              applyViewModeLayout(false);
            }
          }
          for (const { r, bmp } of decoded) {
            desktopCtx.drawImage(bmp, r.x, r.y, r.w, r.h);
            bmp.close();
          }
          state.lastRenderedFrameId = latestId;
          state.hasRenderedFrame = true;
          state.framesThisSec += motionCount;
          continue;
        }

        // Legacy single-blob Datagram fallback (<= v0.4.7 hosts)
        const f = state.bitmapFrameQueue.shift();
        if (!f.keyframe && !seqIsNewer(f.frame_id, state.lastRenderedFrameId)) {
          continue;
        }
        if (f.data_b64) {
          const mime = f.codec === "webp" ? "image/webp" : "image/jpeg";
          const bytes = b64ToBytes(f.data_b64);
          const bmp = await createImageBitmap(new Blob([bytes], { type: mime }));
          if (seqIsNewer(f.frame_id, state.lastRenderedFrameId)) {
            state.lastRenderedFrameId = f.frame_id;
            state.framesThisSec++;
            state.hasRenderedFrame = true;
            if (desktopCanvas.width !== bmp.width || desktopCanvas.height !== bmp.height) {
              desktopCanvas.width = bmp.width;
              desktopCanvas.height = bmp.height;
              desktopCtx.imageSmoothingEnabled = true;
              desktopCtx.imageSmoothingQuality = "high";
              overlayCanvas.width = bmp.width;
              overlayCanvas.height = bmp.height;
              applyViewModeLayout(false);
            }
            desktopCtx.drawImage(bmp, 0, 0);
          }
          bmp.close();
        }
      }
    } catch (e) {
      console.warn("frame decode error:", e);
    } finally {
      state.decodingFrame = false;
    }
  }

  listen("zerotwo://frame", (event) => {
    const f = event.payload;
    el("rtt-metric").textContent = `${f.rtt_ms} ms`;
    el("hud-mini-rtt").textContent = `${f.rtt_ms} ms`;

    if (f.codec === "h264_annex_b" || f.codec === "hevc_annex_b") {
      if (selectedCodec() !== "h264_annex_b" && selectedCodec() !== "hevc_annex_b") {
        return;
      }
      el("codec-metric").textContent = f.codec === "h264_annex_b" ? "H.264" : "HEVC";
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

    el("codec-metric").textContent = f.codec === "webp" ? "WebP" : "JPEG";
    if (f.keyframe) {
      state.bitmapFrameQueue.length = 0;
    }
    state.bitmapFrameQueue.push(f);
    processNextBitmapFrame();
  });

  listen("zerotwo://session-closed", () => {
    if (state.manualDisconnect || state.reconnecting) return;
    if (!state.connected) return;
    if (el("auto-reconnect-check").checked && state.lastConnectParams) {
      runAutoReconnectLoop();
    } else {
      resetDisconnectedUi("远端会话已断开");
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
        pushAuditLine(`AI 鼠标操作 ${k.action} @ (${k.logical_x}, ${k.logical_y})`, true);
      } else if (k.type === "ai_tool_invoked") {
        pushAuditLine(`AI 调用 ${k.tool}: ${k.summary}`);
      } else if (k.type === "kill_switch_changed") {
        setKillSwitchUi(k.tripped);
      }
    }
  });

  function tickEdgeAutoPan() {
    if (!state.connected || !state.pointerInWindow) return;
    if (
      state.viewMode !== "cover" &&
      state.viewMode !== "original" &&
      state.viewMode !== "zoom150"
    ) {
      return;
    }
    if (anyHudPopoverOpen() || hud.matches(":hover")) return;

    const stage = el("stage-container");
    if (!stage) return;
    const maxScrollX = stage.scrollWidth - stage.clientWidth;
    const maxScrollY = stage.scrollHeight - stage.clientHeight;
    if (maxScrollX <= 1 && maxScrollY <= 1) return;

    const vw = Math.max(1, window.innerWidth);
    const vh = Math.max(1, window.innerHeight);
    const px = state.pointerClientX;
    const py = state.pointerClientY;
    const EDGE_ZONE = 44;
    const MAX_SPEED = 14;

    if (maxScrollX > 1) {
      if (px < EDGE_ZONE) {
        stage.scrollLeft -= Math.ceil(MAX_SPEED * ((EDGE_ZONE - px) / EDGE_ZONE));
      } else if (px > vw - EDGE_ZONE) {
        stage.scrollLeft += Math.ceil(MAX_SPEED * ((px - (vw - EDGE_ZONE)) / EDGE_ZONE));
      }
    }
    if (maxScrollY > 1) {
      if (py < EDGE_ZONE) {
        stage.scrollTop -= Math.ceil(MAX_SPEED * ((EDGE_ZONE - py) / EDGE_ZONE));
      } else if (py > vh - EDGE_ZONE) {
        stage.scrollTop += Math.ceil(MAX_SPEED * ((py - (vh - EDGE_ZONE)) / EDGE_ZONE));
      }
    }
  }

  window.addEventListener("mousemove", (ev) => {
    state.pointerClientX = ev.clientX;
    state.pointerClientY = ev.clientY;
    state.pointerInWindow = true;
  });
  document.addEventListener("mouseleave", () => {
    state.pointerInWindow = false;
  });

  function renderOverlayLoop() {
    tickEdgeAutoPan();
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
    if (state.framesThisSec > 0) {
      el("fps-metric").textContent = `${state.framesThisSec} FPS`;
    } else if (state.connected && state.hasRenderedFrame) {
      el("fps-metric").textContent = "超清静止";
    } else {
      el("fps-metric").textContent = "0 FPS";
    }
    state.framesThisSec = 0;
  }, 1000);

  // ==================== 远程桌面键鼠事件精准转发 ====================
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

    if (
      state.pendingDoubleDown &&
      Math.hypot(lx - state.pendingDoubleDown.lx, ly - state.pendingDoubleDown.ly) > 4
    ) {
      flushPendingDoubleDown();
    }

    const now = performance.now();
    if (now - state.lastPointerSentAt < 14) return;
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

  function shouldTranslateMacCmdToRemoteCtrl() {
    return (
      IS_LOCAL_MAC &&
      state.macCmdAsCtrl &&
      state.remoteOs !== "macos" &&
      state.remoteOs !== "darwin"
    );
  }

  async function pushClipboardBeforeRemotePaste() {
    if (!state.clipboardSyncEnabled) return;
    await Promise.race([
      invoke("sync_local_clipboard_to_remote", { force: false }).catch(() => {}),
      new Promise((resolve) => setTimeout(resolve, 350)),
    ]);
  }

  function schedulePullClipboardAfterRemoteCopy() {
    if (!state.clipboardSyncEnabled) return;
    setTimeout(() => {
      invoke("pull_remote_clipboard_to_local", { force: false }).catch(() => {});
    }, 120);
  }

  el("stage-container").addEventListener("keydown", async (ev) => {
    if (!state.connected || !el("human-control-toggle").checked) return;
    if (ev.ctrlKey && ev.altKey && ev.key === "Escape") return;
    const k = mapDomKey(ev);
    if (!k) return;
    ev.preventDefault();
    if (ev.repeat && MODIFIER_KEYS.has(k)) return;

    const translateMacCmd = shouldTranslateMacCmdToRemoteCtrl();

    // 1. Mac 控制 Windows/Linux 时：按住 ⌘ 暂不立刻下发 Win 键（避免松开弹出开始菜单），待后续按键决定映射为 Ctrl+<Key> 还是 Win+<Key>
    if (translateMacCmd && k === "cmd" && !ev.ctrlKey && !ev.altKey) {
      if (!state.pendingMacMeta) {
        state.pendingMacMeta = {
          downAt: performance.now(),
          flushedAsWin: false,
          usedAsCtrl: false,
        };
      }
      return;
    }

    if (
      translateMacCmd &&
      (state.pendingMacMeta || ev.metaKey) &&
      !ev.ctrlKey &&
      !ev.altKey &&
      !MODIFIER_KEYS.has(k)
    ) {
      if (MAC_CMD_AS_CTRL_KEYS.has(k)) {
        if (state.pendingMacMeta) state.pendingMacMeta.usedAsCtrl = true;
        if (k === "v") {
          await pushClipboardBeforeRemotePaste();
        }
        const mods = ev.shiftKey ? ["ctrl", "shift", k] : ["ctrl", k];
        await invoke("send_remote_hotkey", { keys: mods }).catch(() => {});
        if (k === "c" || k === "x") {
          schedulePullClipboardAfterRemoteCopy();
        }
        return;
      }
      // 非编辑类快捷键（如 ⌘+D / ⌘+E / ⌘+L）：补发真实的远端 Win 键按下
      if (state.pendingMacMeta && !state.pendingMacMeta.flushedAsWin) {
        state.pendingMacMeta.flushedAsWin = true;
        state.heldKeys.add("cmd");
        await invoke("send_key_event", { key: "cmd", pressed: true }).catch(() => {});
      }
    }

    // 2. 原生 Ctrl+V / Ctrl+C / Ctrl+X（以及 Mac 控制 Mac 时的 ⌘+V / ⌘+C / ⌘+X）：粘贴前即时推送剪贴板、复制后即时拉取剪贴板
    const isNativePasteChord =
      k === "v" && ((ev.ctrlKey && !ev.altKey) || (!translateMacCmd && ev.metaKey && !ev.altKey));
    const isNativeCopyChord =
      (k === "c" || k === "x") &&
      ((ev.ctrlKey && !ev.altKey) || (!translateMacCmd && ev.metaKey && !ev.altKey));

    if (isNativePasteChord) {
      await pushClipboardBeforeRemotePaste();
    }

    if (ev.code && !state.codeToHeldKey.has(ev.code)) {
      state.codeToHeldKey.set(ev.code, k);
    }
    state.heldKeys.add(k);
    invoke("send_key_event", { key: k, pressed: true }).catch(() => {});

    if (isNativeCopyChord) {
      schedulePullClipboardAfterRemoteCopy();
    }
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

    if (k === "cmd" && state.pendingMacMeta) {
      const pm = state.pendingMacMeta;
      state.pendingMacMeta = null;
      if (pm.flushedAsWin) {
        state.heldKeys.delete("cmd");
        invoke("send_key_event", { key: "cmd", pressed: false }).catch(() => {});
      } else if (!pm.usedAsCtrl && performance.now() - pm.downAt < 420) {
        // 单独轻按 ⌘ 键 -> 触发远端 Windows 开始菜单
        invoke("send_key_event", { key: "cmd", pressed: null }).catch(() => {});
      }
    } else {
      if (!state.heldKeys.has(k)) {
        return;
      }
      state.heldKeys.delete(k);
      invoke("send_key_event", { key: k, pressed: false }).catch(() => {});
    }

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

  window.addEventListener("blur", releaseAllHeldInputs);
  el("stage-container").addEventListener("blur", releaseAllHeldInputs);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) releaseAllHeldInputs();
  });
  el("human-control-toggle").addEventListener("change", (ev) => {
    const on = ev.target.checked;
    el("hud-input-label").textContent = on ? "键鼠控制" : "仅观看";
    if (!on) releaseAllHeldInputs();
    el("stage-container").focus();
  });

  // ==================== 本机被控服务状态渲染与快捷复制 ====================
  let selfAgentTicket = "";
  let selfAgentToken = "";
  let selfDirectAddr = "";
  let selfCertFingerprint = "";
  let selfExecutablePath = "";

  function renderTokenDisplay() {
    if (!selfAgentToken) {
      el("self-token").textContent = "—";
      return;
    }
    el("self-token").textContent = state.tokenHidden ? "••••••••••••••••" : selfAgentToken;
    el("toggle-token-vis-btn").textContent = state.tokenHidden ? "显示" : "隐藏";
  }

  el("toggle-token-vis-btn").addEventListener("click", () => {
    state.tokenHidden = !state.tokenHidden;
    renderTokenDisplay();
  });

  function renderHostedAgentUi(info) {
    if (!info) return;
    if (info.executable_path) selfExecutablePath = info.executable_path;
    el("self-enabled-check").checked = Boolean(info.enabled);
    const autoOn = Boolean(info.autostart_enabled);
    el("self-autostart-check").checked = autoOn;
    el("home-autostart-check").checked = autoOn;
    if (info.permission) {
      el("self-perm-select").value = info.permission;
    }

    const badge = el("self-agent-badge");
    const peersEl = el("self-incoming-peers");

    if (!info.enabled || !info.descriptor) {
      selfAgentTicket = "";
      selfAgentToken = "";
      selfDirectAddr = "";
      badge.textContent = "● 被控服务已关闭";
      badge.className = "status-pill status-idle";
      el("self-direct-addr").textContent = "已暂停监听";
      renderTokenDisplay();
      el("copy-addr-btn").disabled = true;
      el("copy-token-btn").disabled = true;
      el("copy-combo-btn").disabled = true;
      el("copy-self-ticket-btn").disabled = true;
      el("regen-self-token-btn").disabled = true;
      peersEl.textContent = "已关闭外部连入";
      peersEl.style.color = "var(--muted)";
      return;
    }

    const d = info.descriptor;
    selfAgentTicket = d.ticket || "";
    selfAgentToken = d.pairing_token || "";
    selfCertFingerprint = d.cert_fingerprint || "";
    selfDirectAddr = info.preferred_addr || `0.0.0.0:${d.bound_port}`;

    const activePeers = Array.isArray(info.active_controllers) ? info.active_controllers : [];
    if (info.local_kill_switch_tripped) {
      badge.textContent = "● 本机 AI 已急停";
      badge.className = "status-pill status-halted";
    } else if (activePeers.length > 0) {
      badge.textContent = `● 正在被控 (${activePeers.length}台)`;
      badge.className = "status-pill status-ok";
    } else {
      badge.textContent = "● 本机服务已就绪";
      badge.className = "status-pill status-ok";
    }

    el("self-direct-addr").textContent = selfDirectAddr;
    renderTokenDisplay();
    el("copy-addr-btn").disabled = !selfDirectAddr;
    el("copy-token-btn").disabled = !selfAgentToken;
    el("copy-combo-btn").disabled = !(selfDirectAddr && selfAgentToken);
    el("copy-self-ticket-btn").disabled = !selfAgentTicket;
    el("regen-self-token-btn").disabled = info.mode === "external_daemon";

    if (activePeers.length > 0) {
      peersEl.textContent = `正在连入: ${activePeers.join(", ")}`;
      peersEl.style.color = "var(--ok)";
    } else {
      peersEl.textContent = "待机中";
      peersEl.style.color = "var(--muted)";
    }
  }

  async function refreshHostedAgentInfo() {
    try {
      const info = await invoke("get_hosted_agent_info");
      renderHostedAgentUi(info);
    } catch (e) {
      const badge = el("self-agent-badge");
      badge.textContent = "● 服务未就绪";
      badge.className = "status-pill status-idle";
      console.warn("get_hosted_agent_info:", e);
    }
  }

  el("self-enabled-check").addEventListener("change", async (ev) => {
    const want = ev.target.checked;
    try {
      const info = await invoke("set_hosted_agent_enabled", { enabled: want });
      renderHostedAgentUi(info);
      pushAuditLine(want ? "已开启本机被控服务" : "已关闭本机被控服务");
    } catch (e) {
      ev.target.checked = !want;
      showError(`切换本机被控状态失败: ${e}`);
    }
  });

  el("self-perm-select").addEventListener("change", async (ev) => {
    const perm = ev.target.value;
    try {
      const info = await invoke("set_hosted_agent_permission", { permission: perm });
      renderHostedAgentUi(info);
    } catch (e) {
      showError(`切换被控权限失败: ${e}`);
    }
  });

  el("regen-self-token-btn").addEventListener("click", async () => {
    try {
      const info = await invoke("regenerate_hosted_agent_token");
      renderHostedAgentUi(info);
      pushAuditLine("已刷新本机配对密钥");
    } catch (e) {
      showError(`刷新配对密钥失败: ${e}`);
    }
  });

  async function copyAddrWithFeedback() {
    if (!selfDirectAddr) return;
    await navigator.clipboard.writeText(selfDirectAddr).catch(() => {});
    const btn = el("copy-addr-btn");
    btn.textContent = "已复制 IP！";
    setTimeout(() => { btn.textContent = "一键复制 IP"; }, 1300);
  }

  async function copyTokenWithFeedback() {
    if (!selfAgentToken) return;
    await navigator.clipboard.writeText(selfAgentToken).catch(() => {});
    const btn = el("copy-token-btn");
    btn.textContent = "已复制！";
    setTimeout(() => { btn.textContent = "复制密钥"; }, 1300);
  }

  el("copy-combo-btn").addEventListener("click", async () => {
    if (!selfDirectAddr || !selfAgentToken) return;
    await navigator.clipboard.writeText(`${selfDirectAddr} ${selfAgentToken}`).catch(() => {});
    const btn = el("copy-combo-btn");
    btn.textContent = "已复制 IP + 密钥！";
    setTimeout(() => { btn.textContent = "一键复制虚拟组网 IP + 密钥"; }, 1500);
  });

  el("self-direct-addr").addEventListener("click", copyAddrWithFeedback);
  el("copy-addr-btn").addEventListener("click", copyAddrWithFeedback);
  el("self-token").addEventListener("click", copyTokenWithFeedback);
  el("copy-token-btn").addEventListener("click", copyTokenWithFeedback);

  el("copy-self-ticket-btn").addEventListener("click", async () => {
    if (!selfAgentTicket) return;
    const btn = el("copy-self-ticket-btn");
    await navigator.clipboard.writeText(selfAgentTicket).catch(() => {});
    const orig = btn.textContent;
    btn.textContent = "已复制连接码！";
    setTimeout(() => { btn.textContent = orig; }, 1400);
  });

  async function handleAutostartToggle(want) {
    try {
      const actual = Boolean(await invoke("set_agent_autostart", { enabled: want }));
      el("self-autostart-check").checked = actual;
      el("home-autostart-check").checked = actual;
      pushAuditLine(actual ? "已开启开机最小化自启（常驻任务栏与托盘）" : "已关闭开机自启");
    } catch (e) {
      el("self-autostart-check").checked = !want;
      el("home-autostart-check").checked = !want;
      showError(`开机自启设置失败: ${e}`);
    }
  }

  el("self-autostart-check").addEventListener("change", (ev) => handleAutostartToggle(ev.target.checked));
  el("home-autostart-check").addEventListener("change", (ev) => handleAutostartToggle(ev.target.checked));

  invoke("get_close_to_taskbar")
    .then((on) => {
      el("close-to-taskbar-check").checked = Boolean(on);
    })
    .catch(() => {});

  el("close-to-taskbar-check").addEventListener("change", async (ev) => {
    const want = ev.target.checked;
    try {
      const actual = await invoke("set_close_to_taskbar", { enabled: want });
      ev.target.checked = Boolean(actual);
    } catch (_) {
      ev.target.checked = !want;
    }
  });

  el("quit-app-btn").addEventListener("click", () => {
    invoke("quit_application").catch(() => {});
  });

  refreshConnectionHistory();
  refreshHostedAgentInfo().then(() => scanLanPeers());
  setInterval(refreshHostedAgentInfo, 2500);
  initProbe();
})();
