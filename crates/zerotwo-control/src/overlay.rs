//! Native Controlled-Host Floating Status Indicator Bar (`architecture_plan.md` Section 1 & 4.3).
//!
//! Displays a translucent, non-activating, click-through top-center pill banner on the controlled
//! computer whenever a remote controller or AI MCP session is active (or when the Emergency Kill
//! Switch is tripped), while excluding itself from screen captures (`NSWindowSharingNone` on macOS,
//! `WDA_EXCLUDEFROMCAPTURE` on Windows) so AI VLM screenshots are never polluted.
//!
//! Runs in a dedicated self-spawned main-thread helper mode (`--internal-overlay-helper`) driven
//! over a `stdin` pipe so:
//! 1. macOS `AppKit` `NSApplication` / `NSWindow` strictly executes on the OS Main Thread without
//!    interfering with `zerotwo-daemon`'s Tokio async runtime or showing a Dock icon.
//! 2. Headless / SSH / CI hosts without an interactive GUI display degrade cleanly with zero crash.
//! 3. Any daemon exit (including `SIGKILL`) closes the `stdin` pipe and terminates the overlay
//!    helper immediately (`EOF`), preventing orphaned windows.

use std::io::{BufRead, BufReader};
use std::process::Stdio;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command as AsyncCommand};
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub const INTERNAL_OVERLAY_HELPER_FLAG: &str = "--internal-overlay-helper";

/// Live state rendered by the controlled-host floating status indicator bar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HostOverlayState {
    pub visible: bool,
    pub active_sessions: usize,
    pub client_name: Option<String>,
    pub last_ai_action: Option<String>,
    pub kill_switch_tripped: bool,
    pub kill_switch_reason: Option<String>,
}

impl HostOverlayState {
    pub fn recompute_visibility(&mut self) {
        self.visible = self.active_sessions > 0 || self.kill_switch_tripped;
    }

    pub fn format_banner_text(&self) -> String {
        let hotkey_hint = if cfg!(target_os = "macos") {
            "Ctrl+Opt+Esc"
        } else {
            "Ctrl+Alt+Esc"
        };

        if self.kill_switch_tripped {
            let why = self
                .kill_switch_reason
                .as_deref()
                .unwrap_or("Emergency Stop Triggered");
            return format!("■ ZeroTwo AI FROZEN — {why}");
        }

        let peer = self.client_name.as_deref().unwrap_or("Controller");
        let sessions_tag = if self.active_sessions > 1 {
            format!("{peer} +{}", self.active_sessions - 1)
        } else {
            peer.to_string()
        };

        if let Some(ai_op) = &self.last_ai_action {
            format!("● ZeroTwo AI ({sessions_tag}) · {ai_op}  |  {hotkey_hint} to STOP")
        } else {
            format!("● ZeroTwo Remote Active ({sessions_tag})  |  {hotkey_hint} to STOP AI")
        }
    }
}

/// Parent-side handle inside `zerotwo-daemon` streaming `HostOverlayState` updates to the native
/// main-thread floating indicator helper process.
pub struct HostStatusOverlayProcess {
    child: Child,
    writer_task: JoinHandle<()>,
}

impl HostStatusOverlayProcess {
    /// Spawn the floating status indicator helper (`current_exe() --internal-overlay-helper`)
    /// subscribed to `state_rx`. Returns `None` gracefully if spawning fails in restricted sandboxes.
    pub fn spawn(mut state_rx: watch::Receiver<HostOverlayState>) -> Option<Self> {
        let exe = std::env::current_exe().ok()?;
        let mut child = AsyncCommand::new(exe)
            .arg(INTERNAL_OVERLAY_HELPER_FLAG)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .ok()?;

        let mut stdin = child.stdin.take()?;
        let writer_task = tokio::spawn(async move {
            loop {
                let current = state_rx.borrow_and_update().clone();
                if let Ok(mut line) = serde_json::to_string(&current) {
                    line.push('\n');
                    if stdin.write_all(line.as_bytes()).await.is_err()
                        || stdin.flush().await.is_err()
                    {
                        break;
                    }
                }
                if state_rx.changed().await.is_err() {
                    break;
                }
            }
        });

        Some(Self { child, writer_task })
    }

    pub async fn shutdown(mut self) {
        self.writer_task.abort();
        let _ = self.child.kill().await;
    }
}

impl Drop for HostStatusOverlayProcess {
    fn drop(&mut self) {
        self.writer_task.abort();
    }
}

/// Entrypoint executed on the OS Main Thread when `zerotwo-daemon --internal-overlay-helper` runs.
pub fn run_native_overlay_helper_from_stdin() -> i32 {
    #[cfg(target_os = "macos")]
    {
        macos_impl::run()
    }
    #[cfg(target_os = "windows")]
    {
        windows_impl::run()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        // Drain stdin until parent closes so helper lifecycle remains uniform across platforms
        let stdin = std::io::stdin();
        for line in BufReader::new(stdin.lock()).lines() {
            if line.is_err() {
                break;
            }
        }
        0
    }
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use std::ffi::{CString, c_char, c_void};
    use std::ptr;
    use std::sync::atomic::{AtomicPtr, Ordering};

    use super::{BufRead, BufReader, HostOverlayState};

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGDisplayBounds(display: u32) -> CGRect;
    }

    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend();
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
    }

    unsafe extern "C" {
        static _dispatch_main_q: c_void;
        fn dispatch_async_f(
            queue: *const c_void,
            context: *mut c_void,
            work: unsafe extern "C" fn(*mut c_void),
        );
    }

    static WINDOW_PTR: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
    static LABEL_PTR: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

    unsafe fn cls(name: &[u8]) -> *mut c_void {
        unsafe { objc_getClass(name.as_ptr() as *const c_char) }
    }

    unsafe fn sel(name: &[u8]) -> *mut c_void {
        unsafe { sel_registerName(name.as_ptr() as *const c_char) }
    }

    unsafe fn msg_ptr0(obj: *mut c_void, s: *mut c_void) -> *mut c_void {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s) }
    }

    unsafe fn msg_void0(obj: *mut c_void, s: *mut c_void) {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void) =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s) }
    }

    unsafe fn msg_void_ptr(obj: *mut c_void, s: *mut c_void, arg: *mut c_void) {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s, arg) }
    }

    unsafe fn msg_void_bool(obj: *mut c_void, s: *mut c_void, val: bool) {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, bool) =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s, val) }
    }

    unsafe fn msg_bool_isize(obj: *mut c_void, s: *mut c_void, val: isize) -> bool {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, isize) -> bool =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s, val) }
    }

    unsafe fn msg_void_isize(obj: *mut c_void, s: *mut c_void, val: isize) {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, isize) =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s, val) }
    }

    unsafe fn msg_void_usize(obj: *mut c_void, s: *mut c_void, val: usize) {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, usize) =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s, val) }
    }

    unsafe fn msg_void_f64(obj: *mut c_void, s: *mut c_void, val: f64) {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, f64) =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(obj, s, val) }
    }

    unsafe fn make_srgb_color(r: f64, g: f64, b: f64, a: f64) -> *mut c_void {
        let ns_color = unsafe { cls(b"NSColor\0") };
        let s = unsafe { sel(b"colorWithSRGBRed:green:blue:alpha:\0") };
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, f64, f64, f64, f64) -> *mut c_void =
            unsafe { std::mem::transmute(objc_msgSend as *const ()) };
        unsafe { f(ns_color, s, r, g, b, a) }
    }

    unsafe extern "C" fn apply_overlay_update_on_main(ctx: *mut c_void) {
        if ctx.is_null() {
            return;
        }
        let state = unsafe { Box::from_raw(ctx as *mut HostOverlayState) };
        let win = WINDOW_PTR.load(Ordering::Acquire);
        let label = LABEL_PTR.load(Ordering::Acquire);
        if win.is_null() || label.is_null() {
            return;
        }

        unsafe {
            let pool = objc_autoreleasePoolPush();
            let banner = state.format_banner_text();
            if let Ok(c_text) = CString::new(banner) {
                let ns_string_cls = cls(b"NSString\0");
                let str_sel = sel(b"stringWithUTF8String:\0");
                let f: unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    *const c_char,
                ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const ());
                let ns_str = f(ns_string_cls, str_sel, c_text.as_ptr());
                if !ns_str.is_null() {
                    msg_void_ptr(label, sel(b"setStringValue:\0"), ns_str);
                }
            }

            let bg = if state.kill_switch_tripped {
                make_srgb_color(0.76, 0.09, 0.24, 0.93)
            } else {
                make_srgb_color(0.06, 0.11, 0.19, 0.88)
            };
            if !bg.is_null() {
                msg_void_ptr(win, sel(b"setBackgroundColor:\0"), bg);
            }

            if state.visible {
                msg_void0(win, sel(b"orderFrontRegardless\0"));
            } else {
                msg_void_ptr(win, sel(b"orderOut:\0"), ptr::null_mut());
            }
            objc_autoreleasePoolPop(pool);
        }
    }

    pub fn run() -> i32 {
        unsafe {
            let main_display = CGMainDisplayID();
            if main_display == 0 {
                return 0;
            }
            let bounds = CGDisplayBounds(main_display);
            if bounds.size.width < 200.0 || bounds.size.height < 200.0 {
                return 0;
            }

            let ns_app = msg_ptr0(cls(b"NSApplication\0"), sel(b"sharedApplication\0"));
            if ns_app.is_null() {
                return 0;
            }
            // NSApplicationActivationPolicyAccessory = 1 (no Dock icon, no menu hijack, never steals focus)
            let _ = msg_bool_isize(ns_app, sel(b"setActivationPolicy:\0"), 1);

            let bar_w = 560.0_f64.min(bounds.size.width - 40.0);
            let bar_h = 30.0_f64;
            let (bar_x, bar_y) = compute_macos_top_pill_origin(bounds, bar_w, bar_h);
            let win_rect = CGRect {
                origin: CGPoint { x: bar_x, y: bar_y },
                size: CGSize {
                    width: bar_w,
                    height: bar_h,
                },
            };

            let raw_win = msg_ptr0(cls(b"NSWindow\0"), sel(b"alloc\0"));
            let init_win: unsafe extern "C" fn(
                *mut c_void,
                *mut c_void,
                CGRect,
                usize,
                usize,
                bool,
            ) -> *mut c_void = std::mem::transmute(objc_msgSend as *const ());
            // styleMask: 0 (Borderless), backing: 2 (NSBackingStoreBuffered), defer: false
            let win = init_win(
                raw_win,
                sel(b"initWithContentRect:styleMask:backing:defer:\0"),
                win_rect,
                0,
                2,
                false,
            );
            if win.is_null() {
                return 0;
            }

            msg_void_bool(win, sel(b"setReleasedWhenClosed:\0"), false);
            msg_void_bool(win, sel(b"setOpaque:\0"), false);
            msg_void_bool(win, sel(b"setHasShadow:\0"), true);
            msg_void_bool(win, sel(b"setIgnoresMouseEvents:\0"), true);
            // NSStatusWindowLevel = 25 (floats above regular & floating windows)
            msg_void_isize(win, sel(b"setLevel:\0"), 25);
            // CanJoinAllSpaces (1<<0) | Stationary (1<<4) | IgnoresCycle (1<<6)
            msg_void_usize(
                win,
                sel(b"setCollectionBehavior:\0"),
                (1 << 0) | (1 << 4) | (1 << 6),
            );
            // NSWindowSharingNone = 0 (invisible to ScreenCaptureKit/CGWindowList so AI screenshots stay clean!)
            msg_void_usize(win, sel(b"setSharingType:\0"), 0);

            let bg = make_srgb_color(0.06, 0.11, 0.19, 0.88);
            if !bg.is_null() {
                msg_void_ptr(win, sel(b"setBackgroundColor:\0"), bg);
            }

            let content = msg_ptr0(win, sel(b"contentView\0"));
            if !content.is_null() {
                msg_void_bool(content, sel(b"setWantsLayer:\0"), true);
                let layer = msg_ptr0(content, sel(b"layer\0"));
                if !layer.is_null() {
                    msg_void_f64(layer, sel(b"setCornerRadius:\0"), 14.0);
                    msg_void_bool(layer, sel(b"setMasksToBounds:\0"), true);
                }
            }

            let raw_label = msg_ptr0(cls(b"NSTextField\0"), sel(b"alloc\0"));
            let init_frame: unsafe extern "C" fn(*mut c_void, *mut c_void, CGRect) -> *mut c_void =
                std::mem::transmute(objc_msgSend as *const ());
            let label = init_frame(
                raw_label,
                sel(b"initWithFrame:\0"),
                CGRect {
                    origin: CGPoint { x: 14.0, y: 5.0 },
                    size: CGSize {
                        width: bar_w - 28.0,
                        height: 20.0,
                    },
                },
            );
            if !label.is_null() {
                msg_void_bool(label, sel(b"setEditable:\0"), false);
                msg_void_bool(label, sel(b"setSelectable:\0"), false);
                msg_void_bool(label, sel(b"setBezeled:\0"), false);
                msg_void_bool(label, sel(b"setDrawsBackground:\0"), false);
                // NSTextAlignmentCenter = 1
                msg_void_isize(label, sel(b"setAlignment:\0"), 1);

                let white = msg_ptr0(cls(b"NSColor\0"), sel(b"whiteColor\0"));
                if !white.is_null() {
                    msg_void_ptr(label, sel(b"setTextColor:\0"), white);
                }

                let font_cls = cls(b"NSFont\0");
                let font_sel = sel(b"boldSystemFontOfSize:\0");
                let make_font: unsafe extern "C" fn(*mut c_void, *mut c_void, f64) -> *mut c_void =
                    std::mem::transmute(objc_msgSend as *const ());
                let font = make_font(font_cls, font_sel, 12.5);
                if !font.is_null() {
                    msg_void_ptr(label, sel(b"setFont:\0"), font);
                }

                if !content.is_null() {
                    msg_void_ptr(content, sel(b"addSubview:\0"), label);
                }
            }

            WINDOW_PTR.store(win, Ordering::Release);
            LABEL_PTR.store(label, Ordering::Release);

            // Background stdin reader thread: dispatches state updates to Main Queue and exits on EOF!
            std::thread::Builder::new()
                .name("zerotwo-overlay-stdin".into())
                .spawn(|| {
                    let stdin = std::io::stdin();
                    for line in BufReader::new(stdin.lock()).lines() {
                        match line {
                            Ok(raw) => {
                                if let Ok(state) = serde_json::from_str::<HostOverlayState>(&raw) {
                                    let boxed = Box::into_raw(Box::new(state)) as *mut c_void;
                                    dispatch_async_f(
                                        &raw const _dispatch_main_q,
                                        boxed,
                                        apply_overlay_update_on_main,
                                    );
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    std::process::exit(0);
                })
                .ok();

            msg_void0(ns_app, sel(b"run\0"));
        }
        0
    }

    unsafe fn compute_macos_top_pill_origin(
        fallback_bounds: CGRect,
        bar_w: f64,
        bar_h: f64,
    ) -> (f64, f64) {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let main_screen = msg_ptr0(cls(b"NSScreen\0"), sel(b"mainScreen\0"));
            if !main_screen.is_null() {
                let get_rect: unsafe extern "C" fn(*mut c_void, *mut c_void) -> CGRect =
                    std::mem::transmute(objc_msgSend as *const ());
                let vis = get_rect(main_screen, sel(b"visibleFrame\0"));
                if vis.size.width >= 200.0 && vis.size.height >= 120.0 {
                    let x = vis.origin.x + ((vis.size.width - bar_w) * 0.5).max(10.0);
                    let y = (vis.origin.y + vis.size.height - bar_h - 8.0).max(vis.origin.y + 10.0);
                    return (x, y);
                }
            }
        }
        // Fallback clearing both standard 24pt and 44pt camera-notch macOS menu bars
        let x = ((fallback_bounds.size.width - bar_w) * 0.5).max(10.0);
        let y = (fallback_bounds.size.height - bar_h - 52.0).max(20.0);
        (x, y)
    }
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::OnceLock;

    use parking_lot::Mutex;

    use super::{BufRead, BufReader, HostOverlayState};

    type HWND = *mut c_void;
    type HDC = *mut c_void;
    type HBRUSH = *mut c_void;

    #[repr(C)]
    struct RECT {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct PAINTSTRUCT {
        hdc: HDC,
        f_erase: i32,
        rc_paint: RECT,
        f_restore: i32,
        f_inc_update: i32,
        rgb_reserved: [u8; 32],
    }

    #[repr(C)]
    struct WNDCLASSW {
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(HWND, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: *mut c_void,
        h_icon: *mut c_void,
        h_cursor: *mut c_void,
        hbr_background: HBRUSH,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    struct MSG {
        hwnd: HWND,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassW(wc: *const WNDCLASSW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: HWND,
            menu: *mut c_void,
            instance: *mut c_void,
            param: *mut c_void,
        ) -> HWND;
        fn SetLayeredWindowAttributes(hwnd: HWND, cr_key: u32, alpha: u8, flags: u32) -> i32;
        fn SetWindowDisplayAffinity(hwnd: HWND, affinity: u32) -> i32;
        fn ShowWindow(hwnd: HWND, cmd_show: i32) -> i32;
        fn InvalidateRect(hwnd: HWND, rect: *const RECT, erase: i32) -> i32;
        fn PostMessageW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn GetMessageW(msg: *mut MSG, hwnd: HWND, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const MSG) -> i32;
        fn DispatchMessageW(msg: *const MSG) -> isize;
        fn DefWindowProcW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn BeginPaint(hwnd: HWND, ps: *mut PAINTSTRUCT) -> HDC;
        fn EndPaint(hwnd: HWND, ps: *const PAINTSTRUCT) -> i32;
        fn GetClientRect(hwnd: HWND, rect: *mut RECT) -> i32;
        fn FillRect(hdc: HDC, rect: *const RECT, brush: HBRUSH) -> i32;
        fn DrawTextW(hdc: HDC, text: *const u16, len: i32, rect: *mut RECT, format: u32) -> i32;
        fn GetSystemMetrics(index: i32) -> i32;
    }

    #[link(name = "gdi32")]
    unsafe extern "system" {
        fn CreateSolidBrush(color: u32) -> HBRUSH;
        fn DeleteObject(obj: *mut c_void) -> i32;
        fn SetBkMode(hdc: HDC, mode: i32) -> i32;
        fn SetTextColor(hdc: HDC, color: u32) -> u32;
    }

    const WM_PAINT: u32 = 0x000F;
    const WM_APP_UPDATE: u32 = 0x8001;
    const WS_POPUP: u32 = 0x8000_0000;
    const WS_EX_TOPMOST: u32 = 0x0000_0008;
    const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
    const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
    const WS_EX_LAYERED: u32 = 0x0008_0000;
    const WS_EX_NOACTIVATE: u32 = 0x0800_0000;
    const LWA_ALPHA: u32 = 0x0000_0002;
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;
    const SW_HIDE: i32 = 0;
    const SW_SHOWNOACTIVATE: i32 = 4;

    static OVERLAY_STATE: OnceLock<Mutex<HostOverlayState>> = OnceLock::new();

    fn state_cell() -> &'static Mutex<HostOverlayState> {
        OVERLAY_STATE.get_or_init(|| Mutex::new(HostOverlayState::default()))
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        match msg {
            WM_APP_UPDATE => {
                let visible = state_cell().lock().visible;
                unsafe {
                    ShowWindow(hwnd, if visible { SW_SHOWNOACTIVATE } else { SW_HIDE });
                    InvalidateRect(hwnd, ptr::null(), 1);
                }
                0
            }
            WM_PAINT => {
                let snap = state_cell().lock().clone();
                unsafe {
                    let mut ps: PAINTSTRUCT = std::mem::zeroed();
                    let hdc = BeginPaint(hwnd, &mut ps);
                    let mut rc = RECT {
                        left: 0,
                        top: 0,
                        right: 0,
                        bottom: 0,
                    };
                    GetClientRect(hwnd, &mut rc);
                    let bg_bgr = if snap.kill_switch_tripped {
                        0x003C_18C2
                    } else {
                        0x0030_1C10
                    };
                    let brush = CreateSolidBrush(bg_bgr);
                    FillRect(hdc, &rc, brush);
                    DeleteObject(brush);
                    SetBkMode(hdc, 1); // TRANSPARENT
                    SetTextColor(hdc, 0x00FF_FFFF);
                    let wide: Vec<u16> = snap.format_banner_text().encode_utf16().collect();
                    // DT_CENTER (0x1) | DT_VCENTER (0x4) | DT_SINGLELINE (0x20)
                    DrawTextW(hdc, wide.as_ptr(), wide.len() as i32, &mut rc, 0x25);
                    EndPaint(hwnd, &ps);
                }
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    }

    pub fn run() -> i32 {
        unsafe {
            let screen_w = GetSystemMetrics(0);
            if screen_w <= 0 {
                return 0;
            }
            let cls_name: Vec<u16> = "ZeroTwoStatusOverlay\0".encode_utf16().collect();
            let wc = WNDCLASSW {
                style: 0,
                lpfn_wnd_proc: wnd_proc,
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: ptr::null_mut(),
                h_icon: ptr::null_mut(),
                h_cursor: ptr::null_mut(),
                hbr_background: ptr::null_mut(),
                lpsz_menu_name: ptr::null(),
                lpsz_class_name: cls_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let bar_w = 560.min((screen_w - 40).max(240));
            let bar_x = ((screen_w - bar_w) / 2).max(10);
            let hwnd = CreateWindowExW(
                WS_EX_TOPMOST
                    | WS_EX_LAYERED
                    | WS_EX_TRANSPARENT
                    | WS_EX_TOOLWINDOW
                    | WS_EX_NOACTIVATE,
                cls_name.as_ptr(),
                cls_name.as_ptr(),
                WS_POPUP,
                bar_x,
                16,
                bar_w,
                32,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            );
            if hwnd.is_null() {
                return 0;
            }
            SetLayeredWindowAttributes(hwnd, 0, 232, LWA_ALPHA);
            if SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) == 0 {
                // Fallback for older Windows 10 builds (< 2004) where only WDA_MONITOR (0x01) is supported
                SetWindowDisplayAffinity(hwnd, 0x0000_0001);
            }

            let hwnd_usize = hwnd as usize;
            std::thread::spawn(move || {
                let stdin = std::io::stdin();
                for line in BufReader::new(stdin.lock()).lines() {
                    match line {
                        Ok(raw) => {
                            if let Ok(st) = serde_json::from_str::<HostOverlayState>(&raw) {
                                *state_cell().lock() = st;
                                PostMessageW(hwnd_usize as HWND, WM_APP_UPDATE, 0, 0);
                            }
                        }
                        Err(_) => break,
                    }
                }
                std::process::exit(0);
            });

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_overlay_banner_formatting_and_visibility_transitions() {
        let mut st = HostOverlayState::default();
        st.recompute_visibility();
        assert!(!st.visible);

        st.active_sessions = 1;
        st.client_name = Some("ZeroTwo-GUI".into());
        st.recompute_visibility();
        assert!(st.visible);
        assert!(st.format_banner_text().contains("ZeroTwo Remote Active"));

        st.last_ai_action = Some("mouse_action(click)".into());
        assert!(st.format_banner_text().contains("mouse_action(click)"));

        st.kill_switch_tripped = true;
        st.kill_switch_reason = Some("Physical hotkey".into());
        st.active_sessions = 0;
        st.recompute_visibility();
        assert!(
            st.visible,
            "overlay must stay visible while Kill Switch is tripped even if session disconnects"
        );
        assert!(st.format_banner_text().contains("FROZEN"));
        assert!(st.format_banner_text().contains("Physical hotkey"));
    }
}
