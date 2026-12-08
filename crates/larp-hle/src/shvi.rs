//! Script Hook VI (`LARP_SHVI=1`, off by default): plugin scripts (`*.asi`)
//! for the title, in the manner of Script Hook V, run on the title's own
//! script thread.
//!
//! Ported from Darner (the `shvi` work tree's `crates/darner-hle/src/shvi.rs`,
//! GPL-3.0; run there on 2026-12-04 with 6,798 natives loaded), without the
//! VX Overlay add-on's trainer channel.
//!
//! The title's script interpreter calls every native through one
//! instruction pair at [`SITE`] (`vzeroupper; call r15`, title build
//! b99f876b...). [`install`] puts an entry hook there
//! (`larp_loader::callhook::hook_entry`, bytes checked first): before a
//! native of the title's runs, [`at_native`] is called on that script
//! thread. Once a frame (`larp_gpu::frame::current`), on the first thread
//! that reaches it while the running script has a handler object (natives
//! that act for "the calling script" crash without one), it switches into
//! each plugin script's fiber whose wait is over. A plugin calls natives
//! with [`native_init`] / [`native_push64`] / [`native_call`]: the handler is
//! looked up by hash in the native list (`<folder>\natives.txt`, `hash rva`
//! per line, each checked at load: the handler names its own hash in its
//! first KiB) and called with the title's call context `{ args, ret, count }`.
//! `script_wait` switches back to the title.
//!
//! The folder is `LARP_SHVI_DIR`, else `shvi` in `LARP_DATA_DIR`:
//! `ScriptHookVI.dll` (the API plugins link to; Darner's
//! `apps/scripthookvi`, unchanged, its table is [`Api`]) is loaded and given
//! [`API`]; then every `*.asi` in its `scripts` folder. The native list and
//! anything else made from the title stay there, never in this tree.
//!
//! A plugin that exports `larp_set_host` is also given [`LARP_API`]: larp's
//! own additions for a mod menu (a panel drawn by the layer's overlay at a
//! side of the picture and one in the bottom right corner, the title's input
//! held while the menu is open, the host pads' buttons) and, from version 2,
//! the title's own script wrappers that create peds, objects and vehicles
//! ([`script`]: what the async natives need and a plugin cannot give them).
//!
//! Plugins built with ScriptHook VI's SDK (modpapi/scripthook-vi: they export
//! `shvi_plugin_load` and take its function table) run here too, beside these:
//! [`sdk`] gives them that table and calls their natives by name, through
//! `native-names.txt`.

mod pools;
mod script;
mod sdk;

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use larp_loader::callhook::{self, Regs};
use windows_sys::Win32::System::Threading::{
    ConvertFiberToThread, ConvertThreadToFiber, CreateFiber, GetCurrentThreadId, IsThreadAFiber, SwitchToFiber,
};

/// The interpreter's native call, as an offset in the image (title build b99f876b...).
const SITE: usize = 0x3de_750b;
/// `vzeroupper; call r15`: whole, position-independent instructions, replayed by the hook's thunk.
const SITE_BYTES: [u8; 6] = [0xC5, 0xF8, 0x77, 0x41, 0xFF, 0xD7];
/// The title's getter of the running script's handler object (null for a script without one).
const SCRIPT_HANDLER: usize = 0x00A5_4D90;
const SCRIPT_HANDLER_BYTES: [u8; 10] = [0x56, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8D, 0x74, 0x24, 0x2C];
/// Script Hook VI API version handed to ScriptHookVI.dll.
pub const API_VERSION: u32 = 1;

static BASE: AtomicUsize = AtomicUsize::new(0);
static READY: AtomicBool = AtomicBool::new(false);
/// The thread that runs plugin scripts (the first script thread with a handler object).
static OWNER: AtomicU32 = AtomicU32::new(0);
/// When a script thread first came by with a handler (ms + 1; 0 not yet), and how long threads are
/// watched from then before plugins are given one.
static FIRST_HANDLER_MS: AtomicU64 = AtomicU64::new(0);
const OWNER_WATCH_MS: u64 = 6_000;
/// The frame of the last tick of portable plugin scripts ([`follow_handler`]), and a tick running.
static LAST_FRAME_ANY: AtomicU64 = AtomicU64::new(u64::MAX);
/// `LARP_SHVI_FOLLOW=script`: the title's script thread the plugins' ticks run under (the one their home ticks
/// first came under), and when a tick last ran under it (ms).
static HOME_SCRIPT: AtomicUsize = AtomicUsize::new(0);
static LAST_ANY_MS: AtomicU64 = AtomicU64::new(0);
/// Under `script`, the home thread runs portable plugins itself when their script has not come by for this long.
const HOME_SCRIPT_STALE_MS: u64 = 1000;
static BUSY: AtomicBool = AtomicBool::new(false);
/// The frame of the last tick.
static LAST_FRAME: AtomicU64 = AtomicU64::new(u64::MAX);
/// The fiber of the title's script thread during a tick (0 outside one).
static MAIN_FIBER: AtomicUsize = AtomicUsize::new(0);
/// Index of the plugin script whose fiber runs now (usize::MAX: none).
static CURRENT: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Whether Script Hook VI is asked for.
pub fn enabled() -> bool {
    std::env::var_os("LARP_SHVI").is_some_and(|v| v == "1")
}

/// `LARP_SHVI_DIR`, else `shvi` in `LARP_DATA_DIR`, else `shvi` beside larp.exe.
fn folder() -> PathBuf {
    if let Some(dir) = std::env::var_os("LARP_SHVI_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(data) = std::env::var_os("LARP_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(data).join("shvi");
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("shvi")))
        .unwrap_or_else(|| PathBuf::from("shvi"))
}

// ---------------------------------------------------------------------------------------------
// Natives

/// hash -> handler address.
static NATIVES: OnceLock<std::collections::HashMap<u64, usize>> = OnceLock::new();

fn load_natives(base: usize, size: usize) -> std::collections::HashMap<u64, usize> {
    let path = folder().join("natives.txt");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "shvi: no native list: plugins cannot call natives");
            return Default::default();
        }
    };
    let (mut map, mut refused) = (std::collections::HashMap::new(), 0usize);
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut it = line.split_whitespace();
        let (Some(h), Some(r)) = (it.next(), it.next()) else { continue };
        let (Ok(hash), Ok(rva)) = (
            u64::from_str_radix(h.trim_start_matches("0x"), 16),
            usize::from_str_radix(r.trim_start_matches("0x"), 16),
        ) else {
            continue;
        };
        match handler_of(base, size, hash, rva) {
            Some(handler) => {
                map.insert(hash, handler);
            }
            None => refused += 1,
        }
    }
    tracing::info!(natives = map.len(), refused, "shvi: native list loaded");
    // The names SDK plugins call natives by, and the natives the scripts never call.
    sdk::load_names(&folder().join("native-names.txt"), &mut map, |hash, rva| handler_of(base, size, hash, rva));
    map
}

/// The handler at `rva` if it is native `hash`'s: it names its own hash in its first KiB.
fn handler_of(base: usize, size: usize, hash: u64, rva: usize) -> Option<usize> {
    if rva == 0 || rva + 1024 > size {
        return None;
    }
    // SAFETY: inside the mapped image (checked against its size above).
    let code = unsafe { std::slice::from_raw_parts((base + rva) as *const u8, 1024) };
    code.windows(8).any(|w| w == hash.to_le_bytes()).then_some(base + rva)
}

/// The title's call context, as its handlers read it.
#[repr(C)]
struct Ctx {
    args: *const u64,
    ret: *mut u64,
    count: i32,
}

/// The call being built by a plugin (only the owner thread calls natives; fibers share it).
struct Call {
    hash: u64,
    args: [u64; 32],
    count: usize,
    ret: [u64; 16],
}
static mut CALL: Call = Call { hash: 0, args: [0; 32], count: 0, ret: [0; 16] };
static WRONG_THREAD: AtomicU64 = AtomicU64::new(0);

/// Whether this OS thread is inside a plugin tick right now (one tick at a time, see `BUSY`). Not "the owner
/// thread": in follow modes ticks run on other threads too, and refusing their natives there made vimp read its
/// replica peds as gone and make them again and again (2026-12-08, clones of the player in script mode).
fn in_script() -> bool {
    MAIN_FIBER.load(Ordering::Relaxed) != 0 && IN_TICK.get()
}

unsafe extern "C" fn native_init(hash: u64) {
    // SAFETY: only the owner thread's fibers build calls (checked at the call).
    unsafe {
        let c = &mut *std::ptr::addr_of_mut!(CALL);
        c.hash = hash;
        c.count = 0;
        // Zeroed, as Darner's channel gave each call fresh slots: a handler that reads past what was
        // pushed gets 0, never the last call's handle or pointer.
        c.args = [0; 32];
    }
}

unsafe extern "C" fn native_push64(value: u64) {
    // SAFETY: as native_init.
    unsafe {
        let c = &mut *std::ptr::addr_of_mut!(CALL);
        if c.count < c.args.len() {
            c.args[c.count] = value;
            c.count += 1;
        }
    }
}

/// Calls the native built with init/push; returns the return slots (zeroed when refused).
unsafe extern "C" fn native_call() -> *mut u64 {
    // SAFETY: as native_init.
    let c = unsafe { &mut *std::ptr::addr_of_mut!(CALL) };
    c.ret = [0; 16];
    if !in_script() {
        if WRONG_THREAD.fetch_add(1, Ordering::Relaxed) < 5 {
            tracing::warn!(hash = format_args!("{:016x}", c.hash), "shvi: native called outside a script tick: refused");
        }
        return c.ret.as_mut_ptr();
    }
    let Some(&handler) = NATIVES.get().and_then(|m| m.get(&c.hash)) else {
        tracing::warn!(hash = format_args!("{:016x}", c.hash), "shvi: unknown native: refused");
        return c.ret.as_mut_ptr();
    };
    let ctx = Ctx { args: c.args.as_ptr(), ret: c.ret.as_mut_ptr(), count: c.count as i32 };
    // SAFETY: a handler of the title's (its hash checked at load), called the way the interpreter
    // calls it, on the script thread during a tick.
    let f: unsafe extern "system" fn(*const Ctx) = unsafe { std::mem::transmute(handler) };
    unsafe { f(&ctx) };
    c.ret.as_mut_ptr()
}

// ---------------------------------------------------------------------------------------------
// Scripts (fibers)

type ScriptMain = unsafe extern "C" fn();
type KeyboardHandler = unsafe extern "C" fn(u32, u16, u8, i32, i32, i32, i32);

/// How a script is started.
#[derive(Clone, Copy)]
enum Entry {
    /// Script Hook V's way: `main()`.
    Main(ScriptMain),
    /// ScriptHook VI's SDK's: `f(user)`.
    WithUser(sdk::ScriptFn, usize),
}

struct Script {
    module: usize,
    entry: Entry,
    fiber: usize,
    wake: u64,
}

static SCRIPTS: Mutex<Vec<Script>> = Mutex::new(Vec::new());
static KEYBOARD: Mutex<Vec<KeyboardHandler>> = Mutex::new(Vec::new());

/// Milliseconds since the first call (a wait's clock).
fn now_ms() -> u64 {
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START.get_or_init(std::time::Instant::now).elapsed().as_millis() as u64
}

unsafe extern "C" fn script_register(module: usize, main: ScriptMain) {
    tracing::info!(module = format_args!("{module:#x}"), "shvi: script registered");
    SCRIPTS.lock().unwrap_or_else(|e| e.into_inner()).push(Script { module, entry: Entry::Main(main), fiber: 0, wake: 0 });
}

unsafe extern "C" fn script_unregister(module: usize) {
    // A running fiber is left parked (never woken); deleting it under itself is not safe.
    for s in SCRIPTS.lock().unwrap_or_else(|e| e.into_inner()).iter_mut().filter(|s| s.module == module) {
        s.wake = u64::MAX;
    }
}

unsafe extern "C" fn script_wait(ms: u32) {
    let i = CURRENT.load(Ordering::Relaxed);
    let main = MAIN_FIBER.load(Ordering::Relaxed);
    if i == usize::MAX || main == 0 {
        // Not in a script fiber: nothing to give back to.
        return;
    }
    if let Some(s) = SCRIPTS.lock().unwrap_or_else(|e| e.into_inner()).get_mut(i) {
        s.wake = if ms == u32::MAX { u64::MAX } else { now_ms() + u64::from(ms) };
    }
    // SAFETY: the tick's own fiber, alive while it runs.
    unsafe { SwitchToFiber(main as *const c_void) };
}

unsafe extern "system" fn fiber_main(param: *mut c_void) {
    let i = param as usize;
    let entry = SCRIPTS.lock().unwrap_or_else(|e| e.into_inner()).get(i).map(|s| s.entry);
    match entry {
        // SAFETY: the plugin's entry point, given to scriptRegister.
        Some(Entry::Main(main)) => unsafe { main() },
        // SAFETY: the plugin's script and its own user pointer, given to script_register.
        Some(Entry::WithUser(f, user)) => unsafe { f(user as *mut c_void) },
        None => {}
    }
    // A script that returns is done: park it.
    loop {
        // SAFETY: as script_wait.
        unsafe { script_wait(u32::MAX) };
    }
}

unsafe extern "C" fn keyboard_register(f: KeyboardHandler) {
    KEYBOARD.lock().unwrap_or_else(|e| e.into_inner()).push(f);
}

unsafe extern "C" fn keyboard_unregister(f: KeyboardHandler) {
    KEYBOARD.lock().unwrap_or_else(|e| e.into_inner()).retain(|&g| g as usize != f as usize);
}

static KEYS_DOWN: Mutex<[bool; 256]> = Mutex::new([false; 256]);

/// Key transitions since the last tick, to the keyboard handlers, while the title's window is in front.
fn poll_keyboard() {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
    let handlers = KEYBOARD.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let sdk_keys = sdk::wants_keys();
    if handlers.is_empty() && !sdk_keys {
        return;
    }
    let mut pid = 0;
    // SAFETY: plain queries.
    unsafe { GetWindowThreadProcessId(GetForegroundWindow(), &mut pid) };
    if pid != std::process::id() {
        return;
    }
    let mut down = KEYS_DOWN.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: plain query.
    let alt = unsafe { GetAsyncKeyState(0x12) } < 0;
    for vk in 1u32..255 {
        // SAFETY: plain query.
        let now = unsafe { GetAsyncKeyState(vk as i32) } < 0;
        let was = down[vk as usize];
        if now != was {
            down[vk as usize] = now;
            for h in &handlers {
                // SAFETY: the plugin's handler; SHV's arguments (key, repeats, scan, extended, alt, wasDown, isUp).
                unsafe { h(vk, 1, 0, 0, i32::from(alt), i32::from(was), i32::from(!now)) };
            }
            if sdk_keys {
                sdk::key(vk, now);
            }
        }
    }
}

/// What the ticks did since the last `shvi: ticks` line (every 15 s): how often they ran, how many
/// title frames went by between them, and how long each plugin script held the script thread (a
/// plugin that ran ~5 times a second with the title at 57 fps, 2026-12-08, is how this came in).
#[derive(Default)]
struct TickStats {
    since: Option<std::time::Instant>,
    ticks: u32,
    last_frame: Option<u64>,
    /// Ticks that came more than one frame after the last, and the longest such gap (frames).
    late: u32,
    max_frame_gap: u64,
    total_us: u64,
    max_us: u64,
    sdk_us: u64,
    sdk_max_us: u64,
    /// Per script index: module, total and longest time in its fiber (us), switches into it.
    scripts: Vec<(usize, u64, u64, u32)>,
    /// The title's script under which ticks ran and the OS thread: (script thread, its id, OS thread, ticks).
    under: Vec<(usize, u32, u32, u32)>,
}

static STATS: Mutex<Option<TickStats>> = Mutex::new(None);

fn note_tick(frame: u64, took_us: u64, sdk_us: u64, per_script: &[(usize, usize, u64)]) {
    let mut g = STATS.lock().unwrap_or_else(|e| e.into_inner());
    let st = g.get_or_insert_with(TickStats::default);
    let now = std::time::Instant::now();
    let since = *st.since.get_or_insert(now);
    st.ticks += 1;
    if let Some(l) = st.last_frame {
        let gap = frame.saturating_sub(l);
        if gap > 1 {
            st.late += 1;
        }
        st.max_frame_gap = st.max_frame_gap.max(gap);
    }
    st.last_frame = Some(frame);
    let (sthread, sid) = script::current_script();
    // SAFETY: plain query.
    let os = unsafe { GetCurrentThreadId() };
    if let Some(u) = st.under.iter_mut().find(|u| u.0 == sthread && u.1 == sid && u.2 == os) {
        u.3 += 1;
    } else if st.under.len() < 32 {
        st.under.push((sthread, sid, os, 1));
    }
    st.total_us += took_us;
    st.max_us = st.max_us.max(took_us);
    st.sdk_us += sdk_us;
    st.sdk_max_us = st.sdk_max_us.max(sdk_us);
    for &(i, module, us) in per_script {
        if st.scripts.len() <= i {
            st.scripts.resize(i + 1, (0, 0, 0, 0));
        }
        let s = &mut st.scripts[i];
        s.0 = module;
        s.1 += us;
        s.2 = s.2.max(us);
        s.3 += 1;
    }
    let secs = now.duration_since(since).as_secs_f32();
    if secs >= 15.0 {
        let n = st.ticks.max(1) as f32;
        let mut per = String::new();
        for (i, (module, total, max, runs)) in st.scripts.iter().enumerate() {
            if *runs > 0 {
                per += &format!(" [{i} {module:#x}: {runs} runs, avg {:.2} max {:.1} ms]", *total as f32 / 1000.0 / *runs as f32, *max as f32 / 1000.0);
            }
        }
        tracing::info!(
            "shvi: ticks {:.1}/s ({} late, up to {} frames apart); a tick takes avg {:.2} max {:.1} ms; sdk ticks avg {:.2} max {:.1} ms; scripts:{}",
            st.ticks as f32 / secs,
            st.late,
            st.max_frame_gap,
            st.total_us as f32 / 1000.0 / n,
            st.max_us as f32 / 1000.0,
            st.sdk_us as f32 / 1000.0 / n,
            st.sdk_max_us as f32 / 1000.0,
            per
        );
        let mut threads = String::new();
        for (id, calls, frames, handled) in THREADS.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            threads += &format!(
                " [thread {id}{}: {:.0} natives/s, in {:.1} frames/s, {:.1} with a handler]",
                if id == OWNER.load(Ordering::Relaxed) { " (plugins)" } else { "" },
                calls as f32 / secs,
                frames as f32 / secs,
                handled as f32 / secs
            );
        }
        tracing::info!("shvi: script threads (frame counter {}):{}", frame, threads);
        let mut under = st.under.clone();
        under.sort_by_key(|u| std::cmp::Reverse(u.3));
        let under: String = under.iter().map(|(t, id, os, n)| format!(" [{t:#x} id {id} on {os}: {n}]")).collect();
        tracing::info!("shvi: ticks ran under these title scripts (script thread, id, OS thread: ticks):{}", under);
        let last_frame = st.last_frame;
        *st = TickStats { since: Some(now), last_frame, ..Default::default() };
    }
}

/// Runs the plugin scripts whose wait is over, on this script thread: those that keep to one thread
/// when `home` (this is theirs), those that may change thread when `any`.
unsafe fn tick(frame: u64, home: bool, any: bool) {
    let now = now_ms();
    if any {
        LAST_ANY_MS.store(now, Ordering::Relaxed);
    }
    let mut any = any;
    if home && follow_mode() == Follow::Script {
        let stale = now.saturating_sub(LAST_ANY_MS.load(Ordering::Relaxed)) > HOME_SCRIPT_STALE_MS;
        let (cur, id) = script::current_script();
        let hs = HOME_SCRIPT.load(Ordering::Relaxed);
        if cur != 0 && (hs == 0 || (stale && cur != hs)) {
            HOME_SCRIPT.store(cur, Ordering::Relaxed);
            tracing::info!(script_thread = format_args!("{cur:#x}"), id, was = format_args!("{hs:#x}"), "shvi: plugin scripts now run whenever this title script comes by, on any thread (LARP_SHVI_FOLLOW=script)");
        }
        // Their script not seen for a while: run them here as before.
        any |= stale;
    }
    // Keys, SDK tick callbacks and what SDK plugins drew go with the more frequent tick.
    let main = if follow_handler() { any } else { home };
    let tick_start = std::time::Instant::now();
    let mut per_script: Vec<(usize, usize, u64)> = Vec::new();
    // SAFETY: plain queries and the documented fiber calls; converted back at the end if we converted.
    unsafe {
        let was_fiber = IsThreadAFiber() != 0;
        let main_fiber = if was_fiber { current_fiber() } else { ConvertThreadToFiber(std::ptr::null()) as usize };
        if main_fiber == 0 {
            return;
        }
        MAIN_FIBER.store(main_fiber, Ordering::Relaxed);
        if main {
            poll_keyboard();
        }
        // SDK plugins' tick callbacks: natives allowed (the tick's own fiber is set), no wait.
        let sdk_start = std::time::Instant::now();
        if main {
            sdk::run_ticks();
        }
        let sdk_us = sdk_start.elapsed().as_micros() as u64;
        let now = now_ms();
        let count = SCRIPTS.lock().unwrap_or_else(|e| e.into_inner()).len();
        for i in 0..count {
            let (fiber, module) = {
                let mut list = SCRIPTS.lock().unwrap_or_else(|e| e.into_inner());
                let s = &mut list[i];
                if s.wake > now {
                    continue;
                }
                if !(if portable(s.module) { any } else { home }) {
                    continue;
                }
                if s.fiber == 0 {
                    s.fiber = CreateFiber(1 << 20, Some(fiber_main), i as *const c_void) as usize;
                }
                (s.fiber, s.module)
            };
            if fiber != 0 {
                let t = std::time::Instant::now();
                CURRENT.store(i, Ordering::Relaxed);
                SwitchToFiber(fiber as *const c_void);
                CURRENT.store(usize::MAX, Ordering::Relaxed);
                per_script.push((i, module, t.elapsed().as_micros() as u64));
            }
        }
        // What SDK plugins drew this frame, to the overlay.
        if main {
            sdk::end_frame();
        }
        MAIN_FIBER.store(0, Ordering::Relaxed);
        if !was_fiber {
            ConvertFiberToThread();
        }
        note_tick(frame, tick_start.elapsed().as_micros() as u64, sdk_us, &per_script);
    }
}

/// `GetCurrentFiber()`: the TEB's FiberData (gs:[0x20]).
fn current_fiber() -> usize {
    let f: usize;
    // SAFETY: reads this thread's TEB.
    unsafe { std::arch::asm!("mov {}, gs:[0x20]", out(reg) f, options(nostack, readonly, preserves_flags)) };
    f
}

thread_local! {
    static IN_TICK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// This thread's native calls since its last flush: calls, frames it called in, frames in
    /// which a call came with a handler object, and the last frame seen / whether it had one.
    static SEEN: std::cell::Cell<(u64, u32, u32, u64, bool)> = const { std::cell::Cell::new((0, 0, 0, u64::MAX, false)) };
}

/// Per script thread (id): native calls, frames called in, frames with a handler object, since the
/// last `shvi: ticks` line. Which thread sees which frames tells why plugins ran on ~1 frame in 6
/// (2026-12-08).
static THREADS: Mutex<Vec<(u32, u64, u32, u32)>> = Mutex::new(Vec::new());

/// Counts this native call for [`THREADS`]; `get` is the title's handler getter.
fn note_native(frame: u64, get: extern "system" fn() -> usize) {
    SEEN.with(|c| {
        let (mut calls, mut frames, mut handled, mut last, mut had) = c.get();
        calls += 1;
        if frame != last {
            if last != u64::MAX && frames >= 30 {
                // SAFETY: plain query.
                let me = unsafe { GetCurrentThreadId() };
                let mut t = THREADS.lock().unwrap_or_else(|e| e.into_inner());
                match t.iter_mut().find(|x| x.0 == me) {
                    Some(x) => {
                        x.1 += calls;
                        x.2 += frames;
                        x.3 += handled;
                    }
                    None => t.push((me, calls, frames, handled)),
                }
                (calls, frames, handled) = (0, 0, 0);
            }
            frames += 1;
            last = frame;
            had = false;
        }
        if !had && get() != 0 {
            had = true;
            handled += 1;
        }
        c.set((calls, frames, handled, last, had));
    });
}

/// What `hook_entry`'s thunk calls. Its stack arithmetic assumes a function entry (rsp = 8 mod 16
/// there); [`SITE`] is in front of a `call`, where rsp = 0 mod 16, so the thunk calls us with the
/// stack 8 bytes off (Darner's run of 2026-12-04 08:18: `movdqa [rbp+..], xmm8` in our frame
/// faulted). Here rsp = 0 mod 16 on entry: 0x20 of shadow space keeps it there, and the call puts
/// [`at_native`] at the ABI's 8 mod 16. RCX (the saved registers) is passed on as it came.
#[unsafe(naked)]
unsafe extern "C" fn at_native_aligned(_regs: *mut Regs) {
    std::arch::naked_asm!("sub rsp, 0x20", "call {f}", "add rsp, 0x20", "ret", f = sym at_native);
}

/// Before each of the title's native calls (the hook at [`SITE`], through [`at_native_aligned`]).
unsafe extern "C" fn at_native(_regs: *mut Regs) {
    if !READY.load(Ordering::Relaxed) || script::servicing() {
        return;
    }
    let frame = larp_gpu::frame::current();
    // SAFETY: the title's getter (bytes checked at install): no arguments, a pointer back.
    let get: extern "system" fn() -> usize =
        unsafe { std::mem::transmute(BASE.load(Ordering::Relaxed) + SCRIPT_HANDLER) };
    note_native(frame, get);
    let mode = follow_mode();
    let home_due = LAST_FRAME.load(Ordering::Relaxed) != frame;
    let mut any_due = mode != Follow::Off && LAST_FRAME_ANY.load(Ordering::Relaxed) != frame;
    if any_due && mode == Follow::Script {
        // Only under the plugins' own title script (its handler made their references), on whichever thread runs it.
        let hs = HOME_SCRIPT.load(Ordering::Relaxed);
        any_due = hs != 0 && script::current_script().0 == hs;
    }
    if !home_due && !any_due {
        return;
    }
    // SAFETY: plain query.
    let me = unsafe { GetCurrentThreadId() };
    let owner = OWNER.load(Ordering::Relaxed);
    if !any_due && owner != 0 && owner != me {
        return;
    }
    if get() == 0 || IN_TICK.get() {
        return;
    }
    let home = home_due && is_owner(me);
    if !home && !any_due {
        return;
    }
    // One tick at a time: the title's script threads run side by side.
    if BUSY.swap(true, Ordering::Acquire) {
        return;
    }
    let home = home && LAST_FRAME.swap(frame, Ordering::Relaxed) != frame;
    let any = any_due && LAST_FRAME_ANY.swap(frame, Ordering::Relaxed) != frame;
    if home || any {
        IN_TICK.set(true);
        // SAFETY: on a script thread with a handler object, at the interpreter's native call.
        unsafe { tick(frame, home, any) };
        IN_TICK.set(false);
    }
    BUSY.store(false, Ordering::Release);
}

/// Whether plugin scripts that may change thread follow the handler from thread to thread
/// (`LARP_SHVI_FOLLOW`, on unless `0`). The title runs its scripts on a set of worker threads and
/// a script with a handler object comes by a given one on only some frames (2026-12-08: the first
/// one found had one on 4-8 frames a second, the best on 18 of its 20, and that changed as the
/// game went on): tied to one thread, plugins ran that seldom. A plugin's fiber resumes on
/// whichever thread comes by first each frame with a handler, unless it must stay on its thread
/// (see [`portable`]); those keep to one thread ([`is_owner`]).
fn follow_handler() -> bool {
    follow_mode() != Follow::Off
}

/// `LARP_SHVI_FOLLOW`: `0` or unset, plugins keep to their thread; `1`, portable ones run under any handler;
/// `script`, under the one title script their home ticks came under, on whichever thread runs it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Follow {
    Off,
    Handler,
    Script,
}

fn follow_mode() -> Follow {
    static MODE: OnceLock<Follow> = OnceLock::new();
    *MODE.get_or_init(|| {
        // Off unless asked. Under any handler (`1`) vimp saw its own replica peds as gone and spawned them again
        // and again (2026-12-08 07:04, play-20261208-020228.log); tied to one thread its ticks all came under one
        // title script (07:31, play-20261208-022357.log), so `script` follows that script instead.
        let mode = match std::env::var("LARP_SHVI_FOLLOW").map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Ok("1") | Ok("handler") => Follow::Handler,
            Ok("script") => Follow::Script,
            _ => Follow::Off,
        };
        tracing::info!(?mode, "shvi: plugin scripts and the title's script threads (LARP_SHVI_FOLLOW)");
        mode
    })
}

/// Whether a plugin script registered by `module` may resume on another thread: a module of its
/// own that is not Script Hook VI .NET (its runtime is bound to its thread), and following is on.
fn portable(module: usize) -> bool {
    static SEEN: Mutex<Vec<(usize, bool)>> = Mutex::new(Vec::new());
    if !follow_handler() {
        return false;
    }
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&(_, p)) = seen.iter().find(|(m, _)| *m == module) {
        return p;
    }
    let mut buf = [0u16; 520];
    // SAFETY: a plain query into our buffer; a value that is no module gives 0.
    let n = unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW(module as _, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let name = String::from_utf16_lossy(&buf[..n.min(buf.len())]);
    let p = n != 0 && !name.to_ascii_lowercase().contains("dotnet");
    tracing::info!(module = format_args!("{module:#x}"), name = %name, portable = p, "shvi: plugin script: may change thread (portable) or keeps to one");
    seen.push((module, p));
    p
}

/// Whether this is the thread for plugin scripts that keep to one thread: the threads are watched
/// for a few seconds and it is the one with the most frames with a handler.
fn is_owner(me: u32) -> bool {
    let owner = OWNER.load(Ordering::Relaxed);
    if owner != 0 {
        return owner == me;
    }
    let now = now_ms() + 1;
    let first = match FIRST_HANDLER_MS.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => now,
        Err(f) => f,
    };
    if now < first + OWNER_WATCH_MS {
        return false;
    }
    let best = THREADS.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|t| t.3 > 0).max_by_key(|t| t.3).map(|t| (t.0, t.2, t.3));
    if best.is_some_and(|(id, ..)| id != me) && now < first + 3 * OWNER_WATCH_MS {
        // Waiting for that thread to come by with a handler.
        return false;
    }
    if OWNER.compare_exchange(0, me, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
        tracing::info!(thread = me, watched = ?best, "shvi: plugin scripts that keep to one thread run on this one (the one with the most frames with a handler: id, frames, with a handler)");
    }
    OWNER.load(Ordering::Relaxed) == me
}

// ---------------------------------------------------------------------------------------------
// The API ScriptHookVI.dll forwards to

/// The table handed to ScriptHookVI.dll (`shvi_set_host`): the layout of
/// Darner's `apps/scripthookvi` `Api`, version [`API_VERSION`].
#[repr(C)]
pub struct Api {
    pub version: u32,
    pub script_register: unsafe extern "C" fn(usize, ScriptMain),
    pub script_unregister: unsafe extern "C" fn(usize),
    pub script_wait: unsafe extern "C" fn(u32),
    pub native_init: unsafe extern "C" fn(u64),
    pub native_push64: unsafe extern "C" fn(u64),
    pub native_call: unsafe extern "C" fn() -> *mut u64,
    pub keyboard_register: unsafe extern "C" fn(KeyboardHandler),
    pub keyboard_unregister: unsafe extern "C" fn(KeyboardHandler),
    pub game_build: unsafe extern "C" fn() -> *const u8,
    pub log: unsafe extern "C" fn(*const u8),
}

unsafe extern "C" fn game_build() -> *const u8 {
    c"b99f876b74d4a77f".as_ptr().cast()
}

unsafe extern "C" fn log(text: *const u8) {
    if !text.is_null() {
        // SAFETY: a NUL-terminated string from the plugin.
        let s = unsafe { std::ffi::CStr::from_ptr(text.cast()) }.to_string_lossy();
        tracing::info!(target: "shvi_plugin", "{s}");
    }
}

pub static API: Api = Api {
    version: API_VERSION,
    script_register,
    script_unregister,
    script_wait,
    native_init,
    native_push64,
    native_call,
    keyboard_register,
    keyboard_unregister,
    game_build,
    log,
};

// ---------------------------------------------------------------------------------------------
// Larp's additions for plugins: a menu drawn by the layer's overlay

/// Version of [`LarpApi`] (2: `script_call`, `script_unpin`; 3: `pad_press`; 4: `pad_axes`,
/// `pad_hold`; 5: `hold_keys`).
pub const LARP_API_VERSION: u32 = 5;

/// The table given to a plugin that exports `larp_set_host(const LarpApi*) -> int`, right after
/// it loads: what a mod menu needs that Script Hook VI has not (VI Menu, `vimenu.asi`). Fields are
/// only added at the end, with `size` growing.
#[repr(C)]
pub struct LarpApi {
    pub version: u32,
    pub size: u32,
    /// `menu_show(rows, columns, right)`: a panel ([`panel_of`]'s text form) at the left side, or
    /// the right, drawn as the settings menu is; the same text again changes nothing.
    pub menu_show: unsafe extern "C" fn(*const u8, u32, i32),
    pub menu_hide: unsafe extern "C" fn(),
    /// `hud_show(rows, columns)`: a small panel in the bottom right corner
    /// (clear of the title's map).
    pub hud_show: unsafe extern "C" fn(*const u8, u32),
    pub hud_hide: unsafe extern "C" fn(),
    /// `hold_input(1)` on every tick the menu is open: the title gets no input (a second without
    /// it ends the hold); `hold_input(0)` ends it at once.
    pub hold_input: unsafe extern "C" fn(i32),
    /// The host pads' buttons (GameInput's bits), all pads together, read even while held.
    pub pad_buttons: unsafe extern "C" fn() -> u32,
    /// Version 2. `script_call(program, offset, args, argc, ret, retc, pin) -> status`: one of the
    /// title's script wrappers ([`script::script_call`]); the plugin script waits a tick or more.
    pub script_call: unsafe extern "C" fn(u32, u32, *const u64, u32, *mut u64, u32, *mut u64) -> i32,
    /// Version 2. `script_unpin(pin) -> status`: lets go of a task `script_call` pinned.
    pub script_unpin: unsafe extern "C" fn(u64) -> i32,
    /// Version 3. `pad_press(buttons)`: GameInput button bits added to every pad the title reads,
    /// as if held, until the next call (0 lets go). A press not said again within a second ends.
    /// Not part of [`pad_buttons`](Self::pad_buttons): the host's own buttons only.
    pub pad_press: unsafe extern "C" fn(u32),
    /// Version 4. `pad_axes(out)`: the host pads' triggers and sticks into six floats: left
    /// trigger, right trigger (0 to 1), left x, left y, right x, right y (-1 to 1, up positive);
    /// of all pads, the value furthest from rest. Read even while held, as `pad_buttons`.
    pub pad_axes: unsafe extern "C" fn(*mut f32),
    /// Version 4. `pad_hold(buttons, axes)`: what of the host pads the title does not get:
    /// GameInput button bits, and axes bits (1 the left trigger, 2 the right, 4 the left stick, 8
    /// the right stick). Said again each tick; a second without it ends the hold, (0, 0) at once.
    pub pad_hold: unsafe extern "C" fn(u32, u32),
    /// Version 5. `hold_keys(1)` on every tick: the title gets no keyboard (nor what the keyboard
    /// presses on the pads) while the pads still reach it, so a menu driven by the keyboard leaves
    /// a controller playing. A second without it ends the hold; `hold_keys(0)` ends it at once.
    pub hold_keys: unsafe extern "C" fn(i32),
}

/// A panel from its text form: a row a line, its first character the band (`H` a head, `T` a
/// title, `S` the selected row, `P` plain, `R` a rule), then its spans, each `\x1f`, the column,
/// `\x1e`, the tone, `\x1e`, the text. A tone is `h` heading, `t` text, `d` dim, `v` value, `f`
/// fixed, `n` now, `l` later, or `#rrggbb`. What does not parse is left out.
pub fn panel_of(text: &str, columns: u32) -> larp_gpu::overlay::Panel {
    use larp_gpu::overlay::{Band, Panel, Row, Span, Tone};
    let tone = |t: &str| match t {
        "h" => Some(Tone::Heading),
        "t" => Some(Tone::Text),
        "d" => Some(Tone::Dim),
        "v" => Some(Tone::Value),
        "f" => Some(Tone::Fixed),
        "n" => Some(Tone::Now),
        "l" => Some(Tone::Later),
        _ => {
            let hex = t.strip_prefix('#').filter(|h| h.len() == 6)?;
            let v = u32::from_str_radix(hex, 16).ok()?;
            Some(Tone::Rgb([(v >> 16) as u8, (v >> 8) as u8, v as u8]))
        }
    };
    let rows = text
        .split('\n')
        .filter_map(|line| {
            let mut parts = line.split('\x1f');
            let band = match parts.next()? {
                "H" => Band::Head,
                "T" => Band::Title,
                "S" => Band::Selected,
                "P" => Band::Plain,
                "R" => Band::Rule,
                _ => return None,
            };
            let spans = parts
                .filter_map(|span| {
                    let mut f = span.splitn(3, '\x1e');
                    let column = f.next()?.parse::<u16>().ok()?;
                    let tone = tone(f.next()?)?;
                    Some(Span { column, text: f.next()?.to_string(), tone })
                })
                .collect();
            Some(Row { band, spans })
        })
        .collect();
    Panel { columns: columns.clamp(8, 160) as u16, rows }
}

/// The text a place shows now (`None`: hidden), so that the same text again draws nothing anew.
static MENU_SHOWN: Mutex<Option<(Vec<u8>, u32, i32)>> = Mutex::new(None);
static HUD_SHOWN: Mutex<Option<(Vec<u8>, u32, i32)>> = Mutex::new(None);

/// `true` if `now` differs from what `shown` holds (which then holds `now`).
fn changed(shown: &Mutex<Option<(Vec<u8>, u32, i32)>>, now: Option<(Vec<u8>, u32, i32)>) -> bool {
    let mut s = shown.lock().unwrap_or_else(|e| e.into_inner());
    if *s == now {
        return false;
    }
    *s = now;
    true
}

/// The bytes of a plugin's NUL-terminated string (none for null).
///
/// # Safety
/// `text` is null or NUL-terminated.
unsafe fn bytes_of(text: *const u8) -> Option<Vec<u8>> {
    // SAFETY: the caller's promise.
    (!text.is_null()).then(|| unsafe { std::ffi::CStr::from_ptr(text.cast()) }.to_bytes().to_vec())
}

unsafe extern "C" fn menu_show(rows: *const u8, columns: u32, right: i32) {
    // SAFETY: the plugin's string.
    let Some(text) = (unsafe { bytes_of(rows) }) else { return };
    if changed(&MENU_SHOWN, Some((text.clone(), columns, right))) {
        larp_gpu::overlay::show_at_side(panel_of(&String::from_utf8_lossy(&text), columns), right != 0);
    }
}

unsafe extern "C" fn menu_hide() {
    if changed(&MENU_SHOWN, None) {
        larp_gpu::overlay::hide_side();
    }
}

unsafe extern "C" fn hud_show(rows: *const u8, columns: u32) {
    // SAFETY: the plugin's string.
    let Some(text) = (unsafe { bytes_of(rows) }) else { return };
    if changed(&HUD_SHOWN, Some((text.clone(), columns, 0))) {
        larp_gpu::overlay::show_low(panel_of(&String::from_utf8_lossy(&text), columns));
    }
}

unsafe extern "C" fn hud_hide() {
    if changed(&HUD_SHOWN, None) {
        larp_gpu::overlay::hide_low();
    }
}

unsafe extern "C" fn hold_input(on: i32) {
    crate::modules::gameinput::script_menu::set_open(on != 0);
}

unsafe extern "C" fn pad_buttons() -> u32 {
    crate::modules::gameinput::script_menu::BUTTONS.load(Ordering::Relaxed)
}

unsafe extern "C" fn pad_press(buttons: u32) {
    crate::modules::gameinput::script_menu::press(buttons);
}

unsafe extern "C" fn pad_axes(out: *mut f32) {
    if out.is_null() {
        return;
    }
    let axes = crate::modules::gameinput::script_menu::axes();
    // SAFETY: the plugin's six floats.
    unsafe { std::ptr::copy_nonoverlapping(axes.as_ptr(), out, axes.len()) };
}

unsafe extern "C" fn pad_hold(buttons: u32, axes: u32) {
    crate::modules::gameinput::script_menu::hold(buttons, axes);
}

unsafe extern "C" fn hold_keys(on: i32) {
    crate::modules::gameinput::script_menu::set_keys_held(on != 0);
}

pub static LARP_API: LarpApi = LarpApi {
    version: LARP_API_VERSION,
    size: std::mem::size_of::<LarpApi>() as u32,
    menu_show,
    menu_hide,
    hud_show,
    hud_hide,
    hold_input,
    pad_buttons,
    script_call: script::script_call,
    script_unpin: script::script_unpin,
    pad_press,
    pad_axes,
    pad_hold,
    hold_keys,
};

fn wide_nul(p: &std::path::Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain(Some(0)).collect()
}

/// Loads ScriptHookVI.dll and the plugins; the number of plugins loaded.
fn load_plugins() -> usize {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    let dir = folder();
    let core = dir.join("ScriptHookVI.dll");
    // SAFETY: a NUL-terminated path.
    // SDK plugins need none of it; Script Hook V-style ones do not load without it.
    let module = unsafe { LoadLibraryW(wide_nul(&core).as_ptr()) };
    // SAFETY: a loaded module and a NUL-terminated name.
    let set_host = (!module.is_null()).then(|| unsafe { GetProcAddress(module, c"shvi_set_host".as_ptr().cast()) });
    match set_host {
        None => tracing::warn!(path = %core.display(), error = %std::io::Error::last_os_error(), "shvi: ScriptHookVI.dll not loaded: only SDK plugins run"),
        Some(None) => tracing::warn!("shvi: ScriptHookVI.dll has no shvi_set_host"),
        Some(Some(set_host)) => {
            // SAFETY: shvi_set_host(const Api*) -> 1 when the version is taken.
            let f: unsafe extern "C" fn(*const Api) -> i32 = unsafe { std::mem::transmute(set_host) };
            if unsafe { f(&API) } != 1 {
                tracing::warn!("shvi: ScriptHookVI.dll refused API version {API_VERSION}");
            }
        }
    }
    let scripts = dir.join("scripts");
    let mut list: Vec<PathBuf> = std::fs::read_dir(&scripts)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("asi")))
        .collect();
    list.sort();
    let mut loaded = 0;
    for p in list {
        // SAFETY: a NUL-terminated path.
        let m = unsafe { LoadLibraryW(wide_nul(&p).as_ptr()) };
        if m.is_null() {
            tracing::warn!(path = %p.display(), error = %std::io::Error::last_os_error(), "shvi: plugin not loaded");
        } else {
            tracing::info!(path = %p.display(), "shvi: plugin loaded");
            // ScriptHook VI's SDK: its table, for a plugin that exports shvi_plugin_load.
            if !sdk::load(m, &p) {
                continue;
            }
            loaded += 1;
            // Larp's additions, for a plugin that asks for them.
            // SAFETY: a loaded module and a NUL-terminated name.
            if let Some(f) = unsafe { GetProcAddress(m, c"larp_set_host".as_ptr().cast()) } {
                // SAFETY: larp_set_host(const LarpApi*) -> int, the plugin's export.
                let f: unsafe extern "C" fn(*const LarpApi) -> i32 = unsafe { std::mem::transmute(f) };
                let took = unsafe { f(&LARP_API) };
                tracing::info!(path = %p.display(), took, "shvi: plugin given larp's menu functions (version {LARP_API_VERSION})");
            }
        }
    }
    loaded
}

/// Installs Script Hook VI when `LARP_SHVI=1`.
///
/// # Safety
/// `base` is the mapped title image of `size` bytes, and no title thread runs yet.
pub unsafe fn install(base: usize, size: usize) {
    if !enabled() {
        return;
    }
    if SCRIPT_HANDLER + SCRIPT_HANDLER_BYTES.len() > size || SITE + SITE_BYTES.len() > size {
        tracing::warn!("shvi: not this title build (image too small): not installed");
        return;
    }
    // SAFETY: inside the mapped image (checked above).
    let getter = unsafe { std::slice::from_raw_parts((base + SCRIPT_HANDLER) as *const u8, SCRIPT_HANDLER_BYTES.len()) };
    if getter != SCRIPT_HANDLER_BYTES {
        tracing::warn!("shvi: not this title build (handler getter differs): not installed");
        return;
    }
    BASE.store(base, Ordering::Relaxed);
    let _ = NATIVES.set(load_natives(base, size));
    // SAFETY: the caller's promise; hook_entry checks the six bytes first.
    if let Err(e) = unsafe { callhook::hook_entry(base + SITE, &SITE_BYTES, at_native_aligned) } {
        tracing::warn!(error = %e, "shvi: native call site not hooked: not installed");
        return;
    }
    // SAFETY: the caller's promise.
    unsafe { script::install(base, size) };
    // SAFETY: the caller's promise.
    unsafe { pools::install(base, size) };
    let plugins = load_plugins();
    READY.store(true, Ordering::Release);
    println!("mods           Script Hook VI on: {plugins} plugin script(s) from {} (LARP_SHVI)", folder().display());
    tracing::info!(plugins, "shvi: Script Hook VI installed (LARP_SHVI=1)");
}

#[cfg(test)]
mod tests {
    use super::panel_of;
    use larp_gpu::overlay::{Band, Tone};

    #[test]
    fn panel_text_form() {
        let text = "H\x1f1\x1eh\x1eVI Menu\nT\x1f1\x1e#5db6e5\x1eMAIN MENU\x1f30\x1et\x1e1 / 3\nS\x1f1\x1eh\x1eGod Mode\x1f32\x1ev\x1e[x]\nP\x1f1\x1ed\x1eOff\nR\nX\x1f1\x1et\x1ebad band\nP\x1fzz\x1et\x1ebad column\x1f2\x1eq\x1ebad tone";
        let p = panel_of(text, 36);
        assert_eq!(p.columns, 36);
        let bands: Vec<_> = p.rows.iter().map(|r| r.band.clone()).collect();
        assert_eq!(bands, [Band::Head, Band::Title, Band::Selected, Band::Plain, Band::Rule, Band::Plain]);
        assert_eq!(p.rows[1].spans[0].tone, Tone::Rgb([0x5d, 0xb6, 0xe5]));
        assert_eq!(p.rows[1].spans[1].column, 30);
        assert_eq!(p.rows[2].spans[1].text, "[x]");
        assert_eq!(p.rows[2].spans[1].tone, Tone::Value);
        assert!(p.rows[4].spans.is_empty());
        assert!(p.rows[5].spans.is_empty(), "a span that does not parse is left out");
        assert_eq!(panel_of("", 2).columns, 8);
    }
}
