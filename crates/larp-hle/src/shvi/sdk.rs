//! Plugins built with ScriptHook VI's SDK (modpapi/scripthook-vi, GPL-3.0-or-later; its C ABI
//! `shvi.h`, version 1.8), run by this host beside Script Hook V-style ones.
//!
//! Such a plugin is a `*.asi` that exports `shvi_plugin_load(const shvi_api*) -> int`; it links
//! nothing and gets everything from the table, [`API`]. Right after the plugin loads (no title code
//! runs yet) it is called with [`API`]: a status other than 0 refuses it, and it is unloaded.
//!
//! - Scripts: `script_register(module, fn, user)` runs `fn(user)` as a script, a fiber of this
//!   host's like the others; `script_wait` gives the frame back; `module_unregister(module)` stops
//!   the module's scripts and drops its tick callbacks and key handlers. `module` is any address
//!   in the plugin (the SDK passes an anchor of its own, older plugins the image base): it is
//!   mapped to the module that holds it.
//! - Tick callbacks (`tick_register`): `fn(user)` once a frame on the script thread before the
//!   scripts, natives allowed, not a fiber (a wait there returns at once).
//! - Keys (`keyboard_register`): `fn(vk, down, user)` for each key change, on the script thread
//!   while the title's window is in front, as the other handlers get them.
//! - Natives: the SDK calls them by name, `0x5649 << 48 | atStringHash(name)` ([`engine_hash`]),
//!   not by the title's 64-bit ids. The names come from `native-names.txt` in the Script Hook VI
//!   folder (`id rva name confidence` a line, made from ScriptHook VI's NativeDB for this build;
//!   [`load_names`]), whose handlers are checked as `natives.txt`'s are; an id the list adds is
//!   callable by id too. A plain id is called as it is. `STRING_HASH(text, seed)` is answered here.
//!   A name with nothing behind it returns zeros, is logged once, and `native_exists` says 0.
//! - Drawing, as their host's own names have it (the SDK's menu toolkit draws only so):
//!   `UI_DRAW_RECT(x, y, w, h, rgba)` and `UI_DRAW_TEXT(text, x, y, scale, font, rgba, align)`,
//!   in fractions of the picture, colours `0xRRGGBBAA`, text `scale * 0.06` of the picture's height
//!   in font 0 regular, 1 bold or 2 narrow. A frame's calls are the marks larp's overlay shows
//!   (`larp_gpu::overlay::show_marks`): shown again when they change, at most 30 times a second,
//!   gone in a frame without any, and half a second after the ticks stop (a pause, a load). `UI_DISABLE_MENU_CONTROLS()` holds the title's input that
//!   frame, as VI Menu's open menu does.
//! - Script function calls (`script_function_call`) go to larp's own ([`super::script::script_call`]):
//!   only the calls it allows (the title's ped, object and vehicle wrappers in program 0x48391B87),
//!   from a plugin script, which waits a tick or more. The task a call returns is pinned at once there,
//!   as larp must (the title reclaims an unpinned task within frames); `script_object_pin` on that task
//!   hands the plugin that pin, `script_object_unpin` gives it back, and a pin not taken in
//!   [`PIN_CLAIM_MS`] is let go. Other objects are not pinned (`SHVI_E_UNSUPPORTED`).
//! - Entity lists (`world_get_all`): peds, vehicles and objects from the title's pools, references
//!   made by the engine's own maker ([`super::pools`], modpapi's walk). Pickups are objects here
//!   (`SHVI_E_UNSUPPORTED`).
//! - Not here (each answers `SHVI_E_UNSUPPORTED` or null, as the ABI lets a host): the online
//!   guard (larp runs offline; `is_blocked` is 0), `global_ptr`, entity pointers,
//!   statics, present callbacks and the HUD text calls.

use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_void};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};

use larp_gpu::overlay::Mark;

use super::{CALL, Entry, NATIVES, SCRIPTS, Script};

/// The ABI version this host speaks.
pub(super) const ABI_MAJOR: u16 = 1;
pub(super) const ABI_MINOR: u16 = 8;

const OK: i32 = 0;
const E_INVALID_ARG: i32 = -1;
const E_NOT_READY: i32 = -2;
const E_UNSUPPORTED: i32 = -4;

/// The tag in the top 16 bits of a name's hash ("VI").
const NAME_TAG: u64 = 0x5649 << 48;

pub(super) type ScriptFn = unsafe extern "C" fn(*mut c_void);
type KeyFn = unsafe extern "C" fn(u32, i32, *mut c_void);

/// `shvi_api`: append-only, every slot filled (the SDK's wrappers call a slot after checking only
/// the table's size).
#[repr(C)]
pub struct Api {
    size: u32,
    abi_major: u16,
    abi_minor: u16,
    // 1.0
    log: unsafe extern "C" fn(*const c_char),
    game_name: unsafe extern "C" fn() -> *const c_char,
    game_build: unsafe extern "C" fn() -> u32,
    is_blocked: unsafe extern "C" fn() -> i32,
    script_register: unsafe extern "C" fn(*mut c_void, Option<ScriptFn>, *mut c_void) -> i32,
    module_unregister: unsafe extern "C" fn(*mut c_void),
    script_wait: unsafe extern "C" fn(u32),
    native_init: unsafe extern "C" fn(u64),
    native_push64: unsafe extern "C" fn(u64),
    native_call: unsafe extern "C" fn() -> *mut u64,
    global_ptr: unsafe extern "C" fn(i32) -> *mut u64,
    keyboard_register: unsafe extern "C" fn(Option<KeyFn>, *mut c_void) -> i32,
    // 1.1
    tick_register: unsafe extern "C" fn(*mut c_void, Option<ScriptFn>, *mut c_void) -> i32,
    // 1.2
    world_get_all: unsafe extern "C" fn(u32, *mut [u64; 2], i32) -> i32,
    entity_ptr: unsafe extern "C" fn(*const [u64; 2]) -> *mut c_void,
    // 1.3
    static_ptr: unsafe extern "C" fn(u32, u32, u32) -> *mut c_void,
    // 1.4
    present_register: unsafe extern "C" fn(*const c_void, *mut c_void) -> i32,
    present_unregister: unsafe extern "C" fn(*const c_void, *mut c_void) -> i32,
    // 1.5
    native_exists: unsafe extern "C" fn(u64) -> i32,
    // 1.6
    script_function_call: unsafe extern "C" fn(u32, u32, *const u64, u32, *mut u64, u32) -> i32,
    // 1.7
    script_object_pin: unsafe extern "C" fn(u64, *mut u64) -> i32,
    script_object_unpin: unsafe extern "C" fn(u64) -> i32,
    // 1.8
    hud_subtitle_show: unsafe extern "C" fn(*const c_char, i32) -> i32,
    hud_subtitle_clear: unsafe extern "C" fn() -> i32,
    hud_help_show: unsafe extern "C" fn(*const c_char, i32, *mut u64) -> i32,
    hud_help_clear: unsafe extern "C" fn(u64) -> i32,
}

pub static API: Api = Api {
    size: std::mem::size_of::<Api>() as u32,
    abi_major: ABI_MAJOR,
    abi_minor: ABI_MINOR,
    log,
    game_name,
    game_build,
    is_blocked,
    script_register,
    module_unregister,
    script_wait,
    native_init,
    native_push64,
    native_call,
    global_ptr,
    keyboard_register,
    tick_register,
    world_get_all,
    entity_ptr,
    static_ptr,
    present_register,
    present_unregister,
    native_exists,
    script_function_call,
    script_object_pin,
    script_object_unpin,
    hud_subtitle_show,
    hud_subtitle_clear,
    hud_help_show,
    hud_help_clear,
};

// ---------------------------------------------------------------------------------------------
// Names

/// `atStringHash(text, seed)`: one-at-a-time, ASCII case folded, `\` read as `/`; a text that
/// starts with `"` ends at the next `"`.
pub(super) fn string_hash(text: &[u8], seed: u32) -> u32 {
    let mut h = seed;
    let (quoted, text) = match text.split_first() {
        Some((b'"', rest)) => (true, rest),
        _ => (false, text),
    };
    for &b in text {
        if b == 0 || (quoted && b == b'"') {
            break;
        }
        let c = match b {
            b'A'..=b'Z' => b + 32,
            b'\\' => b'/',
            _ => b,
        };
        h = h.wrapping_add(u32::from(c));
        h = h.wrapping_add(h << 10);
        h ^= h >> 6;
    }
    h = h.wrapping_add(h << 3);
    h ^= h >> 11;
    h.wrapping_add(h << 15)
}

/// The hash the SDK calls a name by.
pub(super) fn engine_hash(name: &str) -> u64 {
    NAME_TAG | u64::from(string_hash(name.as_bytes(), 0))
}

/// Name hash -> the title's native id.
static NAMES: OnceLock<HashMap<u64, u64>> = OnceLock::new();

/// Reads `native-names.txt` (`id rva name [confidence]` a line, hex id and rva): each name's hash
/// to its id. An id `natives` lacks is added when `handler_ok(id, rva)` (its handler names it).
pub(super) fn load_names(
    path: &std::path::Path,
    natives: &mut HashMap<u64, usize>,
    handler_ok: impl Fn(u64, usize) -> Option<usize>,
) {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => {
            tracing::info!(path = %path.display(), "shvi: no native names: SDK plugins can call natives only by id");
            let _ = NAMES.set(HashMap::new());
            return;
        }
    };
    let (names, added, refused) = parse_names(&text, natives, handler_ok);
    tracing::info!(names = names.len(), added, refused, "shvi: native names loaded (ScriptHook VI's NativeDB)");
    let _ = NAMES.set(names);
}

fn parse_names(
    text: &str,
    natives: &mut HashMap<u64, usize>,
    handler_ok: impl Fn(u64, usize) -> Option<usize>,
) -> (HashMap<u64, u64>, usize, usize) {
    let (mut names, mut added, mut refused) = (HashMap::new(), 0, 0);
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let mut it = line.split_whitespace();
        let (Some(i), Some(r), Some(name)) = (it.next(), it.next(), it.next()) else { continue };
        let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x").trim_start_matches("0X"), 16).ok();
        let (Some(id), Some(rva)) = (hex(i), hex(r)) else { continue };
        if !natives.contains_key(&id) {
            match handler_ok(id, rva as usize) {
                Some(handler) => {
                    natives.insert(id, handler);
                    added += 1;
                }
                None => {
                    refused += 1;
                    continue;
                }
            }
        }
        names.insert(engine_hash(name), id);
    }
    (names, added, refused)
}

/// What a hash given to `native_init` is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// A native of the title's, by id.
    Native(u64),
    /// `STRING_HASH(text, seed)`, answered here.
    StringHash,
    /// `UI_DRAW_RECT`, `UI_DRAW_TEXT`, `UI_DISABLE_MENU_CONTROLS`.
    Draw(u8),
    /// Nothing: zeros back.
    Nothing,
}

fn resolve(hash: u64, names: &HashMap<u64, u64>) -> Target {
    if hash >> 48 != NAME_TAG >> 48 {
        return Target::Native(hash);
    }
    if hash == engine_hash("STRING_HASH") {
        return Target::StringHash;
    }
    for (kind, name) in [(DRAW_RECT, "UI_DRAW_RECT"), (DRAW_TEXT, "UI_DRAW_TEXT"), (HOLD_CONTROLS, "UI_DISABLE_MENU_CONTROLS")] {
        if hash == engine_hash(name) {
            return Target::Draw(kind);
        }
    }
    names.get(&hash).map_or(Target::Nothing, |&id| Target::Native(id))
}

fn names() -> &'static HashMap<u64, u64> {
    static EMPTY: OnceLock<HashMap<u64, u64>> = OnceLock::new();
    NAMES.get().unwrap_or_else(|| EMPTY.get_or_init(HashMap::new))
}

// ---------------------------------------------------------------------------------------------
// Natives

const HOST: u8 = 0;
const STRING_HASH: u8 = 1;
const NOTHING: u8 = 2;
const DRAW_RECT: u8 = 3;
const DRAW_TEXT: u8 = 4;
const HOLD_CONTROLS: u8 = 5;
/// What the call being built goes to.
static PENDING: AtomicU8 = AtomicU8::new(HOST);
/// Name hashes with nothing behind them, logged once each.
static UNKNOWN: Mutex<Option<HashSet<u64>>> = Mutex::new(None);

unsafe extern "C" fn native_init(hash: u64) {
    let (kind, id) = match resolve(hash, names()) {
        Target::Native(id) => (HOST, id),
        Target::StringHash => (STRING_HASH, hash),
        Target::Draw(kind) => (kind, hash),
        Target::Nothing => {
            if UNKNOWN.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashSet::new).insert(hash) {
                tracing::info!(
                    hash = format_args!("{hash:016x}"),
                    "shvi: an SDK plugin called a name this host has nothing for: zeros back"
                );
            }
            (NOTHING, hash)
        }
    };
    PENDING.store(kind, Ordering::Relaxed);
    // SAFETY: the host's own call building (pushes go to its slots either way).
    unsafe { super::native_init(id) };
}

unsafe extern "C" fn native_push64(value: u64) {
    // SAFETY: as native_init.
    unsafe { super::native_push64(value) };
}

unsafe extern "C" fn native_call() -> *mut u64 {
    match PENDING.swap(HOST, Ordering::Relaxed) {
        HOST => {
            // SAFETY: the host's call, built by native_init/push.
            unsafe { super::native_call() }
        }
        kind => {
            // SAFETY: only the owner thread's fibers build calls, as for the host's natives.
            let c = unsafe { &mut *std::ptr::addr_of_mut!(CALL) };
            c.ret = [0; 16];
            let f = |i: usize| f32::from_bits(c.args[i] as u32);
            let text = |i: usize| {
                let p = c.args[i] as *const c_char;
                // SAFETY: the plugin's NUL-terminated text, read during its call.
                (!p.is_null()).then(|| unsafe { std::ffi::CStr::from_ptr(p) }.to_bytes())
            };
            let colour = |i: usize| (c.args[i] as u32).to_be_bytes();
            match kind {
                STRING_HASH => {
                    if let Some(bytes) = text(0) {
                        c.ret[0] = u64::from(string_hash(bytes, c.args[1] as u32));
                    }
                }
                DRAW_RECT => mark(Mark::Rect { x: f(0), y: f(1), w: f(2), h: f(3), rgba: colour(4) }),
                DRAW_TEXT => {
                    if let Some(bytes) = text(0).filter(|b| !b.is_empty()) {
                        mark(Mark::Text {
                            text: String::from_utf8_lossy(bytes).into_owned(),
                            x: f(1),
                            y: f(2),
                            size: f(3) * TEXT_SCALE,
                            // An unknown font is the regular one, as in their host.
                            face: u8::try_from(c.args[4] as i32).ok().filter(|f| *f <= 2).unwrap_or(0),
                            rgba: colour(5),
                            align: (c.args[6] as i32).clamp(0, 2) as u8,
                        });
                    }
                }
                HOLD_CONTROLS => {
                    HOLDING.store(true, Ordering::Relaxed);
                    crate::modules::gameinput::script_menu::set_open(true);
                }
                _ => {}
            }
            c.ret.as_mut_ptr()
        }
    }
}

unsafe extern "C" fn native_exists(hash: u64) -> i32 {
    match resolve(hash, names()) {
        Target::Native(id) => i32::from(NATIVES.get().is_some_and(|m| m.contains_key(&id))),
        Target::StringHash | Target::Draw(_) => 1,
        Target::Nothing => 0,
    }
}

// ---------------------------------------------------------------------------------------------
// Drawing

/// Text height per unit of `UI_DRAW_TEXT`'s scale, as a fraction of the picture's height.
const TEXT_SCALE: f32 = 0.06;
/// Shortest time between two shows of changed marks.
const MARKS_EVERY_MS: u64 = 33;

/// This frame's marks so far.
static MARKS: Mutex<Vec<Mark>> = Mutex::new(Vec::new());
/// The marks shown, and when.
static SHOWN: Mutex<(Vec<Mark>, u64)> = Mutex::new((Vec::new(), 0));
/// Whether `UI_DISABLE_MENU_CONTROLS` was called this frame, and the frame before.
static HOLDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static HELD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn mark(m: Mark) {
    let mut marks = MARKS.lock().unwrap_or_else(|e| e.into_inner());
    // A runaway plugin cannot grow it without end.
    if marks.len() < 4096 {
        marks.push(m);
    }
}

/// The end of a tick: this frame's marks to the overlay if they changed, the input let go in the
/// first frame the plugins stop holding it, and pins no plugin took given back.
pub(super) fn end_frame() {
    release_stale_pins();
    let marks = std::mem::take(&mut *MARKS.lock().unwrap_or_else(|e| e.into_inner()));
    let mut shown = SHOWN.lock().unwrap_or_else(|e| e.into_inner());
    if !marks.is_empty() {
        // Drawn this frame: the overlay keeps them up (it lets them go if ticks stop).
        larp_gpu::overlay::keep_marks();
    }
    if marks != shown.0 {
        let now = super::now_ms();
        if marks.is_empty() {
            larp_gpu::overlay::hide_marks();
            *shown = (marks, now);
        } else if now.saturating_sub(shown.1) >= MARKS_EVERY_MS || shown.0.is_empty() {
            larp_gpu::overlay::show_marks(marks.clone());
            *shown = (marks, now);
        }
    }
    let holding = HOLDING.swap(false, Ordering::Relaxed);
    if HELD.swap(holding, Ordering::Relaxed) && !holding {
        crate::modules::gameinput::script_menu::set_open(false);
    }
}

// ---------------------------------------------------------------------------------------------
// Scripts, ticks, keys

/// The module that holds `address` (its base), or `address` itself when none does.
fn module_of(address: *const c_void) -> usize {
    use windows_sys::Win32::System::LibraryLoader::{
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, GetModuleHandleExW,
    };
    let mut module = std::ptr::null_mut();
    // SAFETY: an address looked up, no count taken.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            address.cast(),
            &mut module,
        )
    };
    if ok != 0 && !module.is_null() { module as usize } else { address as usize }
}

/// (module, callback, user).
static TICKS: Mutex<Vec<(usize, ScriptFn, usize)>> = Mutex::new(Vec::new());
static KEYS: Mutex<Vec<(usize, KeyFn, usize)>> = Mutex::new(Vec::new());

unsafe extern "C" fn script_register(module: *mut c_void, f: Option<ScriptFn>, user: *mut c_void) -> i32 {
    let Some(f) = f else { return E_INVALID_ARG };
    let module = module_of(module);
    tracing::info!(module = format_args!("{module:#x}"), "shvi: script registered (SDK plugin)");
    SCRIPTS.lock().unwrap_or_else(|e| e.into_inner()).push(Script {
        module,
        entry: Entry::WithUser(f, user as usize),
        fiber: 0,
        wake: 0,
    });
    OK
}

unsafe extern "C" fn module_unregister(module: *mut c_void) {
    let module = module_of(module);
    // SAFETY: the host's own call.
    unsafe { super::script_unregister(module) };
    TICKS.lock().unwrap_or_else(|e| e.into_inner()).retain(|t| t.0 != module);
    KEYS.lock().unwrap_or_else(|e| e.into_inner()).retain(|k| k.0 != module);
}

unsafe extern "C" fn script_wait(ms: u32) {
    // SAFETY: the host's own call.
    unsafe { super::script_wait(ms) };
}

unsafe extern "C" fn tick_register(module: *mut c_void, f: Option<ScriptFn>, user: *mut c_void) -> i32 {
    let Some(f) = f else { return E_INVALID_ARG };
    TICKS.lock().unwrap_or_else(|e| e.into_inner()).push((module_of(module), f, user as usize));
    OK
}

unsafe extern "C" fn keyboard_register(f: Option<KeyFn>, user: *mut c_void) -> i32 {
    let Some(f) = f else { return E_INVALID_ARG };
    // No module is given: the one that holds the handler owns it.
    KEYS.lock().unwrap_or_else(|e| e.into_inner()).push((module_of(f as *const c_void), f, user as usize));
    OK
}

/// The tick callbacks, once (from the host's tick, on the script thread, before the scripts).
pub(super) fn run_ticks() {
    let ticks = TICKS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    for (_, f, user) in ticks {
        // SAFETY: a callback given to tick_register, with its own user pointer.
        unsafe { f(user as *mut c_void) };
    }
}

/// Whether any SDK plugin wants keys.
pub(super) fn wants_keys() -> bool {
    !KEYS.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
}

/// A key change to the SDK plugins' handlers.
pub(super) fn key(vk: u32, down: bool) {
    let keys = KEYS.lock().unwrap_or_else(|e| e.into_inner()).clone();
    for (_, f, user) in keys {
        // SAFETY: a handler given to keyboard_register, with its own user pointer.
        unsafe { f(vk, i32::from(down), user as *mut c_void) };
    }
}

/// Gives a plugin just loaded the table if it exports `shvi_plugin_load`; false when it refused
/// (its SDK registrations are then dropped; it stays loaded, as a Script Hook V-style handler it
/// registered may still point into it).
pub(super) fn load(module: windows_sys::Win32::Foundation::HMODULE, path: &std::path::Path) -> bool {
    use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
    // SAFETY: a loaded module and a NUL-terminated name.
    let Some(f) = (unsafe { GetProcAddress(module, c"shvi_plugin_load".as_ptr().cast()) }) else {
        return true;
    };
    // SAFETY: shvi_plugin_load(const shvi_api*) -> int, the plugin's export; no title code runs yet.
    let f: unsafe extern "C" fn(*const Api) -> i32 = unsafe { std::mem::transmute(f) };
    let status = unsafe { f(&API) };
    tracing::info!(path = %path.display(), status, "shvi: SDK plugin given the ScriptHook VI table (ABI {ABI_MAJOR}.{ABI_MINOR})");
    if status == OK {
        return true;
    }
    // SAFETY: the module's own registrations, none started yet (scripts start at the first tick).
    unsafe { module_unregister(module.cast()) };
    false
}

// ---------------------------------------------------------------------------------------------
// The rest of the table

unsafe extern "C" fn log(text: *const c_char) {
    if !text.is_null() {
        // SAFETY: a NUL-terminated string from the plugin.
        let s = unsafe { std::ffi::CStr::from_ptr(text) }.to_string_lossy();
        tracing::info!(target: "shvi_plugin", "{s}");
    }
}

unsafe extern "C" fn game_name() -> *const c_char {
    c"GTA VI (Xbox Series build, larp)".as_ptr()
}

/// The title's build: its PE timestamp (1794606036 for the build this host is made for).
unsafe extern "C" fn game_build() -> u32 {
    let base = super::BASE.load(Ordering::Relaxed);
    if base == 0 {
        return 0;
    }
    // SAFETY: the mapped title's headers: e_lfanew at 0x3c, then the file header's TimeDateStamp.
    unsafe {
        let nt = base + (((base + 0x3c) as *const u32).read_unaligned() as usize);
        ((nt + 8) as *const u32).read_unaligned()
    }
}

unsafe extern "C" fn is_blocked() -> i32 {
    0
}

unsafe extern "C" fn global_ptr(_: i32) -> *mut u64 {
    std::ptr::null_mut()
}

/// The live entities of a kind (`SHVI_ENTITY_*`: peds, vehicles and objects; pickups are objects on
/// this build), from the title's pools ([`super::pools`]): up to `max` references, and how many live.
unsafe extern "C" fn world_get_all(kind: u32, out: *mut [u64; 2], max: i32) -> i32 {
    if max < 0 || (max > 0 && out.is_null()) {
        return E_INVALID_ARG;
    }
    if !super::in_script() {
        return E_NOT_READY;
    }
    let cells: &mut [[u64; 2]] = if max == 0 {
        &mut []
    } else {
        // SAFETY: the plugin's `max` references (checked non-null).
        unsafe { std::slice::from_raw_parts_mut(out, max as usize) }
    };
    // SAFETY: on the script thread during a plugin's tick (checked above).
    match unsafe { super::pools::world_get_all(kind, cells) } {
        super::pools::Walk::Live(n) => i32::try_from(n).unwrap_or(i32::MAX),
        super::pools::Walk::Unsupported => E_UNSUPPORTED,
        super::pools::Walk::NotReady => E_NOT_READY,
    }
}

unsafe extern "C" fn entity_ptr(_: *const [u64; 2]) -> *mut c_void {
    std::ptr::null_mut()
}

unsafe extern "C" fn static_ptr(_: u32, _: u32, _: u32) -> *mut c_void {
    std::ptr::null_mut()
}

unsafe extern "C" fn present_register(_: *const c_void, _: *mut c_void) -> i32 {
    E_UNSUPPORTED
}

unsafe extern "C" fn present_unregister(_: *const c_void, _: *mut c_void) -> i32 {
    E_UNSUPPORTED
}

// ---------------------------------------------------------------------------------------------
// Script function calls and pins

/// How long a task larp pinned at its call's return waits for the plugin to take the pin.
const PIN_CLAIM_MS: u64 = 2000;

/// A pin larp made on a task a plugin's script call returned.
#[derive(Clone, Copy)]
struct Held {
    task: u64,
    pin: u64,
    at: u64,
    taken: bool,
}

/// The pins larp made for plugins' script calls: waiting to be taken, or taken.
struct Pins(Vec<Held>);

impl Pins {
    fn add(&mut self, task: u64, pin: u64, now: u64) {
        self.0.push(Held { task, pin, at: now, taken: false });
    }

    /// The pin of `task` (the latest made) if it waits to be taken; taken then.
    fn take(&mut self, task: u64) -> Option<u64> {
        let h = self.0.iter_mut().rev().find(|h| h.task == task && !h.taken)?;
        h.taken = true;
        Some(h.pin)
    }

    /// Whether `pin` is one a plugin took (then forgotten: the caller gives it back to larp).
    fn give_back(&mut self, pin: u64) -> bool {
        let Some(i) = self.0.iter().position(|h| h.pin == pin && h.taken) else { return false };
        self.0.swap_remove(i);
        true
    }

    /// The pins not taken in [`PIN_CLAIM_MS`] (then forgotten: the caller gives them back to larp).
    fn stale(&mut self, now: u64) -> Vec<u64> {
        let mut out = Vec::new();
        self.0.retain(|h| {
            let keep = h.taken || now.saturating_sub(h.at) < PIN_CLAIM_MS;
            if !keep {
                out.push(h.pin);
            }
            keep
        });
        out
    }
}

static PINS: Mutex<Pins> = Mutex::new(Pins(Vec::new()));
static PIN_REFUSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Gives larp back the pins no plugin took in time.
fn release_stale_pins() {
    let stale = PINS.lock().unwrap_or_else(|e| e.into_inner()).stale(super::now_ms());
    for pin in stale {
        // SAFETY: a pin larp's script_call made.
        unsafe { super::script::script_unpin(pin) };
    }
}

/// larp's script call status as the SDK's.
fn sdk_status(larp: i32) -> i32 {
    match larp {
        super::script::OK => OK,
        super::script::NOT_READY => E_NOT_READY,
        super::script::UNSUPPORTED => E_UNSUPPORTED,
        // INVALID, and FAILED (the function did not return): their host answers a faulted call so too.
        _ => E_INVALID_ARG,
    }
}

unsafe extern "C" fn script_function_call(
    program: u32,
    offset: u32,
    args: *const u64,
    argc: u32,
    ret: *mut u64,
    retc: u32,
) -> i32 {
    release_stale_pins();
    // What the wrappers return is a task, pinned at the call's return ([`super::script::BECOME`] and
    // [`super::script::CASH`] return a status, not an object).
    let pinned = retc >= 1 && !ret.is_null() && offset != super::script::BECOME && offset != super::script::CASH;
    let mut pin = 0u64;
    let pin_cell = if pinned { std::ptr::addr_of_mut!(pin) } else { std::ptr::null_mut() };
    // SAFETY: the plugin's cells as the ABI gives them (larp checks the call, and the pointers it
    // is asked to read or fill, before anything runs).
    let status = unsafe { super::script::script_call(program, offset, args, argc, ret, retc, pin_cell) };
    if pin != 0 {
        // SAFETY: a non-null ret of at least one cell (pinned), filled by the call.
        let task = unsafe { ret.read() };
        if status == super::script::OK && task != 0 {
            PINS.lock().unwrap_or_else(|e| e.into_inner()).add(task, pin, super::now_ms());
        } else {
            // SAFETY: a pin larp's script_call made.
            unsafe { super::script::script_unpin(pin) };
        }
    }
    sdk_status(status)
}

unsafe extern "C" fn script_object_pin(object: u64, pin: *mut u64) -> i32 {
    if pin.is_null() {
        return E_INVALID_ARG;
    }
    release_stale_pins();
    let taken = PINS.lock().unwrap_or_else(|e| e.into_inner()).take(object);
    // SAFETY: the plugin's cell (checked non-null).
    unsafe { pin.write(taken.unwrap_or(0)) };
    if taken.is_some() {
        return OK;
    }
    if !PIN_REFUSED.swap(true, Ordering::Relaxed) {
        tracing::info!(
            object = format_args!("{object:#x}"),
            "shvi: an SDK plugin asked to pin an object no script call of its returned: larp pins only those (in time)"
        );
    }
    E_UNSUPPORTED
}

unsafe extern "C" fn script_object_unpin(pin: u64) -> i32 {
    if !PINS.lock().unwrap_or_else(|e| e.into_inner()).give_back(pin) {
        return E_INVALID_ARG;
    }
    // SAFETY: a pin larp's script_call made, taken by the plugin.
    sdk_status(unsafe { super::script::script_unpin(pin) })
}

unsafe extern "C" fn hud_subtitle_show(_: *const c_char, _: i32) -> i32 {
    E_UNSUPPORTED
}

unsafe extern "C" fn hud_subtitle_clear() -> i32 {
    E_UNSUPPORTED
}

unsafe extern "C" fn hud_help_show(_: *const c_char, _: i32, _: *mut u64) -> i32 {
    E_UNSUPPORTED
}

unsafe extern "C" fn hud_help_clear(_: u64) -> i32 {
    E_UNSUPPORTED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_has_the_abi_layout() {
        use std::mem::offset_of;
        assert_eq!(offset_of!(Api, abi_major), 4);
        assert_eq!(offset_of!(Api, abi_minor), 6);
        assert_eq!(offset_of!(Api, log), 8);
        assert_eq!(offset_of!(Api, keyboard_register), 8 + 11 * 8);
        assert_eq!(offset_of!(Api, tick_register), 8 + 12 * 8);
        assert_eq!(offset_of!(Api, native_exists), 8 + 18 * 8);
        assert_eq!(offset_of!(Api, hud_help_clear), 8 + 25 * 8);
        assert_eq!(std::mem::size_of::<Api>(), 216);
        assert_eq!(API.size, 216);
    }

    #[test]
    fn names_hash_as_the_sdk_does() {
        assert_eq!(engine_hash("adder"), NAME_TAG | 0xB779_A091);
        assert_eq!(engine_hash("ADDER"), engine_hash("adder"));
        assert_eq!(engine_hash("x") >> 48, 0x5649);
        assert_eq!(string_hash(br#""adder" and more"#, 0), 0xB779_A091);
        assert_eq!(string_hash(br"a\b", 0), string_hash(b"A/B", 0));
    }

    #[test]
    fn names_resolve_to_ids() {
        let mut natives = HashMap::from([(0x45D1_4887_2FEF_FA2Du64, 0x1000usize)]);
        let text = "# id rva name confidence\n\
                    45D148872FEFFA2D 4BF0730 ACTIVATE_AUDIO_SLOWMO_MODE corroborated\n\
                    6DB0EED6AECC307E 1234 _0x6DB0EED6AECC307E unnamed\n\
                    0F1DF8CF8EFCEE52 44FBB70 ACTIVATE_PHYSICS corroborated\n\
                    bad line\n";
        let (names, added, refused) =
            parse_names(text, &mut natives, |id, rva| (id == 0x6DB0_EED6_AECC_307E).then_some(rva + 0x10000));
        assert_eq!((added, refused), (1, 1), "the checked id is added, the unchecked one left out");
        assert_eq!(natives.get(&0x6DB0_EED6_AECC_307E), Some(&0x11234));
        assert_eq!(resolve(engine_hash("ACTIVATE_AUDIO_SLOWMO_MODE"), &names), Target::Native(0x45D1_4887_2FEF_FA2D));
        assert_eq!(resolve(engine_hash("_0x6DB0EED6AECC307E"), &names), Target::Native(0x6DB0_EED6_AECC_307E));
        assert_eq!(resolve(engine_hash("ACTIVATE_PHYSICS"), &names), Target::Nothing);
        assert_eq!(resolve(engine_hash("UI_DRAW_RECT"), &names), Target::Draw(DRAW_RECT));
        assert_eq!(resolve(engine_hash("UI_DRAW_TEXT"), &names), Target::Draw(DRAW_TEXT));
        assert_eq!(resolve(engine_hash("SOMETHING_ELSE"), &names), Target::Nothing);
        assert_eq!(resolve(engine_hash("string_hash"), &names), Target::StringHash);
        assert_eq!(resolve(0x8A1A_5522_F534_D835, &names), Target::Native(0x8A1A_5522_F534_D835), "ids pass as they are");
    }

    #[test]
    fn a_called_task_is_pinned_once_and_let_go_when_not_taken() {
        let mut p = Pins(Vec::new());
        p.add(0x1000, 7, 100);
        p.add(0x2000, 8, 100);
        assert_eq!(p.take(0x1000), Some(7));
        assert_eq!(p.take(0x1000), None, "a pin is taken once");
        assert_eq!(p.take(0x3000), None, "objects no call returned are not pinned");
        assert!(p.stale(100 + PIN_CLAIM_MS - 1).is_empty());
        assert_eq!(p.stale(100 + PIN_CLAIM_MS), vec![8], "the untaken pin goes, the taken one stays");
        assert!(!p.give_back(8), "a pin let go is not the plugin's to give back");
        assert!(p.give_back(7));
        assert!(!p.give_back(7), "given back once");
        assert!(p.0.is_empty());
        // The same task again (an address reused): the latest pin is the one handed out.
        p.add(0x1000, 9, 0);
        p.add(0x1000, 10, 50);
        assert_eq!(p.take(0x1000), Some(10));
        assert_eq!(p.stale(PIN_CLAIM_MS), vec![9]);
    }

    #[test]
    fn script_call_statuses_are_the_sdks() {
        use super::super::script;
        assert_eq!(sdk_status(script::OK), OK);
        assert_eq!(sdk_status(script::NOT_READY), E_NOT_READY);
        assert_eq!(sdk_status(script::UNSUPPORTED), E_UNSUPPORTED);
        assert_eq!(sdk_status(script::INVALID), E_INVALID_ARG);
        assert_eq!(sdk_status(script::FAILED), E_INVALID_ARG);
    }
}
