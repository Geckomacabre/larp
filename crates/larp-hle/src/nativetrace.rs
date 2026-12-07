//! A record of the natives the title's scripts call (`LARP_NATIVE_TRACE=<file>`,
//! a diagnostic, off by default; title build 1.0.2.1, RVAs from the preferred
//! base `0x140000000`, the bytes hooked checked first).
//!
//! The script interpreter calls a native's handler with `call r15`
//! (`0x3de750e`). Right after it (`0x3de7517`) everything about the call is
//! still at hand: the handler in `r15`, the call's offset in its program's
//! code in `r12`, the program at `[rsp + 0x50]` (its name hash at `+0x10`,
//! its code at `+0xe8`), and the call's context at `[rsp + 0xa8]`: the
//! arguments, where the result went, and how many of each. That point is
//! hooked, and a line is written to the file for:
//!
//! * a call site (program and offset) the first time it runs, and the first
//!   few times it gives a result it has not given before;
//! * every call of the photo natives (the mode's open, a photo's take and
//!   save and their statuses), at most twice a second for one site unless
//!   the result changes;
//! * every change of photo mode's state (`[[0xa02d000]]`: 0 off, 1 asked
//!   for, 2 on).
//!
//! So the lines written while something is done in the game say what the
//! scripts did for it that they had not done before: the branch taken and
//! what each native in it answered. A program that runs a new call site 45 s
//! or more after the start has its code saved once, as
//! `<file>.programs\<name hash>.bin`, to read the branch in.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use larp_loader::callhook::{self, Regs};

/// After the interpreter's native call: `mov rax, [r13 + rax*8]; cmp byte ptr [rax + 8], 0`.
const AFTER: usize = 0x03de_7517;
const AFTER_BYTES: [u8; 12] = [0x49, 0x8B, 0x44, 0xC5, 0x00, 0x80, 0xB8, 0x08, 0x00, 0x00, 0x00, 0x00];
/// The instruction before it, which follows the call: `mov eax, [rip + 0x3021615]`.
const AFTER_HEAD: usize = 0x03de_7511;
const AFTER_HEAD_BYTES: [u8; 6] = [0x8B, 0x05, 0x15, 0x16, 0x02, 0x03];

/// The interpreter's frame there: the program, and the call's context.
const FRAME_PROGRAM: usize = 0x50;
const FRAME_ARGS: usize = 0xA8;
const FRAME_RESULT: usize = 0xB0;
const FRAME_ARG_COUNT: usize = 0xB8;
const FRAME_RESULT_COUNT: usize = 0xBC;
/// A program's name hash and its code.
const PROGRAM_NAME: usize = 0x10;
const PROGRAM_CODE: usize = 0xE8;
const PROGRAM_CODE_SIZE: usize = 0xF8;

/// The pointer to photo mode's state object; its first dword is the state.
const PHOTO_STATE: usize = 0x0a02_d000;

/// Handlers written at every call: photo mode's open, a photo's take, save,
/// their statuses, the sorted list's status and the count of local photos.
const WATCHED: [(u32, &str); 7] = [
    (0x044f_bbd0, "photo mode open"),
    (0x03c0_5cc0, "photo take"),
    (0x03c0_c860, "photo take status"),
    (0x03c1_2140, "photo save"),
    (0x03c0_c7c0, "photo save status"),
    (0x03c0_c810, "photo list status"),
    (0x03c0_92f0, "local photo count"),
];
/// The stat natives (title build 1.0.2.1 handlers): every call is written with the stat id the
/// first argument points at and the value, so what a game event changes (a rampage, a mission)
/// can be read off the file. `LARP_NATIVE_TRACE_STATS=1` writes only these lines.
const STATS: [(u32, &str, bool); 6] = [
    (0x0446_40b0, "STAT_ID_SET_INT", false),
    (0x0446_3ef0, "STAT_ID_INCREMENT_INT", false),
    (0x0446_4000, "STAT_ID_SET_FLOAT", true),
    (0x0446_3ea0, "STAT_ID_INCREMENT_FLOAT", true),
    (0x0446_3fa0, "STAT_ID_SET_BOOL", false),
    (0x04bf_8600, "SET_ATTRIBUTE_BASE_RANK", false),
];
/// The least time between two lines of one stat site with the same stat and value.
const STATS_EVERY_MS: u64 = 250;

fn stats_only() -> bool {
    static ONLY: OnceLock<bool> = OnceLock::new();
    *ONLY.get_or_init(|| std::env::var_os("LARP_NATIVE_TRACE_STATS").is_some_and(|v| v == "1"))
}

thread_local! {
    /// Stat lines written: `(site, stat id words, value)` -> when.
    static STAT_SEEN: RefCell<HashMap<(u64, [u64; 4], u64), u64>> = RefCell::new(HashMap::new());
}

/// Writes a stat native's call: the stat id (four words at the first argument), the value.
fn record_stat(frame: usize, name: u32, offset: u32, rva: u32, what: &str, float: bool) {
    let count = read::<u32>(frame + FRAME_ARG_COUNT).min(6) as usize;
    let args_at = read::<usize>(frame + FRAME_ARGS);
    if count == 0 || !ptr_ok(args_at) {
        return;
    }
    let arg = |i: usize| if i < count { read::<u64>(args_at + 8 * i) } else { 0 };
    let id_at = arg(0) as usize;
    let mut id = [0u64; 4];
    if ptr_ok(id_at) {
        for (i, w) in id.iter_mut().enumerate() {
            *w = read::<u64>(id_at + 8 * i);
        }
    }
    let value = arg(1);
    let now = elapsed_ms();
    let site = u64::from(name) << 32 | u64::from(offset);
    let write = STAT_SEEN.with(|seen| {
        let mut seen = seen.borrow_mut();
        let last = seen.entry((site, id, value)).or_insert(0);
        let due = *last == 0 || now.saturating_sub(*last) >= STATS_EVERY_MS;
        if due {
            *last = now.max(1);
        }
        due
    });
    if !write {
        return;
    }
    let shown = if float { format!("{}", f32::from_bits(value as u32)) } else { format!("{}", value as u32 as i32) };
    line(format_args!(
        "{} | stat | {name:08x}+{offset:#x} | {rva:#x} {what} | id {:#018x} {:#018x} {:#018x} {:#018x} | value {shown} ({value:#x}) | args {:#x} {:#x}",
        clock(),
        id[0],
        id[1],
        id[2],
        id[3],
        arg(2),
        arg(3),
    ));
}

/// The least time between two lines of one watched site with the same result.
const WATCHED_EVERY_MS: u64 = 500;
/// Results a site is written with, at most (a site that answers with a
/// time or a handle would never end).
const RESULTS: usize = 4;
/// Lines written at most.
const LINES: u64 = 3_000_000;
/// From here on a program that runs a new site has its code saved.
const SAVE_CODE_AFTER_MS: u64 = 45_000;
const PROGRAMS_SAVED: usize = 400;

static BASE: AtomicUsize = AtomicUsize::new(0);
static T0: OnceLock<Instant> = OnceLock::new();
static OUT: Mutex<Option<std::io::BufWriter<std::fs::File>>> = Mutex::new(None);
static WRITTEN: AtomicU64 = AtomicU64::new(0);
static PHOTO: AtomicU32 = AtomicU32::new(0);
static SAVED: Mutex<Option<HashSet<u32>>> = Mutex::new(None);
static FOLDER: OnceLock<PathBuf> = OnceLock::new();

/// What a call site has been written with.
#[derive(Default)]
struct Site {
    results: [u64; RESULTS],
    count: u8,
    last_ms: u64,
}

thread_local! {
    /// This thread's call sites: `name hash << 32 | offset`.
    static SITES: RefCell<HashMap<u64, Site>> = RefCell::new(HashMap::new());
}

/// `LARP_NATIVE_TRACE=<file>`.
fn file() -> Option<PathBuf> {
    std::env::var_os("LARP_NATIVE_TRACE").filter(|f| !f.is_empty()).map(PathBuf::from)
}

fn ptr_ok(at: usize) -> bool {
    at >= 0x1_0000 && (at >> 47) == 0
}

fn read<T: Copy>(at: usize) -> T {
    // SAFETY: the callers read the interpreter's frame, or pointers checked with `ptr_ok` that it holds.
    unsafe { (at as *const T).read_unaligned() }
}

/// Hooks the point after the interpreter's native call when `LARP_NATIVE_TRACE` names a file.
///
/// # Safety
/// `base` is the mapped title image of `size` bytes, and no title thread runs yet.
pub unsafe fn install(base: usize, size: usize) {
    let Some(path) = file() else { return };
    if AFTER + AFTER_BYTES.len() > size {
        tracing::warn!("native trace: not this title build (image too small): not installed");
        return;
    }
    // SAFETY: inside the mapped image (checked above).
    let at = |rva: usize, n: usize| unsafe { std::slice::from_raw_parts((base + rva) as *const u8, n) };
    if at(AFTER_HEAD, AFTER_HEAD_BYTES.len()) != AFTER_HEAD_BYTES {
        tracing::warn!("native trace: not this title build (the interpreter differs): not installed");
        return;
    }
    let made = path.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|()| std::fs::File::create(&path));
    let out = match made {
        Ok(out) => out,
        Err(e) => {
            tracing::warn!(error = %e, file = %path.display(), "native trace: the file could not be made: not installed");
            return;
        }
    };
    let mut folder = path.clone().into_os_string();
    folder.push(".programs");
    let _ = FOLDER.set(PathBuf::from(folder));
    *OUT.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::io::BufWriter::new(out));
    *SAVED.lock().unwrap_or_else(|e| e.into_inner()) = Some(HashSet::new());
    let _ = T0.set(Instant::now());
    BASE.store(base, Ordering::Release);
    line(format_args!(
        "# time (UTC) | thread | program+offset | native handler (RVA) | arguments -> result | why written\n\
         # image base {base:#x}"
    ));
    // SAFETY: the caller's promise; `hook_entry` checks the twelve bytes first.
    match unsafe { callhook::hook_entry(base + AFTER, &AFTER_BYTES, after_native_aligned) } {
        Ok(()) => {
            println!("mods           script natives recorded in {} (LARP_NATIVE_TRACE)", path.display());
            tracing::info!(file = %path.display(), "native trace: the scripts' native calls are recorded (LARP_NATIVE_TRACE)");
        }
        Err(e) => tracing::warn!(error = %e, "native trace: the interpreter not hooked: nothing recorded"),
    }
}

/// What `hook_entry`'s thunk calls. Its stack arithmetic assumes a function
/// entry (rsp = 8 mod 16 there); [`AFTER`] is inside a function, where rsp =
/// 0 mod 16 (as `shvi`'s hook of the call itself). 0x20 of shadow space
/// keeps it there, and the call puts [`after_native`] at the ABI's 8 mod 16.
/// The handler (`r15`) and the call's offset (`r12`), which the thunk leaves
/// alone, are passed on with the saved registers.
#[unsafe(naked)]
unsafe extern "C" fn after_native_aligned(_regs: *mut Regs) {
    std::arch::naked_asm!(
        "sub rsp, 0x20",
        "mov rdx, r15",
        "mov r8, r12",
        "call {f}",
        "add rsp, 0x20",
        "ret",
        f = sym after_native,
    );
}

unsafe extern "C" fn after_native(regs: *mut Regs, handler: u64, offset: u64) {
    // The interpreter's stack pointer there: the thunk's saved registers end at it.
    let frame = regs as usize + std::mem::offset_of!(Regs, ret);
    let _ = std::panic::catch_unwind(|| record(frame, handler as usize, offset as u32));
}

/// The time of day (UTC) as `hh:mm:ss.mmm`.
fn clock() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let s = now.as_secs() % 86_400;
    format!("{:02}:{:02}:{:02}.{:03}", s / 3600, s / 60 % 60, s % 60, now.subsec_millis())
}

fn elapsed_ms() -> u64 {
    T0.get().map_or(0, |t| t.elapsed().as_millis() as u64)
}

/// Writes a line. The first half minute's lines (every site of the title's
/// start) are written in blocks, later ones at once.
fn line(text: std::fmt::Arguments) {
    let n = WRITTEN.fetch_add(1, Ordering::Relaxed);
    if n > LINES {
        return;
    }
    let mut out = OUT.lock().unwrap_or_else(|e| e.into_inner());
    let Some(out) = out.as_mut() else { return };
    let _ = if n == LINES { writeln!(out, "# no more lines: {LINES} written") } else { writeln!(out, "{text}") };
    if elapsed_ms() >= 30_000 || n % 512 == 0 {
        let _ = out.flush();
    }
}

fn record(frame: usize, handler: usize, offset: u32) {
    let base = BASE.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    // Photo mode's state, whenever it changes.
    let state = read::<usize>(base + PHOTO_STATE);
    let state = if ptr_ok(state) { read::<u32>(state) } else { 0 };
    let before = PHOTO.swap(state, Ordering::Relaxed);
    if before != state {
        line(format_args!("{} | - | - | - | photo mode state {before} -> {state} | state", clock()));
    }

    let program = read::<usize>(frame + FRAME_PROGRAM);
    let name = if ptr_ok(program) { read::<u32>(program + PROGRAM_NAME) } else { 0 };
    let rva = handler.wrapping_sub(base) as u32;
    let results = read::<u32>(frame + FRAME_RESULT_COUNT);
    let result_at = read::<usize>(frame + FRAME_RESULT);
    let result = if results != 0 && ptr_ok(result_at) { read::<u64>(result_at) } else { 0 };
    if let Some(&(_, what, float)) = STATS.iter().find(|s| s.0 == rva) {
        record_stat(frame, name, offset, rva, what, float);
    }
    if stats_only() {
        return;
    }
    let watched = WATCHED.iter().find(|w| w.0 == rva).map(|w| w.1);
    let now = elapsed_ms();

    let why = SITES.with(|sites| {
        let mut sites = sites.borrow_mut();
        let new = !sites.contains_key(&(u64::from(name) << 32 | u64::from(offset)));
        let site = sites.entry(u64::from(name) << 32 | u64::from(offset)).or_default();
        let known = site.results[..site.count as usize].contains(&result);
        let why = if new {
            Some("new site")
        } else if results != 0 && !known && (site.count as usize) < RESULTS {
            Some("new result")
        } else if watched.is_some() && (!known || now.saturating_sub(site.last_ms) >= WATCHED_EVERY_MS) {
            Some("watched")
        } else {
            None
        };
        if why.is_some() {
            if !known && (site.count as usize) < RESULTS {
                site.results[site.count as usize] = result;
                site.count += 1;
            }
            site.last_ms = now;
        }
        why
    });
    let Some(why) = why else { return };

    let count = read::<u32>(frame + FRAME_ARG_COUNT).min(6) as usize;
    let args_at = read::<usize>(frame + FRAME_ARGS);
    let mut args = String::new();
    if ptr_ok(args_at) {
        for i in 0..count {
            if i != 0 {
                args.push_str(", ");
            }
            args.push_str(&format!("{:#x}", read::<u64>(args_at + 8 * i)));
        }
    }
    let result = if results != 0 { format!("{result:#x}") } else { "-".to_owned() };
    // SAFETY: plain query.
    let thread = unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadId() };
    line(format_args!(
        "{} | {thread} | {name:08x}+{offset:#x} | {rva:#x}{} | ({args}) -> {result} | {why}",
        clock(),
        watched.map(|w| format!(" {w}")).unwrap_or_default(),
    ));
    if why == "new site" && now >= SAVE_CODE_AFTER_MS && ptr_ok(program) {
        save_code(program, name);
    }
}

/// Saves a program's code once, as `<file>.programs\<name hash>.bin`.
fn save_code(program: usize, name: u32) {
    {
        let mut saved = SAVED.lock().unwrap_or_else(|e| e.into_inner());
        let Some(saved) = saved.as_mut() else { return };
        if saved.len() >= PROGRAMS_SAVED || !saved.insert(name) {
            return;
        }
    }
    let Some(folder) = FOLDER.get() else { return };
    let code = read::<usize>(program + PROGRAM_CODE);
    let size = read::<u32>(program + PROGRAM_CODE_SIZE) as usize;
    if !ptr_ok(code) || size == 0 || size > 64 << 20 || std::fs::create_dir_all(folder).is_err() {
        return;
    }
    // SAFETY: the running program's own code, as the engine keeps it.
    let bytes = unsafe { std::slice::from_raw_parts(code as *const u8, size) };
    let ok = std::fs::write(folder.join(format!("{name:08x}.bin")), bytes).is_ok();
    line(format_args!("{} | - | {name:08x} | - | code of {size:#x} bytes saved: {ok} | code", clock()));
}
