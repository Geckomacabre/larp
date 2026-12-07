//! Diagnostic (`LARP_PHOTO_WATCH=1`, with `LARP_PHOTO_UNLOCKED=1`): who
//! writes the free photo camera's wanted place (`+0x3b50`), its pivot
//! (`+0x35b0`), the distance it is asked to keep (`+0x6d04`, capped at
//! 10 m) and its focal length (`+0x4970`, the zoom). Debug-register write watches are set on the thread that updates
//! the camera; each new writer is logged once with the call sites found near
//! the top of its stack.
//!
//! Also, read only: the photo cameras' and the director's fields are dumped
//! once ([`dump_once`]) and compared each frame ([`fields`]); a field that
//! changes is logged with its old and new value (its first few changes),
//! then each time it goes past the lowest or highest value seen so far (up
//! to a number of lines a field), and every few seconds a summary line per
//! field that changed since the last (lowest, highest, last value, how
//! often), so dragging a menu slider end to end logs the field it drives and
//! its whole range however long the drag.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

const WATCHED: [(u64, &str); 4] =
    [(0x3b50, "wanted place"), (0x35b0, "pivot"), (0x6d04, "asked distance"), (0x4970, "focal length")];
const SLOTS: usize = 64;
const FRAMES: usize = 12;
/// After this many hits the thread that hits stops watching.
const MAX_HITS: u64 = 500_000;

static HITS: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
static STACKS: [AtomicU64; SLOTS * FRAMES] = [const { AtomicU64::new(0) }; SLOTS * FRAMES];
static USED: AtomicUsize = AtomicUsize::new(0);
static LOGGED: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicU64 = AtomicU64::new(0);
static BASE: AtomicUsize = AtomicUsize::new(0);
static SIZE: AtomicUsize = AtomicUsize::new(0);
static HANDLER: AtomicBool = AtomicBool::new(false);

thread_local! {
    static ARMED: Cell<u64> = const { Cell::new(0) };
}

/// `LARP_PHOTO_WATCH=1`.
pub fn wanted() -> bool {
    static WANTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *WANTED.get_or_init(|| std::env::var("LARP_PHOTO_WATCH").is_ok_and(|v| v.trim() == "1"))
}

/// Watches `camera` from this thread (once per camera), then logs writers found so far.
pub fn arm(base: usize, size: usize, camera: u64) {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        AddVectoredExceptionHandler, CONTEXT, CONTEXT_DEBUG_REGISTERS_AMD64, GetThreadContext, SetThreadContext,
    };
    use windows_sys::Win32::System::Threading::GetCurrentThread;
    report();
    if ARMED.with(Cell::get) == camera {
        return;
    }
    BASE.store(base, Ordering::Relaxed);
    SIZE.store(size, Ordering::Relaxed);
    if !HANDLER.swap(true, Ordering::AcqRel) {
        // SAFETY: a handler that only reads the record and edits the context.
        unsafe { AddVectoredExceptionHandler(1, Some(on_step)) };
    }
    // SAFETY: an aligned, zeroed context asking for the debug registers of this thread.
    let ok = unsafe {
        let mut ctx: CONTEXT = std::mem::zeroed();
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
        if GetThreadContext(GetCurrentThread(), &mut ctx) == 0 {
            false
        } else {
            ctx.Dr0 = camera + WATCHED[0].0;
            ctx.Dr1 = camera + WATCHED[1].0;
            ctx.Dr2 = camera + WATCHED[2].0;
            ctx.Dr3 = camera + WATCHED[3].0;
            ctx.Dr6 = 0;
            // L0..L3 on; each RW = 01 (writes), LEN = 11 (4 bytes).
            ctx.Dr7 = (1 | 4 | 16 | 64) | (0b1101 << 16) | (0b1101 << 20) | (0b1101 << 24) | (0b1101 << 28);
            SetThreadContext(GetCurrentThread(), &ctx) != 0
        }
    };
    ARMED.with(|a| a.set(camera));
    tracing::info!(camera = format_args!("{camera:#x}"), ok, "photo watch: writes to the free camera watched");
}

/// Logs the writers found since the last call.
pub fn report() {
    let base = BASE.load(Ordering::Relaxed) as u64;
    loop {
        let i = LOGGED.load(Ordering::Relaxed);
        if i >= USED.load(Ordering::Acquire).min(SLOTS) {
            return;
        }
        let key = HITS[i].load(Ordering::Acquire);
        if key == 0 {
            return;
        }
        LOGGED.store(i + 1, Ordering::Relaxed);
        let which = (key >> 56) as usize;
        let what = (0..4).filter(|b| which & (1 << b) != 0).map(|b| WATCHED[b].1).collect::<Vec<_>>().join("+");
        let at = key & ((1 << 56) - 1);
        let stack = (0..FRAMES)
            .map(|f| STACKS[i * FRAMES + f].load(Ordering::Relaxed))
            .filter(|&r| r != 0)
            .map(|r| format!("{r:#x}"))
            .collect::<Vec<_>>()
            .join(" ");
        tracing::info!(
            what,
            after = format_args!("{at:#x}"),
            stack,
            hits = COUNT.load(Ordering::Relaxed),
            base = format_args!("{base:#x}"),
            "photo watch: a writer (RVA of the instruction after the write; call sites above it)"
        );
    }
}

unsafe extern "system" fn on_step(info: *mut windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS) -> i32 {
    use windows_sys::Win32::Foundation::EXCEPTION_SINGLE_STEP;
    use windows_sys::Win32::System::Diagnostics::Debug::{EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH};
    // SAFETY: the system's exception record and context for this thread.
    let (code, ctx) = unsafe { ((*(*info).ExceptionRecord).ExceptionCode, &mut *(*info).ContextRecord) };
    if code != EXCEPTION_SINGLE_STEP || ctx.Dr6 & 0xf == 0 {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let which = ctx.Dr6 & 0xf;
    ctx.Dr6 = 0;
    if COUNT.fetch_add(1, Ordering::Relaxed) >= MAX_HITS {
        ctx.Dr7 = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    let base = BASE.load(Ordering::Relaxed) as u64;
    let size = SIZE.load(Ordering::Relaxed) as u64;
    let in_image = |a: u64| a > base + 8 && a < base + size;
    let rva = |a: u64| if in_image(a) { a - base } else { a };
    let key = (which << 56) | (rva(ctx.Rip) & ((1 << 56) - 1));
    let used = USED.load(Ordering::Acquire).min(SLOTS);
    if HITS[..used].iter().any(|h| h.load(Ordering::Relaxed) == key) {
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    let i = USED.fetch_add(1, Ordering::AcqRel);
    if i >= SLOTS {
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    // Return addresses: qwords near the stack top that point just after a call.
    let (mut low, mut high) = (0usize, 0usize);
    // SAFETY: two out values.
    unsafe { windows_sys::Win32::System::Threading::GetCurrentThreadStackLimits(&mut low, &mut high) };
    let end = (ctx.Rsp + 0x1000).min(high as u64);
    let mut found = 0;
    let mut at = ctx.Rsp;
    while found < FRAMES && at + 8 <= end {
        // SAFETY: this thread's stack above its stack pointer (its callers' frames).
        let r = unsafe { (at as *const u64).read() };
        if in_image(r) {
            // SAFETY: inside the mapped image (checked).
            let called = unsafe {
                let p = r as *const u8;
                p.sub(5).read() == 0xe8 || p.sub(2).read() == 0xff || p.sub(3).read() == 0xff || p.sub(6).read() == 0xff
            };
            if called {
                STACKS[i * FRAMES + found].store(r - base, Ordering::Relaxed);
                found += 1;
            }
        }
        at += 8;
    }
    HITS[i].store(key, Ordering::Release);
    EXCEPTION_CONTINUE_EXECUTION
}

/// A watched field: its last value, the lowest and highest seen, how often
/// it changed and how many lines it has logged.
struct Field {
    last: u32,
    min: f32,
    max: f32,
    changes: u32,
    logged: u32,
}

/// Changes logged with old and new value before only new extremes are.
const FIRST_CHANGES: u32 = 6;
/// Lines one field may log in all (a camera's place changes every frame).
const MAX_LINES: u32 = 64;

struct Watched {
    /// The object each kind of thing was last read from.
    objects: HashMap<&'static str, u64>,
    fields: HashMap<(&'static str, u64), Field>,
    dumped: HashSet<(&'static str, u64)>,
    /// When the last summary was logged, and each field's change count then.
    summary_at: Option<std::time::Instant>,
    summarized: HashMap<(&'static str, u64), u32>,
}

/// How often the per-field summary is logged.
const SUMMARY_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

static WATCHED_FIELDS: Mutex<Option<Watched>> = Mutex::new(None);

fn with_watched(f: impl FnOnce(&mut Watched)) {
    let mut guard = WATCHED_FIELDS.lock().unwrap_or_else(|e| e.into_inner());
    let w = guard.get_or_insert_with(|| Watched {
        objects: HashMap::new(),
        fields: HashMap::new(),
        dumped: HashSet::new(),
        summary_at: None,
        summarized: HashMap::new(),
    });
    f(w);
}

/// Logs the `len` bytes at `at` once (per `what` and address), eight
/// dwords a line, as floats and as hex.
///
/// # Safety
/// `at..at + len` is readable memory.
pub unsafe fn dump_once(what: &'static str, at: u64, len: u64) {
    let mut first = false;
    with_watched(|w| first = w.dumped.insert((what, at)));
    if !first {
        return;
    }
    for line in (0..len).step_by(32) {
        let words: Vec<u32> = (line..(line + 32).min(len))
            .step_by(4)
            // SAFETY: the caller's promise.
            .map(|off| unsafe { ((at + off) as *const u32).read_unaligned() })
            .collect();
        let floats = words.iter().map(|&b| format!("{:.4}", f32::from_bits(b))).collect::<Vec<_>>().join(" ");
        let hex = words.iter().map(|b| format!("{b:08x}")).collect::<Vec<_>>().join(" ");
        tracing::info!(what, at = format_args!("{at:#x}"), off = format_args!("{line:#x}"), floats, hex, "photo watch: dump");
    }
}

/// Compares the dwords of `ranges` (offsets `[from, to)` from `at`) with
/// the last frame's; logs a changed field's first changes (old and new)
/// and then each new lowest or highest value.
///
/// # Safety
/// Every range is readable memory from `at`.
pub unsafe fn fields(what: &'static str, at: u64, ranges: &[(u64, u64)]) {
    with_watched(|w| {
        let moved = w.objects.insert(what, at).is_some_and(|was| was != at);
        if moved {
            tracing::info!(what, at = format_args!("{at:#x}"), "photo watch: a new object (its fields compared from here)");
        }
        for &(from, to) in ranges {
            for off in (from..to).step_by(4) {
                // SAFETY: the caller's promise.
                let now = unsafe { ((at + off) as *const u32).read_volatile() };
                let v = f32::from_bits(now);
                let field = w.fields.entry((what, off)).or_insert(Field { last: now, min: v, max: v, changes: 0, logged: 0 });
                if moved {
                    field.last = now;
                    continue;
                }
                if field.last == now {
                    continue;
                }
                let old = field.last;
                field.last = now;
                field.changes += 1;
                let lower = v < field.min;
                let higher = v > field.max;
                field.min = field.min.min(v);
                field.max = field.max.max(v);
                if field.logged >= MAX_LINES || (field.changes > FIRST_CHANGES && !lower && !higher) {
                    continue;
                }
                field.logged += 1;
                tracing::info!(
                    what,
                    off = format_args!("{off:#x}"),
                    old = f32::from_bits(old),
                    new = v,
                    old_hex = format_args!("{old:08x}"),
                    new_hex = format_args!("{now:08x}"),
                    min = field.min,
                    max = field.max,
                    changes = field.changes,
                    "photo watch: field changed"
                );
            }
        }
        summarize(w);
    });
}

/// Every `SUMMARY_EVERY`: one line per field that changed since the last summary.
fn summarize(w: &mut Watched) {
    let now = std::time::Instant::now();
    if w.summary_at.is_some_and(|at| now.duration_since(at) < SUMMARY_EVERY) {
        return;
    }
    w.summary_at = Some(now);
    let mut changed: Vec<_> = w
        .fields
        .iter()
        .filter(|(key, field)| field.changes > 0 && w.summarized.get(*key) != Some(&field.changes))
        .map(|(&key, field)| (key, field.min, field.max, f32::from_bits(field.last), field.changes))
        .collect();
    changed.sort_by(|a, b| a.0.cmp(&b.0));
    for ((what, off), min, max, last, changes) in changed {
        w.summarized.insert((what, off), changes);
        tracing::info!(what, off = format_args!("{off:#x}"), min, max, last, changes, "photo watch: field range");
    }
}
