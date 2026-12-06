//! Diagnostic (`LARP_PHOTO_WATCH=1`, with `LARP_PHOTO_UNLOCKED=1`): who
//! writes the free photo camera's wanted place (`+0x3b50`), its pivot
//! (`+0x35b0`) and its place (`+0x50`). Debug-register write watches are set
//! on the thread that updates the camera; each new writer is logged once
//! with the call sites found near the top of its stack.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

const WATCHED: [(u64, &str); 3] = [(0x3b50, "wanted place"), (0x35b0, "pivot"), (0x50, "place")];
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
            ctx.Dr6 = 0;
            // L0..L2 on; each RW = 01 (writes), LEN = 11 (4 bytes).
            ctx.Dr7 = (1 | 4 | 16) | (0b1101 << 16) | (0b1101 << 20) | (0b1101 << 24);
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
        let what = (0..3).filter(|b| which & (1 << b) != 0).map(|b| WATCHED[b].1).collect::<Vec<_>>().join("+");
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
    if code != EXCEPTION_SINGLE_STEP || ctx.Dr6 & 7 == 0 {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let which = ctx.Dr6 & 7;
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
