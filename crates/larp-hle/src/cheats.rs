//! Cheats without the save's unlock (`LARP_CHEATS_UNLOCKED=1`, off by default; RVAs from the
//! preferred base `0x140000000`, the bytes there checked first).
//!
//! The title's cheat script applies a cheat code (Add Money among them) only when
//! `UNLOCK_IS_UNLOCKED(0xCA39875F, 0)` says yes: in a save that has not unlocked cheats, a code
//! entered right does nothing. That native's handler (`0x44cb870`) reads the unlock's hash from
//! its first argument, asks the unlock store (`call 0x1500390`) and writes the byte it answers as
//! the native's result. Its entry is hooked here: for that one unlock, the handler's return is
//! taken and the result it wrote is made 1. Every other unlock is answered as the save has it.
//!
//! The handler: `push rsi; push rdi; sub rsp, 0x28; cmp dword [rcx + 0x10], 0; ...`; `rcx` is the
//! native call's context: `[rcx]` the arguments, `[rcx + 8]` the results, `[rcx + 0x10]` the
//! argument count (negative: the call asks the handler which native it is, and it is left alone).

use std::cell::RefCell;
use std::sync::atomic::{AtomicUsize, Ordering};

use larp_loader::callhook::{self, Regs};

/// `UNLOCK_IS_UNLOCKED`'s handler (native 0x49FBF18A3B499F38).
const HANDLER: usize = 0x44c_b870;
/// Its prologue: `push rsi; push rdi; sub rsp, 0x28` (whole, position independent).
const PROLOGUE: [u8; 6] = [0x56, 0x57, 0x48, 0x83, 0xEC, 0x28];
/// Where the handler names itself: `movabs rcx, 0x49fbf18a3b499f38` at `HANDLER + 0x46`.
const SELF_NAME: usize = HANDLER + 0x46;
const SELF_NAME_BYTES: [u8; 10] = [0x48, 0xB9, 0x38, 0x9F, 0x49, 0x3B, 0x8A, 0xF1, 0xFB, 0x49];
/// The unlock the cheat script checks before it applies a cheat.
const CHEATS: u32 = 0xCA39_875F;

static AFTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Per hooked call in flight on this thread: (its real return address, its results pointer).
    static CALLS: RefCell<Vec<(u64, usize)>> = const { RefCell::new(Vec::new()) };
}

/// `LARP_CHEATS_UNLOCKED=1`.
pub fn wanted() -> bool {
    std::env::var("LARP_CHEATS_UNLOCKED").is_ok_and(|v| v == "1")
}

/// Hooks `UNLOCK_IS_UNLOCKED` when `LARP_CHEATS_UNLOCKED=1`.
///
/// # Safety
/// `base` is the mapped title image of `size` bytes, and no title thread runs yet.
pub unsafe fn install(base: usize, size: usize) {
    if !wanted() {
        return;
    }
    if size < SELF_NAME + SELF_NAME_BYTES.len() {
        tracing::warn!("cheats: not this title build (image too small): cheats left to the save");
        return;
    }
    // SAFETY: inside the mapped image (checked above).
    let named = unsafe { std::slice::from_raw_parts((base + SELF_NAME) as *const u8, SELF_NAME_BYTES.len()) };
    if named != SELF_NAME_BYTES {
        tracing::warn!("cheats: UNLOCK_IS_UNLOCKED's handler is not where this build had it: cheats left to the save");
        return;
    }
    let stub = match callhook::after_stub(answered) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "cheats: no return stub: cheats left to the save");
            return;
        }
    };
    AFTER.store(stub, Ordering::Release);
    // SAFETY: the handler's entry, its prologue checked by hook_entry; no title thread runs yet.
    match unsafe { callhook::hook_entry(base + HANDLER, &PROLOGUE, asking) } {
        Ok(()) => tracing::info!("cheats: unlocked (LARP_CHEATS_UNLOCKED=1): cheat codes work in any save"),
        Err(e) => tracing::warn!(error = %e, "cheats: cheats left to the save"),
    }
}

/// Before `UNLOCK_IS_UNLOCKED` runs: for the cheats unlock, its return is taken.
unsafe extern "C" fn asking(regs: *mut Regs) {
    // SAFETY: `callhook`'s saved volatile registers and stack return slot.
    let regs = unsafe { &mut *regs };
    let ctx = regs.rcx as usize;
    let unlock = std::panic::catch_unwind(|| {
        if ctx < 0x10000 {
            return None;
        }
        // SAFETY: the native call's context the interpreter passes: arguments, results, count.
        unsafe {
            if ((ctx + 0x10) as *const i32).read() < 1 {
                return None;
            }
            let args = (ctx as *const usize).read();
            let results = ((ctx + 8) as *const usize).read();
            if args < 0x10000 || results < 0x10000 {
                return None;
            }
            Some(((args as *const u32).read(), results))
        }
    });
    let Ok(Some((hash, results))) = unlock else { return };
    if hash != CHEATS {
        return;
    }
    CALLS.with(|c| c.borrow_mut().push((regs.ret, results)));
    regs.ret = AFTER.load(Ordering::Relaxed) as u64;
}

/// `UNLOCK_IS_UNLOCKED` returned for the cheats unlock: its result made 1.
unsafe extern "C" fn answered(_rax: u64, slot: *mut u64) {
    let Some((ret, results)) = CALLS.with(|c| c.borrow_mut().pop()) else {
        std::process::abort();
    };
    // SAFETY: the after stub's return-address slot on the stack.
    unsafe { *slot = ret };
    // SAFETY: the results the handler just wrote its answer to (checked non-null before the call).
    let was = unsafe { (results as *mut u64).replace(1) };
    static LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !LOGGED.swap(true, Ordering::Relaxed) {
        tracing::info!(save_had = was, "cheats: the cheat script asked whether cheats are unlocked: answered yes");
    }
}
