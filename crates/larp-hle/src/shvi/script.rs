//! Script functions for plugins ([`super::LarpApi`] version 2): the title's own script wrappers that
//! create a ped, an object or a vehicle, run the way chiev-vi found works on this build
//! (github.com/Lechefdev/chiev-vi, GPL-3.0: docs/TRAINER.md section 5, src/games/gta6/gta6_profile.cpp;
//! its build key, PE timestamp 1794606036, is larp's b99f876b...).
//!
//! The title's async natives build a script Task from their last argument, a `Task<T>` type of the
//! calling script program. A plugin has none, and a made-up one crashes the game in its allocator moments
//! later (VI Menu's Strip, 2026-12-06). The title's "native" script program (0x48391B87) has wrappers that
//! pass the right type themselves. chiev-vi calls them:
//! - through the title's `script_call(thread, fn, argc, args, ret, retc)`, on a script thread borrowed
//!   right after the game's outermost `script_call` on it returned (its VM idle then), the thread's state
//!   byte set to running first (else the VM returns at once);
//! - under script heap 2 (the engine's own enter and leave): the task is a pooled type, and the heap a
//!   worker thread happens to be under may have no pool for it;
//! - with the task held by a strong (table 2) GC handle, through the engine's own pin helper: the async
//!   natives register their task only weakly, so it is reclaimed within a tick and the creation with it.
//!
//! Here a plugin's fiber asks ([`script_call`]) and waits. The entry hook on `script_call`
//! ([`at_script_call`]) takes the return of the next outermost call on the owner thread
//! ([`callhook::after_stub`]); there ([`after_script_call`]) the request runs, its task is pinned at once,
//! and the fiber reads the result on its next tick. The thread's state byte, stack top and frame are put
//! back as they were. The cash calls ([`CASH`]) are the exception: they run at the return of the cheat
//! program's own menu-tab call on whichever OS thread the title ran it.
//!
//! Only these run, in program 0x48391B87 (its code size checked): the ped wrapper (`func_018247`, 13
//! cells, its 35 bytes checked), the object wrapper (`func_01BE38`, 10 cells) and a vehicle wrapper
//! ([`VEHICLE`], 13 cells) built from the ped wrapper with two operands re-encoded (the closed
//! `Task<Vehicle>` type 0xAFA and `VI_CREATE_VEHICLE_ASYNC`), placed in a page of ours beside the
//! program's code: the title's code is not changed. Larp has no structured exception handling, so a
//! fault here is a crash, not an error code: everything is checked before a call instead.

use std::cell::Cell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use larp_loader::callhook::{self, Regs};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_FREE, MEM_RELEASE, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_READONLY, PAGE_READWRITE,
    VirtualAlloc, VirtualFree, VirtualProtect, VirtualQuery,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

/// Done.
pub const OK: i32 = 0;
/// Not now: not called from a plugin script's tick, or no script thread took the request in 3 s.
pub const NOT_READY: i32 = -1;
/// Not this call, or not this build (a check failed); nothing was called.
pub const UNSUPPORTED: i32 = -2;
/// A null pointer for cells that were asked for.
pub const INVALID: i32 = -3;
/// The call ran but the function did not return (the thread was put back as it was).
pub const FAILED: i32 = -4;

/// `script_call(thread, fn*, argc, args*, ret*, retc)`; the first 21 bytes, up to its TLS read.
const SCRIPT_CALL: usize = 0x3de_1f10;
const SCRIPT_CALL_HEAD: [u8; 21] = [
    0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x56, 0x57, 0x55, 0x53, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8B, 0x41, 0x08,
    0x48, 0x89, 0xCE,
];
/// The pushes the entry hook replays: whole, position-independent instructions.
const SCRIPT_CALL_PROLOGUE: usize = 10;
/// Script heap enter `(saved*, index)` and leave `(saved*)`.
const HEAP_ENTER: usize = 0x64_4b10;
const HEAP_ENTER_HEAD: [u8; 18] =
    [0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x55, 0x53, 0x48, 0x83, 0xEC, 0x38, 0x89, 0xD7];
const HEAP_LEAVE: usize = 0x64_4920;
const HEAP_LEAVE_HEAD: [u8; 13] = [0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x56, 0x57, 0x53, 0x48, 0x83, 0xEC, 0x28];
/// The engine's strong handle for a script object: pin `(holder[4], object)`, unpin `(holder[4])`.
const PIN: usize = 0x381_a110;
const PIN_HEAD: [u8; 16] =
    [0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x56, 0x57, 0x53, 0x48, 0x83, 0xEC, 0x38, 0x48, 0x89, 0xD7];
const UNPIN: usize = 0x205_d410;
const UNPIN_HEAD: [u8; 19] = [
    0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x56, 0x57, 0x53, 0x48, 0x83, 0xEC, 0x28, 0x83, 0x39, 0x00, 0x48, 0x89, 0xCE,
];
/// The heap the calls run under (chiev-vi's default for this build).
const HEAP: u32 = 2;

/// The title's "native" script program, and its code size on this build.
pub const NATIVE_PROGRAM: u32 = 0x4839_1B87;
const NATIVE_CODE_SIZE: u32 = 0x3_0528;
/// `func_018247(model, position (2 cells), heading, 3 flags, 2 cells, int, flag, 2 cells) -> Task`.
pub const PED: u32 = 0x1_8247;
/// `func_01BE38(model, position (2 cells), 2 flags, 1 cell, 2 flags, int, cancellation token) -> Task`.
pub const OBJECT: u32 = 0x1_BE38;
/// Not an offset: the vehicle wrapper built here (13 cells: the 96-byte request and a cancellation token).
pub const VEHICLE: u32 = 0xFFFF_FF01;
/// Not an offset: `_FINALIZE_APPEARANCE_REQUEST` (handler 0x3E840E0) through the ped wrapper re-aimed (13
/// cells, the native reads the first 3: request, token, the closed task type, which the plugin passes as
/// [`LOOK_TASK_TYPE`]). Placed right after the vehicle wrapper. For VI Menu's Strip / Undress.
pub const LOOK_FINALIZE: u32 = 0xFFFF_FF05;
/// Not an offset: `_APPLY_APPEARANCE_REQUEST_TO_PED_ASYNC` (0xCB938A84ADA7AA53, handler 0x3E829C0), the same
/// way (13 cells, the native reads 5: ped (2), request, token, task type). After [`LOOK_FINALIZE`].
pub const LOOK_APPLY: u32 = 0xFFFF_FF06;
/// Not an offset: the ped outfit native (0x0D705C30D6E46F42, handler 0x3E8F640) the same way (13 cells, the
/// native reads 5: ped (2), outfit hash, token, task type). Its Task leaves the loaded outfit look at +0x28,
/// which the plugin applies itself (as native.ysc's func_00E5A3). After [`LOOK_APPLY`]. For VI Menu's Outfits.
pub const LOOK_OUTFIT: u32 = 0xFFFF_FF07;
/// Not an offset: `VI_GIVE_ITEM_TO_PED_ASYNC` (0xF6B90B9A3B4F8493, handler 0x4A87F20) the same way (13 cells,
/// the native reads 10: ped (2), the 48-byte give request (6), token, task type). The program never calls it;
/// the task type passed is its Task<Look>, as for the appearance natives. After [`LOOK_OUTFIT`]. For VI Menu's
/// weapons.
pub const GIVE_WEAPON: u32 = 0xFFFF_FF08;
/// Not an offset: chiev-vi's player switch (their core's sentinel 0xFFFFFF04): 2 cells, a person's 16-byte
/// reference; 1 return (1 switched, 2 already the player, 0 refused). See [`become_person`].
pub const BECOME: u32 = 0xFFFF_FF04;
/// Not an offset: the game's own "playercash" cheat body, `func_040FF1(cheat, 1)` of the cheat program 0xC3607FD5
/// (file 0xCB466D0841607AEC.ysc, line 138553): $250,000 as an inventory transaction, capped by the free pocket then
/// bank space, with none of the cheat's unlock checks, notice or telemetry (those are in its dispatcher, not called).
/// Story cash has no native: `VI_GIVE_ITEM_TO_PED_ASYNC` takes weapon specs only (its check is IS_WEAPON_VALID's
/// lookup, 0x81790). No global holds the cheat object, so the call waits for the engine's own call of one of the
/// cheat program's menu-tab handlers (LB or RB pressed): `func_0974F2(cheat, event)` while the cheat entry is off
/// (func_097399 subscribes it to the tabs at +0x8/+0x10; it unsubscribes itself once both are held with cheats
/// unlocked), `func_040ADF(cheat, event)` once it is on (func_0984C2, tabs at +0x200/+0x208). It takes the call's first
/// argument and, once that call has returned, runs the body on the same script thread and OS thread. 0 cells; 1 return
/// (1 ran, 0 no cheat owner). The plugin presses LB+RB (`pad_press`) just before. Off unless `LARP_SHVI_CASH=1`. See
/// [`cash`].
///
/// The handler is taken on whichever OS thread runs it, not only the plugin owner thread: the title runs its script
/// threads on a pool of workers, and the cheat program's natives were recorded on five OS threads per session (larp's
/// native traces of 2026-12-06/07, LARP_NATIVE_TRACE; the owner thread of the 2026-12-06 08:49 session, 8240, was one of
/// the five). Taking it on the owner thread only worked once and then missed every call (play-20261207-225204.log:
/// 8 of 8 handler calls on another thread). The game runs its own cheat bodies inside the same kind of call: func_0984C2
/// subscribes, with this handler, the input delegates func_098752 that call func_09C10E -> func_09B601, which builds the
/// func_040FF1 delegate and runs it; so a menu-tab handler's return on its worker is the game's own context for it. Off
/// the owner thread only the cash request is run there.
///
/// LB+RB is no longer needed once larp has seen the cheat object (cash3): every call the engine makes into the cheat
/// program with the object as its first cell ([`CHEAT_ENTRIES`]: its activation, its event and input handlers) is
/// noted, the object pinned, and a cash request then runs at the owner thread's next outermost return, as the other
/// script calls do ([`cash_at_anchor`]), after the object is checked again (same header, active, owner readable). The
/// LB+RB route stays as the fallback. Nothing in this path gates on story progress: the handlers' only gate is the
/// unlock 0xCA39875F (and the tunable 0x51755734 through flag 4), which the cash body does not ask.
pub const CASH: u32 = 0xFFFF_FF09;
/// The cheat program, its code size on this build, and the two functions used, each checked by its first 16 bytes
/// (from the program's dump, `LARP_SHVI_DIR\dumps\c3607fd5.bin`).
const CHEAT_PROGRAM: u32 = 0xC360_7FD5;
const CHEAT_CODE_SIZE: u32 = 0x9_EF30;
const CHEAT_TABS: u32 = 0x9_74F2;
const CHEAT_TABS_HEAD: [u8; 16] =
    [0x37, 0xAB, 0x25, 0x7A, 0x08, 0xFB, 0x3C, 0x3D, 0x5E, 0x1A, 0x90, 0xA0, 0xC4, 0xDD, 0x0B, 0x16];
const CHEAT_TABS_ON: u32 = 0x4_0ADF;
const CHEAT_TABS_ON_HEAD: [u8; 16] =
    [0x37, 0xAB, 0x25, 0x7A, 0x08, 0xFB, 0x3C, 0x3D, 0x5E, 0x57, 0x14, 0xA0, 0xC4, 0xDD, 0x0B, 0x16];
const PLAYERCASH: u32 = 0x4_0FF1;
const PLAYERCASH_HEAD: [u8; 16] =
    [0xD6, 0x96, 0x4F, 0xAF, 0xA7, 0xB6, 0xB7, 0x8C, 0xD7, 0x32, 0xAA, 0x50, 0x62, 0xF6, 0xC2, 0x55];
/// The cheat object's fields read for the log and the check: its flags, and the owner `func_040FF1` takes the
/// player's inventory and transaction service from.
const CHEAT_FLAGS: usize = 0x260;
const CHEAT_OWNER: usize = 0x248;
const CHEAT_TABS_ON_LEFT: usize = 0x200;
const CHEAT_TABS_ON_RIGHT: usize = 0x208;
/// How long a [`CASH`] request waits for the engine's menu-tab call.
const CASH_WAIT_MS: u64 = 6000;
/// The cheat program's functions the engine calls with the cheat object (type_B2EFF05ED38301C4, made by func_03ED1B)
/// as their first cell, with their cell counts: where larp learns the object without LB+RB ([`note_cheat`]). From the
/// cheat script of this build, each a delegate bound to the cheat object, `Delegate.Ctor(d,
/// cheat, fn)`: func_0974F2 (func_097399), func_040ADF and func_098752 (func_0984C2), func_0696C3, func_0422D8,
/// func_09B408, func_09B583 and func_09C08F (func_09B068), func_044C98 (func_0695DB, called by func_09B068 with it). And
/// the two with no caller nor reference in the script, so called by the engine (the object's virtuals): func_09B068
/// (activation: subscribes all of the above, asks UNLOCK_IS_UNLOCKED(0xCA39875F)) and func_09B3C1 (deactivation: its
/// task func_07CC1C unsubscribes them all and clears the tab actions). The offsets hold for the program's code size,
/// checked with the name before an object is taken.
const CHEAT_ACTIVATE: u32 = 0x9_B068;
const CHEAT_DEACTIVATE: u32 = 0x9_B3C1;
const CHEAT_ENTRIES: [(u32, u32, &str); 11] = [
    (CHEAT_ACTIVATE, 1, "activation func_09B068"),
    (CHEAT_DEACTIVATE, 1, "deactivation func_09B3C1"),
    (CHEAT_TABS, 2, "LB/RB handler func_0974F2"),
    (CHEAT_TABS_ON, 2, "LB/RB handler func_040ADF"),
    (0x9_8752, 2, "cheat entry d-pad handler func_098752"),
    (0x6_96C3, 2, "event handler func_0696C3"),
    (0x4_22D8, 2, "event handler func_0422D8"),
    (0x9_B408, 4, "event handler func_09B408"),
    (0x9_B583, 17, "event handler func_09B583"),
    (0x9_C08F, 3, "unlock handler func_09C08F"),
    (0x4_4C98, 3, "event handler func_044C98"),
];
/// The cheat object's size as its type record has it (0x264), read up to.
const CHEAT_SIZE: usize = 0x264;

/// The cheat object larp last saw the engine pass to the cheat program ([`CHEAT_ENTRIES`]): where, its first word (the
/// object header, checked again before use), whether its last call was not the deactivation, and its pin (a strong
/// handle made on the owner thread, so the object outlives a deactivation while larp holds it).
#[derive(Clone, Copy)]
struct Cheat {
    object: usize,
    header: u64,
    program: usize,
    active: bool,
    from: &'static str,
}
static CHEAT: Mutex<Option<Cheat>> = Mutex::new(None);
/// A newly seen cheat object waits to be pinned on the owner thread ([`service`]).
static CHEAT_PIN_WANTED: AtomicBool = AtomicBool::new(false);
/// (object, pin id) of the pinned cheat object; touched only in [`service`].
static CHEAT_PINNED: Mutex<(usize, u64)> = Mutex::new((0, 0));
/// Cheat objects noted (calls of [`CHEAT_ENTRIES`] taken), and cash runs from the owner thread's anchor.
static CHEAT_NOTED_N: AtomicU32 = AtomicU32::new(0);
static CASH_OWNER_RUNS_N: AtomicU32 = AtomicU32::new(0);
/// `object*(const ref16*)`: the engine's resolver of a reference to its ped (IsA(CPed), else 0). Its bytes at
/// [0, 6), [10, 14) and [15, 35); a call and a jump's offsets between.
const RESOLVE_PED: usize = 0x526_E340;
const RESOLVE_PED_HEAD: [u8; 6] = [0x56, 0x48, 0x83, 0xEC, 0x20, 0xE8];
const RESOLVE_PED_MID: [u8; 4] = [0x48, 0x85, 0xC0, 0x74];
const RESOLVE_PED_TAIL: [u8; 20] =
    [0x48, 0x89, 0xC6, 0x48, 0x8B, 0x00, 0xBA, 0x59, 0x16, 0x82, 0x94, 0x48, 0x89, 0xF1, 0xFF, 0x50, 0x08, 0x84, 0xC0, 0x74];
/// `(ped, on)`: sets or clears a ped's player flag (+0x31 bit 0x10) and rebuilds its control for it.
const SET_PLAYER_FLAG: usize = 0xCA_4970;
const SET_PLAYER_FLAG_HEAD: [u8; 8] = [0x8A, 0x41, 0x31, 0x41, 0x89, 0xD0, 0x84, 0xD2];
/// `(ped)`: stores the ped as the player's and registers it with the player systems.
const SET_PLAYER_PED: usize = 0x56F_AD00;
const SET_PLAYER_PED_HEAD: [u8; 11] = [0x56, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x89, 0xCE, 0x48, 0x8D, 0x0D];
/// The player's ped (PLAYER_PED_ID and GET_PLAYER_PED(0) return it).
const PLAYER_PED: usize = 0xAB5_6E38;

/// The ped wrapper's bytecode: copies 13 caller cells, appends its closed task type, calls a 14-cell native.
const PED_WRAPPER: [u8; 35] = [
    0x37, 0xAB, 0x95, 0x7A, 0x08, 0xB0, 0x17, 0xE0, 0x5E, 0xA4, 0xEB, 0x85, 0xC2, 0x1C, 0xE0, 0xAB, 0x9D, 0xAA, 0x66,
    0x33, 0x47, 0x96, 0x6D, 0xA7, 0xB6, 0x1F, 0xCD, 0x35, 0xA8, 0x8B, 0x22, 0x47, 0xB5, 0x8D, 0xE6,
];
/// The VM's operand key (first block) and per-byte multiplier on this build.
const OPERAND_KEY: [u8; 4] = [0x85, 0x94, 0xA7, 0xB6];
const OPERAND_MUL: u8 = 0x65;
/// `Task<Vehicle>` in program 0x48391B87, and `VI_CREATE_VEHICLE_ASYNC`'s handler offset.
const VEHICLE_TASK_TYPE: u32 = 0xAFA;
const VEHICLE_NATIVE: u32 = 0x4A8_0260;
/// `Task<Look>` in program 0x48391B87: the type its own look natives (0x0D705C30D6E46F42 outfit and five more
/// at 0x3E8F500..0x3E8F720) are called with; the appearance natives are not called in this program, so theirs.
pub const LOOK_TASK_TYPE: u32 = 0xF80;
const LOOK_FINALIZE_NATIVE: u32 = 0x3E8_40E0;
const LOOK_APPLY_NATIVE: u32 = 0x3E8_29C0;
const LOOK_OUTFIT_NATIVE: u32 = 0x3E8_F640;
const GIVE_WEAPON_NATIVE: u32 = 0x4A8_7F20;
/// The built wrappers, one after another: vehicle, look finalize, look apply, look outfit, give weapon.
const BUILT: usize = 5 * 35;
const TYPE_STRIDE: usize = 136;

// Script thread: state byte (1 running, 2 returned), root program, current frame, call depth, stack top.
const THREAD_STATE: usize = 0x10;
const THREAD_ROOT: usize = 0x20;
const THREAD_FRAME: usize = 0x48;
const THREAD_DEPTH: usize = 0x60;
const THREAD_TOP: usize = 0x90;
// Program: name hash, type count and records, code, code size, imports.
const PROGRAM_NAME: usize = 0x10;
const PROGRAM_TYPE_COUNT: usize = 0x2C;
const PROGRAM_TYPES: usize = 0x30;
const PROGRAM_CODE: usize = 0xE8;
const PROGRAM_CODE_SIZE: usize = 0xF8;
const PROGRAM_IMPORT_COUNT: usize = 0x144;
const PROGRAM_IMPORTS: usize = 0x148;
/// The title's thread block: the script thread running now (script_call saves and restores it).
const TLS_SCRIPT_THREAD: usize = 0x1478;

static READY: AtomicBool = AtomicBool::new(false);
static BASE: AtomicUsize = AtomicUsize::new(0);
/// The stub an armed `script_call` returns to.
static STUB: AtomicUsize = AtomicUsize::new(0);
/// A request waits, or unpins do: the hook arms.
static WORK: AtomicBool = AtomicBool::new(false);
static LOGGED: AtomicU32 = AtomicU32::new(0);
/// Why a request may wait: returns taken, of those not idle once back, threads not linking the program.
static ARMED_N: AtomicU32 = AtomicU32::new(0);
static NOT_IDLE_N: AtomicU32 = AtomicU32::new(0);
static NO_PROGRAM_N: AtomicU32 = AtomicU32::new(0);
/// [`CASH`] allowed (`LARP_SHVI_CASH=1`), and a cash request waits: then only the cheat program's menu-tab call arms.
static CASH_ON: AtomicBool = AtomicBool::new(false);
static CASH_WAITING: AtomicBool = AtomicBool::new(false);
/// Menu-tab calls seen while a cash request waited: all, those on an OS thread other than the owner, those nested in a
/// running script call, those not taken because another thread had already claimed the request, and claimed calls
/// whose script thread was busy once back.
static CASH_SEEN_N: AtomicU32 = AtomicU32::new(0);
static CASH_OTHER_THREAD_N: AtomicU32 = AtomicU32::new(0);
static CASH_NOT_IDLE_N: AtomicU32 = AtomicU32::new(0);
static CASH_CLAIMED_N: AtomicU32 = AtomicU32::new(0);
static CASH_NOT_IDLE_AFTER_N: AtomicU32 = AtomicU32::new(0);
/// The last request's number (each request has its own, so a late answer never completes a newer request).
static SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct Request {
    program: u32,
    offset: u32,
    args: [u64; 16],
    argc: u32,
    retc: u32,
    pin: bool,
    done: bool,
    status: i32,
    ret: [u64; 4],
    pin_id: u64,
    /// This request's number ([`SEQ`]).
    seq: u64,
    /// A cash request claimed by a menu-tab call on some OS thread, running there now: it is not dropped at the
    /// fiber's deadline, and no other thread takes it.
    running: bool,
}

/// The one request in flight (fibers take turns).
static REQUEST: Mutex<Option<Request>> = Mutex::new(None);
static UNPINS: Mutex<Vec<u64>> = Mutex::new(Vec::new());

thread_local! {
    /// Inside our own call: the hook leaves script_call alone.
    static SERVICING: Cell<bool> = const { Cell::new(false) };
    /// A script_call's return is ours: its real return address and thread.
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static SAVED_RET: Cell<u64> = const { Cell::new(0) };
    static SAVED_THREAD: Cell<usize> = const { Cell::new(0) };
    /// The armed call was the cheat program's menu-tab call: (the program, its first argument: the cheat object), and
    /// the number of the cash request this thread claimed for it (0: none).
    static CASH_AT: Cell<(usize, u64)> = const { Cell::new((0, 0)) };
    static CASH_SEQ: Cell<u64> = const { Cell::new(0) };
}

/// Inside a script call of ours on this thread: the title's natives it reaches must not tick plugin
/// scripts (a fiber would run inside the request it waits for).
pub(super) fn servicing() -> bool {
    SERVICING.get()
}

fn read<T: Copy>(at: usize) -> T {
    // SAFETY: callers pass addresses inside live title objects (checked non-null first).
    unsafe { (at as *const T).read_unaligned() }
}

/// The title's thread block on this thread (`[gs:58h][index]`), 0 if none.
fn tls_block() -> usize {
    let Some(index) = larp_loader::title_tls_index() else { return 0 };
    let array: usize;
    // SAFETY: reads this thread's TEB.
    unsafe { std::arch::asm!("mov {}, gs:[0x58]", out(reg) array, options(nostack, readonly, preserves_flags)) };
    if array == 0 { 0 } else { read::<usize>(array + index as usize * 8) }
}

/// The script thread running on this OS thread now and its id (`+0x348`), (0, 0) if none: for the tick stats, to
/// see whether plugin ticks always come under the same script (whose handler made their references).
pub(super) fn current_script() -> (usize, u32) {
    let block = tls_block();
    if block == 0 {
        return (0, 0);
    }
    let cur = read::<usize>(block + TLS_SCRIPT_THREAD);
    if cur < 0x10000 { (0, 0) } else { (cur, read::<u32>(cur + 0x348)) }
}

/// No script function runs on this OS thread now: the current script thread (if any) is in no
/// script_call. `thread`, if given, is about to be called and must be in none either.
fn idle(thread: usize) -> bool {
    let block = tls_block();
    if block == 0 {
        return false;
    }
    let cur = read::<usize>(block + TLS_SCRIPT_THREAD);
    (cur == 0 || read::<u32>(cur + THREAD_DEPTH) == 0) && (thread == 0 || read::<u32>(thread + THREAD_DEPTH) == 0)
}

/// Before each of the title's `script_call`s (the entry hook): on the owner thread, while work waits,
/// an outermost call's return is taken. While a cash request waits, only the cheat program's menu-tab call is taken
/// instead, on whichever OS thread runs it (see [`CASH`]).
unsafe extern "C" fn at_script_call(regs: *mut Regs) {
    if WATCH.load(Ordering::Relaxed) {
        // SAFETY: the thunk's saved registers.
        watch_program(unsafe { (*regs).rdx } as usize);
    }
    if CASH_ON.load(Ordering::Relaxed) && !SERVICING.get() {
        // SAFETY: the thunk's saved registers.
        note_cheat(unsafe { &*regs });
    }
    if !WORK.load(Ordering::Relaxed) || SERVICING.get() || ARMED.get() {
        return;
    }
    // SAFETY: the thunk's saved registers.
    let r = unsafe { &mut *regs };
    // SAFETY: plain query.
    let me = unsafe { GetCurrentThreadId() };
    let owner = me == super::OWNER.load(Ordering::Relaxed);
    if CASH_WAITING.load(Ordering::Relaxed) {
        // Only the cheat program's menu-tab call (its first argument is the cheat object), outermost on its thread,
        // and only by the one thread that claims the request.
        let Some(anchor) = cash_anchor(r) else {
            // Not the menu-tab call: with the cheat object known, the owner thread's next outermost return serves the
            // request as any other ([`run`] -> [`cash_at_anchor`]); no LB+RB needed.
            if owner && cheat_known() {
                let thread = r.rcx as usize;
                if thread != 0 && idle(thread) {
                    arm(r, thread);
                }
            }
            return;
        };
        let thread = r.rcx as usize;
        let idle_now = thread != 0 && idle(thread);
        let seq = if idle_now { claim_cash() } else { 0 };
        let n = CASH_SEEN_N.fetch_add(1, Ordering::Relaxed);
        if !owner {
            CASH_OTHER_THREAD_N.fetch_add(1, Ordering::Relaxed);
        }
        if !idle_now {
            CASH_NOT_IDLE_N.fetch_add(1, Ordering::Relaxed);
        } else if seq == 0 {
            CASH_CLAIMED_N.fetch_add(1, Ordering::Relaxed);
        }
        if n < 32 {
            tracing::info!(
                os_thread = me,
                owner,
                thread = format_args!("{thread:#x}"),
                cheat = format_args!("{:#x}", anchor.1),
                idle = idle_now,
                taken = seq != 0,
                "shvi: cash: the cheat program's menu-tab call"
            );
        }
        if seq == 0 {
            return;
        }
        CASH_AT.set(anchor);
        CASH_SEQ.set(seq);
        arm(r, thread);
        return;
    }
    if !owner {
        return;
    }
    let thread = r.rcx as usize;
    if thread == 0 || !idle(thread) {
        return;
    }
    arm(r, thread);
}

/// The call's return goes to the stub ([`after_script_call`]) on this thread.
fn arm(r: &mut Regs, thread: usize) {
    SAVED_RET.set(r.ret);
    SAVED_THREAD.set(thread);
    ARMED.set(true);
    ARMED_N.fetch_add(1, Ordering::Relaxed);
    r.ret = STUB.load(Ordering::Relaxed) as u64;
}

/// The waiting cash request, claimed for this thread: its number, 0 if there is none or another thread has it.
fn claim_cash() -> u64 {
    let mut slot = REQUEST.lock().unwrap_or_else(|e| e.into_inner());
    match slot.as_mut() {
        Some(q) if q.offset == CASH && !q.done && !q.running => {
            q.running = true;
            q.seq
        }
        _ => 0,
    }
}

/// The claimed cash request `seq` ends: answered with `result`, or (None) given back to wait for the next call.
/// [`WORK`] is left as it is (the owner thread's next [`service`] clears it): stored from here it could clear a newer
/// request's.
fn finish_cash(seq: u64, result: Option<(i32, [u64; 4], u64)>) {
    let mut slot = REQUEST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(q) = slot.as_mut().filter(|q| q.seq == seq) {
        q.running = false;
        if let Some((status, ret, pin_id)) = result {
            q.done = true;
            q.status = status;
            q.ret = ret;
            q.pin_id = pin_id;
        }
    }
}

/// `script_call(thread, fn*, argc, args*, ...)` about to run one of the cheat program's menu-tab handlers
/// (`func_0974F2` or `func_040ADF`): (the program, its first argument). Both are delegates bound to the cheat object
/// (`Delegate.Ctor(d, p0, ...)` in func_097399 / func_0984C2), so the engine is expected to pass it first.
fn cash_anchor(r: &Regs) -> Option<(usize, u64)> {
    static TOLD: AtomicU32 = AtomicU32::new(0);
    let fnref = r.rdx as usize;
    if fnref < 0x10000 || !matches!(read::<u32>(fnref), CHEAT_TABS | CHEAT_TABS_ON) {
        return None;
    }
    let program = read::<usize>(fnref + 8);
    if program < 0x10000 || read::<u32>(program + PROGRAM_NAME) != CHEAT_PROGRAM {
        return None;
    }
    let (argc, args) = (r.r8 as u32, r.r9 as usize);
    if argc != 2 || args < 0x10000 {
        if TOLD.fetch_add(1, Ordering::Relaxed) < 4 {
            tracing::warn!(argc, args = format_args!("{args:#x}"), "shvi: cash: a menu-tab call of the cheat program not taken (not 2 cells)");
        }
        return None;
    }
    let p0 = read::<u64>(args);
    (p0 >= 0x10000).then_some((program, p0))
}

/// Before each of the title's `script_call`s while cash is on: a call of one of [`CHEAT_ENTRIES`] in the cheat program
/// (its name and code size checked, the cell count its own) gives the cheat object, its first cell. Noted with its
/// header; a new one is pinned at the owner thread's next anchor. The deactivation marks it inactive (its tab actions
/// are cleared by then anyway, which [`cheat_usable`] checks).
fn note_cheat(r: &Regs) {
    let fnref = r.rdx as usize;
    if fnref < 0x10000 {
        return;
    }
    let offset = read::<u32>(fnref);
    let Some(&(_, cells, from)) = CHEAT_ENTRIES.iter().find(|e| e.0 == offset) else { return };
    let program = read::<usize>(fnref + 8);
    if program < 0x10000
        || read::<u32>(program + PROGRAM_NAME) != CHEAT_PROGRAM
        || read::<u32>(program + PROGRAM_CODE_SIZE) != CHEAT_CODE_SIZE
    {
        return;
    }
    let (argc, args) = (r.r8 as u32, r.r9 as usize);
    if argc != cells || args < 0x10000 {
        return;
    }
    let object = read::<u64>(args) as usize;
    if object < 0x10000 {
        return;
    }
    let active = offset != CHEAT_DEACTIVATE;
    let mut slot = CHEAT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = slot.as_mut().filter(|c| c.object == object) {
        c.active = active;
        c.from = from;
        c.program = program;
        if !active {
            tracing::info!(cheat = format_args!("{object:#x}"), "shvi: cash: the cheat object was deactivated (func_09B3C1)");
        }
        return;
    }
    if !active || !readable(object, CHEAT_SIZE) {
        return;
    }
    let header = read::<u64>(object);
    let flags = read::<u32>(object + CHEAT_FLAGS);
    let owner = read::<u64>(object + CHEAT_OWNER);
    *slot = Some(Cheat { object, header, program, active, from });
    drop(slot);
    CHEAT_NOTED_N.fetch_add(1, Ordering::Relaxed);
    CHEAT_PIN_WANTED.store(true, Ordering::Relaxed);
    WORK.store(true, Ordering::Relaxed);
    tracing::info!(
        cheat = format_args!("{object:#x}"),
        header = format_args!("{header:#x}"),
        flags = format_args!("{flags:#x}"),
        owner = format_args!("{owner:#x}"),
        from,
        "shvi: cash: the cheat object seen (Add Money no longer needs LB+RB)"
    );
}

/// A cheat object is known and was not deactivated since.
fn cheat_known() -> bool {
    CHEAT.lock().unwrap_or_else(|e| e.into_inner()).is_some_and(|c| c.active)
}

/// The fields `func_040FF1` and the two tab handlers use, read from `object`: (flags, owner, tab actions set, owner
/// readable). `None` if the object cannot be read.
fn cheat_fields(object: usize) -> Option<(u32, u64, bool, bool)> {
    if !readable(object, CHEAT_SIZE) {
        return None;
    }
    let flags = read::<u32>(object + CHEAT_FLAGS);
    let owner = read::<u64>(object + CHEAT_OWNER);
    // Its menu-tab actions at +0x8/+0x10 (cheat entry off) or +0x200/+0x208 (on): one pair is set while it is active
    // (func_097399 / func_0984C2 set them at activation, the deactivation clears both).
    let tabs = (read::<u64>(object + 0x8) != 0 && read::<u64>(object + 0x10) != 0)
        || (read::<u64>(object + CHEAT_TABS_ON_LEFT) != 0 && read::<u64>(object + CHEAT_TABS_ON_RIGHT) != 0);
    Some((flags, owner, tabs, owner != 0 && readable(owner as usize, 8)))
}

/// The noted cheat object, if it still is one now: flags in the script's bits (0 to 8), a tab pair set (active), an owner
/// that can be read; and, unless larp holds it pinned (then it cannot have been freed), the same header as when noted
/// (whether that word ever changes on a live object is not known: a pinned object's change is only logged).
fn cheat_usable(c: &Cheat) -> bool {
    if !c.active {
        return false;
    }
    let pinned = *CHEAT_PINNED.lock().unwrap_or_else(|e| e.into_inner());
    let held = pinned.0 == c.object && pinned.1 != 0;
    let header = read_header(c.object);
    if header != Some(c.header) {
        static TOLD: AtomicU32 = AtomicU32::new(0);
        if TOLD.fetch_add(1, Ordering::Relaxed) < 4 {
            tracing::info!(
                cheat = format_args!("{:#x}", c.object),
                noted = format_args!("{:#x}", c.header),
                now = format_args!("{:#x}", header.unwrap_or(0)),
                pinned = held,
                "shvi: cash: the cheat object's header word changed since it was noted"
            );
        }
        if !held {
            return false;
        }
    }
    matches!(cheat_fields(c.object), Some((flags, _, true, true)) if flags < 0x200)
}

fn read_header(object: usize) -> Option<u64> {
    readable(object, 8).then(|| read::<u64>(object))
}

/// Pins a newly noted cheat object (and lets go of the one pinned before), on the owner thread in [`service`].
unsafe fn pin_cheat() {
    if !CHEAT_PIN_WANTED.swap(false, Ordering::Relaxed) {
        return;
    }
    let Some(c) = *CHEAT.lock().unwrap_or_else(|e| e.into_inner()) else { return };
    let mut pinned = CHEAT_PINNED.lock().unwrap_or_else(|e| e.into_inner());
    if pinned.0 == c.object && pinned.1 != 0 {
        return;
    }
    if read_header(c.object) != Some(c.header) {
        return;
    }
    // SAFETY: on the owner thread in service, outside any script function; the object was live a moment ago (the engine
    // had just passed it) and its header is unchanged.
    let pin = unsafe { pin_now(c.object) };
    if pin == 0 {
        return;
    }
    if pinned.1 != 0 {
        // SAFETY: as above.
        unsafe { unpin_now(pinned.1) };
    }
    *pinned = (c.object, pin);
    tracing::info!(cheat = format_args!("{:#x}", c.object), pin, "shvi: cash: the cheat object pinned");
}

/// [`CASH`] at the owner thread's outermost return (from [`run`]), with the noted cheat object: claimed, run, answered
/// here. `None` always (the answer goes through [`finish_cash`]); the request keeps waiting (the LB+RB route still open)
/// when no usable object is known, or the thread links no copy of the cheat program.
unsafe fn cash_at_anchor(base: usize, thread: usize) -> Option<(i32, [u64; 4], u64)> {
    let c = (*CHEAT.lock().unwrap_or_else(|e| e.into_inner()))?;
    if !cheat_usable(&c) {
        static TOLD: AtomicU32 = AtomicU32::new(0);
        if TOLD.fetch_add(1, Ordering::Relaxed) < 8 {
            let (flags, owner, tabs, owner_ok) = cheat_fields(c.object).unwrap_or_default();
            tracing::info!(
                cheat = format_args!("{:#x}", c.object),
                active = c.active,
                header_same = read_header(c.object) == Some(c.header),
                flags = format_args!("{flags:#x}"),
                owner = format_args!("{owner:#x}"),
                tabs,
                owner_ok,
                "shvi: cash: the noted cheat object is not usable now: waiting for LB+RB instead"
            );
        }
        if let Some(n) = CHEAT.lock().unwrap_or_else(|e| e.into_inner()).as_mut().filter(|n| n.object == c.object) {
            n.active = false;
        }
        return None;
    }
    // The thread's own link of the program if it has one, else the program the engine called the object's code in.
    let program = find_program(thread, CHEAT_PROGRAM).unwrap_or(c.program);
    if read::<u32>(program + PROGRAM_NAME) != CHEAT_PROGRAM {
        return None;
    }
    let seq = claim_cash();
    if seq == 0 {
        return None;
    }
    CASH_OWNER_RUNS_N.fetch_add(1, Ordering::Relaxed);
    // SAFETY: on the owner thread at an outermost return, the thread idle; the object checked just now.
    let out = unsafe { cash(base, thread, program, c.object as u64) };
    finish_cash(seq, Some(out));
    None
}

// ---------------------------------------------------------------------------------------------
// Program watch (LARP_SHVI_PROGRAMS=1): which script programs the title runs, to find the one behind a
// feature (photo mode). Each program's name hash (joaat of the script's name) is logged the first time
// one of its functions is called from the engine, and again when it runs after 3 s or more without a
// call. A program first seen 20 s or more after the hook was set (started later, as a feature's script
// is) has its bytecode and type table saved once to `LARP_SHVI_DIR\dumps\<hash>.bin` / `.types`.

static WATCH: AtomicBool = AtomicBool::new(false);
static WATCH_T0: Mutex<Option<std::time::Instant>> = Mutex::new(None);
/// (name hash, last call in ms since the hook was set).
static SEEN: Mutex<Vec<(u32, u64)>> = Mutex::new(Vec::new());
static DUMPS: AtomicU32 = AtomicU32::new(0);

fn watch_program(fnref: usize) {
    if fnref < 0x10000 {
        return;
    }
    let program = read::<usize>(fnref + 8);
    if program < 0x10000 {
        return;
    }
    let name = read::<u32>(program + PROGRAM_NAME);
    let offset = read::<u32>(fnref);
    let Some(t0) = *WATCH_T0.lock().unwrap_or_else(|e| e.into_inner()) else { return };
    let now = t0.elapsed().as_millis() as u64;
    let (first, gap) = {
        let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        match seen.iter_mut().find(|e| e.0 == name) {
            Some(e) => {
                let gap = now - e.1;
                e.1 = now;
                (false, gap)
            }
            None => {
                if seen.len() >= 4096 {
                    return;
                }
                seen.push((name, now));
                (true, 0)
            }
        }
    };
    if first {
        tracing::info!(program = format_args!("{name:#010x}"), offset = format_args!("{offset:#x}"), at_s = now / 1000, "shvi: script program first run");
        if now >= 20_000 && DUMPS.fetch_add(1, Ordering::Relaxed) < 64 {
            dump_program(program, name);
        }
    } else if gap >= 3000 {
        tracing::info!(program = format_args!("{name:#010x}"), offset = format_args!("{offset:#x}"), after_s = gap / 1000, at_s = now / 1000, "shvi: script program runs again");
    }
}

fn dump_program(program: usize, name: u32) {
    let code = read::<usize>(program + PROGRAM_CODE);
    let size = read::<u32>(program + PROGRAM_CODE_SIZE) as usize;
    let types = read::<usize>(program + PROGRAM_TYPES);
    let count = read::<u32>(program + PROGRAM_TYPE_COUNT) as usize;
    let Some(dir) = std::env::var_os("LARP_SHVI_DIR") else { return };
    let dir = std::path::Path::new(&dir).join("dumps");
    if code == 0 || size == 0 || size > 64 << 20 || std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    // SAFETY: the program's own code and type table, as the engine keeps them while it runs.
    let bytes = unsafe { std::slice::from_raw_parts(code as *const u8, size) };
    let file = dir.join(format!("{name:08x}.bin"));
    let ok = std::fs::write(&file, bytes).is_ok();
    if types != 0 && count > 0 && count < 1 << 20 {
        // SAFETY: as above.
        let t = unsafe { std::slice::from_raw_parts(types as *const u8, count * TYPE_STRIDE) };
        let _ = std::fs::write(dir.join(format!("{name:08x}.types")), t);
    }
    tracing::info!(program = format_args!("{name:#010x}"), size = format_args!("{size:#x}"), types = count, saved = ok, file = %file.display(), "shvi: script program saved (started after load)");
}

/// Where an armed `script_call` returns: the request runs here.
unsafe extern "C" fn after_script_call(_rax: u64, slot: *mut u64) {
    // SAFETY: the stub's slot for the real return address.
    unsafe { *slot = SAVED_RET.get() };
    ARMED.set(false);
    let thread = SAVED_THREAD.get();
    let seq = CASH_SEQ.replace(0);
    if seq != 0 {
        // The cheat program's menu-tab call returned on this thread (the owner or another worker): only the cash
        // request runs here; the pins and other requests stay with the owner thread.
        let (program, cheat) = CASH_AT.replace((0, 0));
        let result = if idle(thread) {
            SERVICING.set(true);
            // SAFETY: at the outermost return of the engine's own call into the cheat program, on this script thread.
            let out = unsafe { cash(BASE.load(Ordering::Relaxed), thread, program, cheat) };
            SERVICING.set(false);
            Some(out)
        } else {
            CASH_NOT_IDLE_AFTER_N.fetch_add(1, Ordering::Relaxed);
            None
        };
        finish_cash(seq, result);
        return;
    }
    if idle(thread) {
        SERVICING.set(true);
        // SAFETY: on the owner thread, the borrowed script thread idle.
        unsafe { service(thread) };
        SERVICING.set(false);
    } else {
        NOT_IDLE_N.fetch_add(1, Ordering::Relaxed);
    }
}

unsafe fn service(thread: usize) {
    let unpins = std::mem::take(&mut *UNPINS.lock().unwrap_or_else(|e| e.into_inner()));
    for pin in unpins {
        // SAFETY: on the owner thread, outside any script function.
        unsafe { unpin_now(pin) };
    }
    // SAFETY: as above.
    unsafe { pin_cheat() };
    let waiting = *REQUEST.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(q) = waiting.filter(|q| !q.done) {
        // SAFETY: as above.
        if let Some((status, ret, pin_id)) = unsafe { run(thread, &q) } {
            if let Some(r) = REQUEST.lock().unwrap_or_else(|e| e.into_inner()).as_mut().filter(|r| r.seq == q.seq) {
                r.done = true;
                r.status = status;
                r.ret = ret;
                r.pin_id = pin_id;
            }
        }
    }
    let pending = REQUEST.lock().unwrap_or_else(|e| e.into_inner()).is_some_and(|r| !r.done);
    WORK.store(
        pending || !UNPINS.lock().unwrap_or_else(|e| e.into_inner()).is_empty() || CHEAT_PIN_WANTED.load(Ordering::Relaxed),
        Ordering::Relaxed,
    );
}

/// `program` as linked into the script thread (its root program or one of its imports).
fn find_program(thread: usize, program: u32) -> Option<usize> {
    let root = read::<usize>(thread + THREAD_ROOT);
    if root == 0 {
        return None;
    }
    if read::<u32>(root + PROGRAM_NAME) == program {
        return Some(root);
    }
    let count = read::<u32>(root + PROGRAM_IMPORT_COUNT);
    let imports = read::<usize>(root + PROGRAM_IMPORTS);
    if imports == 0 || count > 4096 {
        return None;
    }
    (0..count as usize).map(|i| imports + 24 * i).find_map(|e| {
        let p = read::<usize>(e);
        (p != 0 && read::<u32>(e + 8) == program && read::<u32>(p + PROGRAM_NAME) == program).then_some(p)
    })
}

#[repr(C)]
struct FnRef {
    offset: u32,
    pad: u32,
    program: usize,
}

#[repr(C, align(64))]
struct HeapSave([u32; 16]);

/// Runs `q` on `thread`; `None` leaves it waiting (this thread does not link the program).
unsafe fn run(thread: usize, q: &Request) -> Option<(i32, [u64; 4], u64)> {
    let base = BASE.load(Ordering::Relaxed);
    if q.offset == BECOME {
        // SAFETY: on the owner thread at an outermost return, where chiev-vi's core runs it too.
        return Some(unsafe { become_person(base, &q.args) });
    }
    if q.offset == CASH {
        // With the cheat object known: here, at the owner thread's anchor. Otherwise at the menu-tab call's return
        // (after_script_call) on whichever thread runs it.
        // SAFETY: on the owner thread at an outermost return, the thread idle (service's caller).
        return unsafe { cash_at_anchor(base, thread) };
    }
    let Some(program) = find_program(thread, q.program) else {
        NO_PROGRAM_N.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    let n = LOGGED.fetch_add(1, Ordering::Relaxed);
    let code = read::<usize>(program + PROGRAM_CODE);
    let size = read::<u32>(program + PROGRAM_CODE_SIZE);
    if code == 0 || size != NATIVE_CODE_SIZE {
        tracing::warn!(code = format_args!("{code:#x}"), size = format_args!("{size:#x}"), "shvi: script call refused: program 0x48391B87 is not as this build has it");
        return Some((UNSUPPORTED, [0; 4], 0));
    }
    let look = q.offset == LOOK_FINALIZE || q.offset == LOOK_APPLY || q.offset == LOOK_OUTFIT || q.offset == GIVE_WEAPON;
    if q.offset == PED || q.offset == VEHICLE || look {
        // SAFETY: inside the program's code (PED + 35 < its size).
        let donor = unsafe { std::slice::from_raw_parts((code + PED as usize) as *const u8, PED_WRAPPER.len()) };
        if donor != PED_WRAPPER {
            tracing::warn!(bytes = ?donor, "shvi: script call refused: the ped wrapper's bytes differ");
            return Some((UNSUPPORTED, [0; 4], 0));
        }
    }
    let offset = if q.offset == VEHICLE || look {
        if q.offset != VEHICLE && !task_type_ok(program, LOOK_TASK_TYPE) {
            tracing::warn!("shvi: look wrapper not run: the program's task type 0xF80 is not as expected");
            return Some((UNSUPPORTED, [0; 4], 0));
        }
        match vehicle_offset(program, code) {
            Some(o) => {
                o + match q.offset {
                    LOOK_FINALIZE => 35,
                    LOOK_APPLY => 70,
                    LOOK_OUTFIT => 105,
                    GIVE_WEAPON => 140,
                    _ => 0,
                }
            }
            None => return Some((UNSUPPORTED, [0; 4], 0)),
        }
    } else {
        q.offset
    };
    let state = read::<u8>(thread + THREAD_STATE);
    let top = read::<usize>(thread + THREAD_TOP);
    let frame = read::<usize>(thread + THREAD_FRAME);
    let f = FnRef { offset, pad: 0, program };
    let mut ret = [0u64; 4];
    let mut saved = HeapSave([0; 16]);
    // SAFETY: the title's functions (bytes checked at install), called as the engine calls them; the
    // thread idle and owned by this OS thread's current script scope.
    unsafe {
        let enter: extern "system" fn(*mut u32, u32) -> *mut u32 = std::mem::transmute(base + HEAP_ENTER);
        let leave: extern "system" fn(*mut u32) -> i64 = std::mem::transmute(base + HEAP_LEAVE);
        let call: extern "system" fn(usize, *const FnRef, u32, *const u64, *mut u64, u32) -> i64 =
            std::mem::transmute(base + SCRIPT_CALL);
        enter(saved.0.as_mut_ptr(), HEAP);
        ((thread + THREAD_STATE) as *mut u8).write(1);
        call(thread, &f, q.argc, q.args.as_ptr(), ret.as_mut_ptr(), q.retc);
        leave(saved.0.as_mut_ptr());
    }
    let after = read::<u8>(thread + THREAD_STATE);
    let (top2, frame2) = (read::<usize>(thread + THREAD_TOP), read::<usize>(thread + THREAD_FRAME));
    // SAFETY: the thread's own fields, put back as the game's call left them.
    unsafe {
        if top2 != top || frame2 != frame {
            tracing::warn!(top, top2, frame, frame2, "shvi: a script call left the thread's stack moved: put back");
            ((thread + THREAD_TOP) as *mut usize).write(top);
            ((thread + THREAD_FRAME) as *mut usize).write(frame);
        }
        ((thread + THREAD_STATE) as *mut u8).write(state);
    }
    if after != 2 {
        tracing::warn!(after, "shvi: a script call did not return");
        return Some((FAILED, [0; 4], 0));
    }
    let task = ret[0] as usize;
    let pin_id = if q.pin && task > 0x10000 {
        // SAFETY: on the owner thread, outside any script function; a live task just returned.
        unsafe { pin_now(task) }
    } else {
        0
    };
    if n < 24 {
        let (status, made) =
            if task > 0x10000 { (read::<u8>(task + 0x12), [read::<u64>(task + 0x28), read::<u64>(task + 0x30)]) } else { (0, [0, 0]) };
        tracing::info!(
            offset = format_args!("{:#x}", q.offset),
            run_at = format_args!("{offset:#x}"),
            thread = format_args!("{thread:#x}"),
            state,
            task = format_args!("{task:#x}"),
            status,
            made = format_args!("{:x}:{:x}", made[0], made[1]),
            pin_id,
            "shvi: script call ran (program 0x48391B87, heap 2)"
        );
    }
    Some((OK, ret, pin_id))
}

/// chiev-vi's player switch (gta6_profile.cpp `SehBecome`, build 1794606036): the person's reference
/// resolved to a ped by the engine's own resolver, then as the game's own switch does it (0x104BFC1,
/// 0x56FACA0): the old player's flag cleared, the person's set, the person stored as the player. The
/// person is controlled from then on; the old character stays where it was, with the game's AI.
unsafe fn become_person(base: usize, args: &[u64; 16]) -> (i32, [u64; 4], u64) {
    // SAFETY: inside the mapped image (the RVAs are this build's, checked byte for byte here).
    let bytes = |rva: usize, n: usize| unsafe { std::slice::from_raw_parts((base + rva) as *const u8, n) };
    let resolve = bytes(RESOLVE_PED, 35);
    if resolve[..6] != RESOLVE_PED_HEAD
        || resolve[10..14] != RESOLVE_PED_MID
        || resolve[15..35] != RESOLVE_PED_TAIL
        || bytes(SET_PLAYER_FLAG, SET_PLAYER_FLAG_HEAD.len()) != SET_PLAYER_FLAG_HEAD
        || bytes(SET_PLAYER_PED, SET_PLAYER_PED_HEAD.len()) != SET_PLAYER_PED_HEAD
    {
        tracing::warn!("shvi: player switch refused: the engine's switch functions differ on this build");
        return (UNSUPPORTED, [0; 4], 0);
    }
    if args[0] == 0 {
        return (OK, [0; 4], 0);
    }
    let reference = [args[0], args[1]];
    // SAFETY: this build's functions (bytes checked above), called as the engine calls them, on the
    // game's script thread between script calls.
    unsafe {
        let resolve: extern "system" fn(*const u64) -> usize = std::mem::transmute(base + RESOLVE_PED);
        let npc = resolve(reference.as_ptr());
        if npc == 0 {
            tracing::info!(reference = format_args!("{:x}:{:x}", args[0], args[1]), "shvi: player switch: the reference is no person");
            return (OK, [0; 4], 0);
        }
        let slot = (base + PLAYER_PED) as *mut usize;
        let before = slot.read();
        if before == npc {
            return (OK, [2, 0, 0, 0], 0);
        }
        let set_flag: extern "system" fn(usize, bool) = std::mem::transmute(base + SET_PLAYER_FLAG);
        let set_player: extern "system" fn(usize) = std::mem::transmute(base + SET_PLAYER_PED);
        if before != 0 {
            set_flag(before, false);
        }
        set_flag(npc, true);
        set_player(npc);
        let after = slot.read();
        tracing::info!(
            before = format_args!("{before:#x}"),
            after = format_args!("{after:#x}"),
            person = format_args!("{npc:#x}"),
            "shvi: player switch (chiev-vi's) ran"
        );
        (OK, [u64::from(after == npc), 0, 0, 0], 0)
    }
}

/// `[at, at + n)` lies in committed memory that can be read.
fn readable(at: usize, n: usize) -> bool {
    // SAFETY: plain query of a zeroed structure.
    let mut m: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { VirtualQuery(at as _, &mut m, std::mem::size_of_val(&m)) } == 0 || m.State != MEM_COMMIT {
        return false;
    }
    const READ: u32 = 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80; // READONLY, READWRITE, WRITECOPY, EXECUTE_READ(+WRITE/COPY)
    m.Protect & READ != 0 && m.Protect & 0x100 == 0 && at + n <= m.BaseAddress as usize + m.RegionSize
}

/// [`CASH`]: `func_040FF1(cheat, 1)` on `thread`, right after the engine's own call of the menu-tab handler on it
/// returned (on the OS thread that ran it), with the program and the cheat object that call was given. Everything is
/// checked first; nothing is called if a check fails.
unsafe fn cash(base: usize, thread: usize, program: usize, cheat: u64) -> (i32, [u64; 4], u64) {
    let code = read::<usize>(program + PROGRAM_CODE);
    let size = read::<u32>(program + PROGRAM_CODE_SIZE);
    // SAFETY: inside the program's code (both offsets + 16 < its size, checked first).
    let head = |at: u32| unsafe { std::slice::from_raw_parts((code + at as usize) as *const u8, 16) };
    if code == 0
        || size != CHEAT_CODE_SIZE
        || head(CHEAT_TABS) != CHEAT_TABS_HEAD
        || head(CHEAT_TABS_ON) != CHEAT_TABS_ON_HEAD
        || head(PLAYERCASH) != PLAYERCASH_HEAD
    {
        tracing::warn!(code = format_args!("{code:#x}"), size = format_args!("{size:#x}"), "shvi: cash refused: program 0xC3607FD5 is not as this build has it");
        return (UNSUPPORTED, [0; 4], 0);
    }
    let object = cheat as usize;
    if !readable(object, CHEAT_TABS_ON_RIGHT + 8) {
        tracing::warn!(cheat = format_args!("{cheat:#x}"), "shvi: cash refused: the menu-tab handler's first argument is not a readable object");
        return (UNSUPPORTED, [0; 4], 0);
    }
    let flags = read::<u32>(object + CHEAT_FLAGS);
    let owner = read::<u64>(object + CHEAT_OWNER);
    // The cheat object as the two handlers use it: its menu-tab actions at +0x8/+0x10 (cheat entry off) or
    // +0x200/+0x208 (on), flags in the low bits of +0x260 (the cheat script uses bits 0 to 8 only).
    let (tab_left, tab_right) = (read::<u64>(object + 0x8), read::<u64>(object + 0x10));
    let (on_left, on_right) = (read::<u64>(object + CHEAT_TABS_ON_LEFT), read::<u64>(object + CHEAT_TABS_ON_RIGHT));
    let tabs = (tab_left != 0 && tab_right != 0) || (on_left != 0 && on_right != 0);
    if !tabs || flags >= 0x1000 || (owner != 0 && !readable(owner as usize, 8)) {
        tracing::warn!(
            cheat = format_args!("{cheat:#x}"),
            flags = format_args!("{flags:#x}"),
            tabs = format_args!("{tab_left:x}:{tab_right:x} {on_left:x}:{on_right:x}"),
            owner = format_args!("{owner:#x}"),
            "shvi: cash refused: the menu-tab handler's first argument does not look like the cheat object"
        );
        return (UNSUPPORTED, [0; 4], 0);
    }
    if owner == 0 {
        // func_040FF1 would add nothing without it.
        tracing::info!(cheat = format_args!("{cheat:#x}"), flags = format_args!("{flags:#x}"), "shvi: cash not given: the cheat object has no owner yet");
        return (OK, [0; 4], 0);
    }
    let state = read::<u8>(thread + THREAD_STATE);
    let top = read::<usize>(thread + THREAD_TOP);
    let frame = read::<usize>(thread + THREAD_FRAME);
    let f = FnRef { offset: PLAYERCASH, pad: 0, program };
    let args = [cheat, 1u64];
    let mut ret = [0u64; 4];
    let mut saved = HeapSave([0; 16]);
    // SAFETY: the title's functions (bytes checked at install), called as `run` calls them; the thread idle, at the
    // return of the engine's own call into this program on it.
    unsafe {
        let enter: extern "system" fn(*mut u32, u32) -> *mut u32 = std::mem::transmute(base + HEAP_ENTER);
        let leave: extern "system" fn(*mut u32) -> i64 = std::mem::transmute(base + HEAP_LEAVE);
        let call: extern "system" fn(usize, *const FnRef, u32, *const u64, *mut u64, u32) -> i64 =
            std::mem::transmute(base + SCRIPT_CALL);
        enter(saved.0.as_mut_ptr(), HEAP);
        ((thread + THREAD_STATE) as *mut u8).write(1);
        call(thread, &f, 2, args.as_ptr(), ret.as_mut_ptr(), 0);
        leave(saved.0.as_mut_ptr());
    }
    let after = read::<u8>(thread + THREAD_STATE);
    let (top2, frame2) = (read::<usize>(thread + THREAD_TOP), read::<usize>(thread + THREAD_FRAME));
    // SAFETY: the thread's own fields, put back as the game's call left them.
    unsafe {
        if top2 != top || frame2 != frame {
            tracing::warn!(top, top2, frame, frame2, "shvi: the cash call left the thread's stack moved: put back");
            ((thread + THREAD_TOP) as *mut usize).write(top);
            ((thread + THREAD_FRAME) as *mut usize).write(frame);
        }
        ((thread + THREAD_STATE) as *mut u8).write(state);
    }
    tracing::info!(
        thread = format_args!("{thread:#x}"),
        cheat = format_args!("{cheat:#x}"),
        flags = format_args!("{flags:#x}"),
        owner = format_args!("{owner:#x}"),
        returned = after == 2,
        "shvi: cash: the game's playercash body ran (func_040FF1 of 0xC3607FD5, heap 2)"
    );
    if after != 2 {
        return (FAILED, [0; 4], 0);
    }
    (OK, [1, 0, 0, 0], 0)
}

// ---------------------------------------------------------------------------------------------
// The vehicle wrapper

fn encode(bytes: &mut [u8; 35], at: usize, value: u32) {
    for i in 0..4 {
        bytes[at + 2 + i] = ((value >> (8 * i)) as u8).wrapping_mul(OPERAND_MUL) ^ OPERAND_KEY[i];
    }
}

/// The ped wrapper with its task type and native changed.
fn reaimed(task_type: u32, native: u32) -> [u8; 35] {
    let mut b = PED_WRAPPER;
    encode(&mut b, 19, task_type);
    encode(&mut b, 25, native);
    b
}

/// The ped wrapper with its task type and native changed to the vehicle's.
fn vehicle_wrapper() -> [u8; 35] {
    reaimed(VEHICLE_TASK_TYPE, VEHICLE_NATIVE)
}

/// The built wrappers placed together: vehicle at +0, look finalize at +35, look apply at +70, look outfit at +105.
fn built_wrappers() -> [u8; BUILT] {
    let mut b = [0u8; BUILT];
    b[..35].copy_from_slice(&vehicle_wrapper());
    b[35..70].copy_from_slice(&reaimed(LOOK_TASK_TYPE, LOOK_FINALIZE_NATIVE));
    b[70..105].copy_from_slice(&reaimed(LOOK_TASK_TYPE, LOOK_APPLY_NATIVE));
    b[105..140].copy_from_slice(&reaimed(LOOK_TASK_TYPE, LOOK_OUTFIT_NATIVE));
    b[140..].copy_from_slice(&reaimed(LOOK_TASK_TYPE, GIVE_WEAPON_NATIVE));
    b
}

/// Type `t` of the program is a closed `Task<T>`.
fn task_type_ok(program: usize, t: u32) -> bool {
    let count = read::<u32>(program + PROGRAM_TYPE_COUNT);
    let types = read::<usize>(program + PROGRAM_TYPES);
    if types == 0 || count <= t {
        return false;
    }
    let record = types + t as usize * TYPE_STRIDE;
    let base = read::<usize>(record + 0x20);
    base != 0 && read::<u32>(record + 0x1C) == t && read::<u32>(record + 0x34) == 0x8000_002F && read::<u32>(base + 0x1C) == 0x8000_002E
}

/// Type 0xAFA of the program is the closed `Task<T>` the vehicle wrapper names.
fn vehicle_task_type_ok(program: usize) -> bool {
    task_type_ok(program, VEHICLE_TASK_TYPE)
}

/// The vehicle wrapper's offset from the program's code: in a page of ours within 2 GiB after it
/// (`script_call` takes an offset with bit 31 set for something else, not the VM), else chiev-vi's
/// other place, the zero tail of the program's committed view ([`vehicle_tail`]): larp reserves the
/// whole title window, as VIctory does, so there is no free page.
fn vehicle_offset(program: usize, code: usize) -> Option<u32> {
    static PLACED: Mutex<Option<(usize, u32)>> = Mutex::new(None);
    let mut placed = PLACED.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((c, o)) = *placed
        && c == code
    {
        if o != 0 {
            return Some(o);
        }
        if !vehicle_task_type_ok(program) {
            return None;
        }
        return vehicle_tail(program, code, &built_wrappers());
    }
    if !vehicle_task_type_ok(program) {
        tracing::warn!("shvi: vehicle wrapper not made: the program's task type 0xAFA is not as expected");
        return None;
    }
    let bytes = built_wrappers();
    // Windows on x64: 64 KiB allocation granularity, 4 KiB pages.
    let (gran, page) = (0x1_0000usize, 0x1000usize);
    let reach = 0x8000_0000usize;
    let first = (code + NATIVE_CODE_SIZE as usize + gran - 1) & !(gran - 1);
    let mut at = first;
    let mut seen: Option<(usize, usize, u32)> = None; // the first region looked at: base, size, state
    while at - code + page <= reach {
        // SAFETY: plain query of a zeroed structure.
        let mut m: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        if unsafe { VirtualQuery(at as _, &mut m, std::mem::size_of_val(&m)) } == 0 {
            break;
        }
        seen.get_or_insert((m.BaseAddress as usize, m.RegionSize, m.State));
        if m.State == MEM_FREE {
            // SAFETY: a free range; ours once allocated.
            let stub = unsafe { VirtualAlloc(at as _, page, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) } as usize;
            if stub != 0 {
                if stub < code || stub - code + page > reach {
                    // SAFETY: ours.
                    unsafe { VirtualFree(stub as _, 0, MEM_RELEASE) };
                    break;
                }
                let mut old = 0;
                // SAFETY: our page.
                unsafe {
                    std::ptr::copy_nonoverlapping(bytes.as_ptr(), stub as *mut u8, bytes.len());
                    VirtualProtect(stub as _, page, PAGE_READONLY, &mut old);
                }
                let o = (stub - code) as u32;
                *placed = Some((code, o));
                tracing::info!(offset = format_args!("{o:#x}"), "shvi: vehicle wrapper made in a page of ours");
                return Some(o);
            }
        }
        let next = m.BaseAddress as usize + m.RegionSize;
        if next <= at {
            break;
        }
        at = (next + gran - 1) & !(gran - 1);
    }
    let (rb, rs, st) = seen.unwrap_or_default();
    tracing::warn!(
        code = format_args!("{code:#x}"),
        region = format_args!("{rb:#x}"),
        size = format_args!("{rs:#x}"),
        state = format_args!("{st:#x}"),
        "shvi: no free page within 2 GiB after the program's code; the vehicle wrapper goes in the program's zero tail (chiev-vi's place)"
    );
    // No page looked for again for this program (0 is never a wrapper's offset); the tail is checked on every call.
    *placed = Some((code, 0));
    vehicle_tail(program, code, &bytes)
}

/// chiev-vi's place for the wrapper when no page is free near the code (VIctory, larp): the last 256
/// bytes of the committed read-write region holding the program's end (its code or its import table,
/// whichever ends later), used only while they and the 4 KiB before them are zero or already hold the
/// wrapper. Checked again on every call, never cached; nothing that is not zero is written over.
fn vehicle_tail(program: usize, code: usize, bytes: &[u8; BUILT]) -> Option<u32> {
    static TOLD: AtomicU32 = AtomicU32::new(0);
    let imports = read::<usize>(program + PROGRAM_IMPORTS);
    let count = read::<u32>(program + PROGRAM_IMPORT_COUNT);
    let mut last = code + NATIVE_CODE_SIZE as usize;
    if imports > last && count < 4096 {
        last = last.max(imports + count as usize * 24);
    }
    // SAFETY: plain query of a zeroed structure.
    let mut m: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { VirtualQuery(last as _, &mut m, std::mem::size_of_val(&m)) } == 0
        || m.State != MEM_COMMIT
        || m.Protect != PAGE_READWRITE
    {
        if TOLD.fetch_add(1, Ordering::Relaxed) < 4 {
            tracing::warn!(state = format_args!("{:#x}", m.State), protect = format_args!("{:#x}", m.Protect), "shvi: vehicle wrapper not made: the program's end is not in committed read-write memory");
        }
        return None;
    }
    let end = m.BaseAddress as usize + m.RegionSize;
    let stub = end - 0x100;
    if stub < last + 0x1000 || stub - code >= 0x8000_0000 {
        if TOLD.fetch_add(1, Ordering::Relaxed) < 4 {
            tracing::warn!(last = format_args!("{last:#x}"), end = format_args!("{end:#x}"), "shvi: vehicle wrapper not made: no 4 KiB of tail after the program's end");
        }
        return None;
    }
    // SAFETY: [stub - 0x1000, end) lies in the committed read-write region just queried (stub - 0x1000 >= last).
    let window = unsafe { std::slice::from_raw_parts((stub - 0x1000) as *const u8, 0x1100) };
    let ours = window[0x1000..0x1000 + bytes.len()] == bytes[..];
    if !ours {
        if window.iter().any(|&b| b != 0) {
            if TOLD.fetch_add(1, Ordering::Relaxed) < 4 {
                tracing::warn!(stub = format_args!("{stub:#x}"), "shvi: vehicle wrapper not made: the program's tail is not zero");
            }
            return None;
        }
        // SAFETY: zero bytes at the end of the program's committed view, as chiev-vi uses them.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), stub as *mut u8, bytes.len()) };
        tracing::info!(
            stub = format_args!("{stub:#x}"),
            offset = format_args!("{:#x}", stub - code),
            "shvi: vehicle wrapper made in the program's zero tail"
        );
    }
    Some((stub - code) as u32)
}

// ---------------------------------------------------------------------------------------------
// Pins

/// What the pin helper fills: `{handle, instance id, registration, second handle}`. Kept in place.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct Holder([u32; 4]);
const PINS: usize = 256;
static mut HOLDERS: [Holder; PINS] = [Holder([0; 4]); PINS];
static mut PIN_USED: [bool; PINS] = [false; PINS];

/// A strong handle on `object` for the current script instance; its id (1..=256), 0 if none.
unsafe fn pin_now(object: usize) -> u64 {
    let block = tls_block();
    if block == 0 || read::<usize>(block + TLS_SCRIPT_THREAD) == 0 {
        tracing::warn!("shvi: task not pinned: no script instance on this thread");
        return 0;
    }
    // SAFETY: the holders are touched only here and in unpin_now, both on the owner thread in service.
    let (holders, used) = unsafe { (&mut *std::ptr::addr_of_mut!(HOLDERS), &mut *std::ptr::addr_of_mut!(PIN_USED)) };
    let Some(i) = used.iter().position(|&u| !u) else {
        tracing::warn!("shvi: task not pinned: all {PINS} pins taken");
        return 0;
    };
    let h = &mut holders[i];
    *h = Holder([0; 4]);
    let base = BASE.load(Ordering::Relaxed);
    // SAFETY: the title's helpers (bytes checked at install).
    unsafe {
        let pin: extern "system" fn(*mut u32, u64) -> u8 = std::mem::transmute(base + PIN);
        pin(h.0.as_mut_ptr(), object as u64);
        if h.0[0] == 0 || h.0[0] & 0xF != 2 {
            tracing::warn!(handle = format_args!("{:#x}", h.0[0]), "shvi: task not pinned: no table-2 handle");
            if h.0[0] != 0 {
                let unpin: extern "system" fn(*mut u32) -> i64 = std::mem::transmute(base + UNPIN);
                unpin(h.0.as_mut_ptr());
            }
            return 0;
        }
    }
    used[i] = true;
    i as u64 + 1
}

unsafe fn unpin_now(pin: u64) {
    if pin == 0 || pin > PINS as u64 {
        return;
    }
    let i = pin as usize - 1;
    // SAFETY: as pin_now.
    let (holders, used) = unsafe { (&mut *std::ptr::addr_of_mut!(HOLDERS), &mut *std::ptr::addr_of_mut!(PIN_USED)) };
    if !used[i] {
        return;
    }
    // SAFETY: the title's helper (bytes checked at install), on a holder its pin filled.
    unsafe {
        let unpin: extern "system" fn(*mut u32) -> i64 = std::mem::transmute(BASE.load(Ordering::Relaxed) + UNPIN);
        unpin(holders[i].0.as_mut_ptr());
    }
    used[i] = false;
}

// ---------------------------------------------------------------------------------------------
// What plugins call

/// The calls allowed: `(offset, argc, retc)` in program 0x48391B87.
const ALLOWED: [(u32, u32, u32); 9] = [
    (PED, 13, 1),
    (OBJECT, 10, 1),
    (VEHICLE, 13, 1),
    (BECOME, 2, 1),
    (LOOK_FINALIZE, 13, 1),
    (LOOK_APPLY, 13, 1),
    (LOOK_OUTFIT, 13, 1),
    (GIVE_WEAPON, 13, 1),
    (CASH, 0, 1),
];

/// `script_call(program, offset, args, argc, ret, retc, pin)`: runs a script function of the title's
/// (one of [`ALLOWED`]) on a script thread under heap 2 and waits for it (the calling plugin script
/// yields a tick or more). With `pin` non-null, the returned object (a Task) is pinned and the pin's id
/// put there (0 if it could not be): give it back with [`script_unpin`]. A status ([`OK`]...).
pub unsafe extern "C" fn script_call(
    program: u32,
    offset: u32,
    args: *const u64,
    argc: u32,
    ret: *mut u64,
    retc: u32,
    pin: *mut u64,
) -> i32 {
    if !pin.is_null() {
        // SAFETY: the plugin's cell.
        unsafe { pin.write(0) };
    }
    if !READY.load(Ordering::Acquire) {
        return UNSUPPORTED;
    }
    if !super::in_script() || super::CURRENT.load(Ordering::Relaxed) == usize::MAX {
        return NOT_READY;
    }
    if program != NATIVE_PROGRAM || !ALLOWED.contains(&(offset, argc, retc)) {
        tracing::warn!(program = format_args!("{program:#x}"), offset = format_args!("{offset:#x}"), argc, retc, "shvi: script call refused: not one larp allows");
        return UNSUPPORTED;
    }
    if offset == CASH && !CASH_ON.load(Ordering::Relaxed) {
        tracing::warn!("shvi: cash refused: off (LARP_SHVI_CASH=1 turns it on)");
        return UNSUPPORTED;
    }
    if (args.is_null() && argc > 0) || (ret.is_null() && retc > 0) {
        return INVALID;
    }
    let mut q = Request {
        program,
        offset,
        args: [0; 16],
        argc,
        retc,
        pin: !pin.is_null(),
        done: false,
        status: NOT_READY,
        ret: [0; 4],
        pin_id: 0,
        seq: SEQ.fetch_add(1, Ordering::Relaxed) + 1,
        running: false,
    };
    if argc > 0 {
        // SAFETY: the plugin's argc cells.
        q.args[..argc as usize].copy_from_slice(unsafe { std::slice::from_raw_parts(args, argc as usize) });
    }
    let deadline = super::now_ms() + 3000;
    loop {
        {
            let mut slot = REQUEST.lock().unwrap_or_else(|e| e.into_inner());
            if slot.is_none() {
                *slot = Some(q);
                break;
            }
        }
        if super::now_ms() > deadline {
            return NOT_READY;
        }
        // SAFETY: in a plugin script's fiber (checked above).
        unsafe { super::script_wait(0) };
    }
    // A cash request waits for the engine's menu-tab call (the plugin presses LB+RB), so it has longer.
    let deadline = if offset == CASH {
        CASH_WAITING.store(true, Ordering::Relaxed);
        super::now_ms() + CASH_WAIT_MS
    } else {
        deadline
    };
    WORK.store(true, Ordering::Relaxed);
    loop {
        // SAFETY: as above. On the owner thread the request runs (whole) between two ticks of this fiber, never
        // across one (at_native does not tick while servicing); a cash request may run on another worker meanwhile,
        // and is then marked running until it ends.
        unsafe { super::script_wait(0) };
        let mut slot = REQUEST.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some_and(|r| r.done) {
            CASH_WAITING.store(false, Ordering::Relaxed);
            let r = slot.take().unwrap_or(q);
            // SAFETY: the plugin's retc cells and pin cell.
            unsafe {
                std::ptr::copy_nonoverlapping(r.ret.as_ptr(), ret, retc.min(4) as usize);
                if !pin.is_null() {
                    pin.write(r.pin_id);
                }
            }
            return r.status;
        }
        if super::now_ms() > deadline {
            if slot.is_some_and(|r| r.running) {
                continue; // a script thread runs it now: its answer comes when the call returns
            }
            *slot = None;
            if offset == CASH {
                CASH_WAITING.store(false, Ordering::Relaxed);
                tracing::warn!(
                    seen = CASH_SEEN_N.load(Ordering::Relaxed),
                    other_thread = CASH_OTHER_THREAD_N.load(Ordering::Relaxed),
                    nested = CASH_NOT_IDLE_N.load(Ordering::Relaxed),
                    claimed_elsewhere = CASH_CLAIMED_N.load(Ordering::Relaxed),
                    busy_after = CASH_NOT_IDLE_AFTER_N.load(Ordering::Relaxed),
                    cheat_objects_noted = CHEAT_NOTED_N.load(Ordering::Relaxed),
                    cheat_known = cheat_known(),
                    owner_runs = CASH_OWNER_RUNS_N.load(Ordering::Relaxed),
                    "shvi: cash: no cheat object usable and the cheat program's menu-tab call (LB+RB) was not taken in time (counts since start)"
                );
            }
            tracing::warn!(
                offset = format_args!("{offset:#x}"),
                returns_taken = ARMED_N.load(Ordering::Relaxed),
                not_idle_after = NOT_IDLE_N.load(Ordering::Relaxed),
                thread_without_program = NO_PROGRAM_N.load(Ordering::Relaxed),
                "shvi: script call not taken by a script thread in 3 s (counts since start)"
            );
            return NOT_READY;
        }
    }
}

/// `script_unpin(pin)`: gives back a pin [`script_call`] made (done on a later script call's return).
pub unsafe extern "C" fn script_unpin(pin: u64) -> i32 {
    if !READY.load(Ordering::Acquire) {
        return UNSUPPORTED;
    }
    if pin == 0 || pin > PINS as u64 {
        return INVALID;
    }
    UNPINS.lock().unwrap_or_else(|e| e.into_inner()).push(pin);
    WORK.store(true, Ordering::Relaxed);
    OK
}

/// Hooks `script_call` if every function used has this build's bytes; otherwise leaves script calls off.
///
/// # Safety
/// `base` is the mapped title image of `size` bytes, and no title thread runs yet.
pub unsafe fn install(base: usize, size: usize) {
    let checks: [(&str, usize, &[u8]); 5] = [
        ("script_call", SCRIPT_CALL, &SCRIPT_CALL_HEAD),
        ("heap enter", HEAP_ENTER, &HEAP_ENTER_HEAD),
        ("heap leave", HEAP_LEAVE, &HEAP_LEAVE_HEAD),
        ("pin", PIN, &PIN_HEAD),
        ("unpin", UNPIN, &UNPIN_HEAD),
    ];
    for (name, rva, head) in checks {
        if rva + head.len() > size {
            tracing::warn!(name, "shvi: script calls off: not this title build (image too small)");
            return;
        }
        // SAFETY: inside the mapped image (checked above).
        if unsafe { std::slice::from_raw_parts((base + rva) as *const u8, head.len()) } != head {
            tracing::warn!(name, "shvi: script calls off: not this title build (bytes differ)");
            return;
        }
    }
    BASE.store(base, Ordering::Relaxed);
    let stub = match callhook::after_stub(after_script_call) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "shvi: script calls off: no return stub");
            return;
        }
    };
    STUB.store(stub, Ordering::Relaxed);
    // SAFETY: the caller's promise; hook_entry checks the prologue first.
    if let Err(e) = unsafe { callhook::hook_entry(base + SCRIPT_CALL, &SCRIPT_CALL_HEAD[..SCRIPT_CALL_PROLOGUE], at_script_call) } {
        tracing::warn!(error = %e, "shvi: script calls off: script_call not hooked");
        return;
    }
    READY.store(true, Ordering::Release);
    if std::env::var("LARP_SHVI_CASH").is_ok_and(|v| v == "1") {
        CASH_ON.store(true, Ordering::Relaxed);
        tracing::info!("shvi: cash on (LARP_SHVI_CASH=1): the game's playercash body runs with the cheat object the engine last passed the cheat program (else at its LB/RB menu-tab call)");
    }
    if std::env::var("LARP_SHVI_PROGRAMS").is_ok_and(|v| v == "1") {
        *WATCH_T0.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::time::Instant::now());
        WATCH.store(true, Ordering::Relaxed);
        tracing::info!("shvi: program watch on (LARP_SHVI_PROGRAMS=1): programs logged as they run, later ones saved to LARP_SHVI_DIR/dumps");
    }
    tracing::info!("shvi: script calls on (the title's ped, object and vehicle wrappers, under script heap 2)");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The operand encoding round-trips the ped wrapper's own operands (decoded with the same key).
    #[test]
    fn vehicle_wrapper_reencodes_two_operands() {
        let decode = |b: &[u8; 35], at: usize| -> u32 {
            // inverse of 0x65 mod 256 is 0x6D
            (0..4).map(|i| u32::from((b[at + 2 + i] ^ OPERAND_KEY[i]).wrapping_mul(0x6D)) << (8 * i)).sum()
        };
        let v = vehicle_wrapper();
        assert_eq!(decode(&v, 19), VEHICLE_TASK_TYPE);
        assert_eq!(decode(&v, 25), VEHICLE_NATIVE);
        // The ped wrapper names the ped native and its own task type 0x517 there.
        assert_eq!(decode(&PED_WRAPPER, 25), 0x4BC_8CF0);
        assert_eq!(decode(&PED_WRAPPER, 19), 0x517);
        let changed: Vec<usize> = (0..35).filter(|&i| v[i] != PED_WRAPPER[i]).collect();
        assert!(changed.iter().all(|&i| (21..25).contains(&i) || (27..31).contains(&i)), "{changed:?}");
    }

    /// A cash request is claimed by one thread at a time, given back when its call could not run, and answered only
    /// under its own number.
    #[test]
    fn cash_request_is_claimed_once_and_answered_by_number() {
        let q = Request {
            program: NATIVE_PROGRAM,
            offset: CASH,
            args: [0; 16],
            argc: 0,
            retc: 1,
            pin: false,
            done: false,
            status: NOT_READY,
            ret: [0; 4],
            pin_id: 0,
            seq: 41,
            running: false,
        };
        *REQUEST.lock().unwrap() = Some(q);
        assert_eq!(claim_cash(), 41);
        assert_eq!(claim_cash(), 0, "a second handler call (another worker) does not take it");
        finish_cash(41, None);
        assert!(REQUEST.lock().unwrap().is_some_and(|r| !r.running && !r.done), "given back to wait");
        assert_eq!(claim_cash(), 41);
        finish_cash(40, Some((OK, [1, 0, 0, 0], 0)));
        assert!(REQUEST.lock().unwrap().is_some_and(|r| r.running && !r.done), "an older number does not answer it");
        finish_cash(41, Some((OK, [1, 0, 0, 0], 0)));
        assert!(REQUEST.lock().unwrap().is_some_and(|r| r.done && !r.running && r.ret[0] == 1));
        *REQUEST.lock().unwrap() = None;
        WORK.store(false, Ordering::Relaxed);
    }

    /// The look wrappers follow the vehicle's, each naming Task<Look> and its appearance native.
    #[test]
    fn look_wrappers_follow_the_vehicle_wrapper() {
        let decode = |b: &[u8], at: usize| -> u32 {
            (0..4).map(|i| u32::from((b[at + 2 + i] ^ OPERAND_KEY[i]).wrapping_mul(0x6D)) << (8 * i)).sum()
        };
        let b = built_wrappers();
        assert_eq!(b[..35], vehicle_wrapper());
        assert_eq!((decode(&b[35..], 19), decode(&b[35..], 25)), (0xF80, 0x3E8_40E0));
        assert_eq!((decode(&b[70..], 19), decode(&b[70..], 25)), (0xF80, 0x3E8_29C0));
        assert_eq!((decode(&b[105..], 19), decode(&b[105..], 25)), (0xF80, 0x3E8_F640));
        assert!(ALLOWED.contains(&(LOOK_FINALIZE, 13, 1)) && ALLOWED.contains(&(LOOK_APPLY, 13, 1)));
        assert_eq!((decode(&b[140..], 19), decode(&b[140..], 25)), (0xF80, 0x4A8_7F20));
        assert!(ALLOWED.contains(&(LOOK_OUTFIT, 13, 1)) && ALLOWED.contains(&(GIVE_WEAPON, 13, 1)));
    }
}
