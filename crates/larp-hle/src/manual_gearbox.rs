//! Manual gearbox for the player's car (build 1.0.2.1 only), off by default:
//! the start option `manual_gearbox` (the settings menu's Controller section,
//! kept in its own file) or `LARP_MANUAL_GEARBOX=1`. Off, nothing is hooked.
//!
//! Ported from Manual 6 (github.com/jackonick/Manual-6, `src/manual_gearbox`,
//! commit b81bb19, GPL-3.0-or-later; derived from VIctory's call hooks): its
//! `hook.rs` is `larp_loader::callhook` here (the same thunk; `saved_xmm_f32`
//! added there), its `VICTORY_MANUAL*` variables are `LARP_MANUAL*`, the hook
//! is only placed when the option is on and the image is build 1.0.2.1 (its
//! BLAKE3 prefix, then the function's bytes), and the game's word on the
//! player's seat comes from `crate::vehicle::seat` ([`set_in_vehicle`]).
//! `modules::gameinput` passes each poll's pads through [`filter_pad`] once.
//!
//! Controller bindings (the game's default layout; while the player drives a
//! car with gears; on foot every button is the game's as always):
//!
//! | Button | Does |
//! |---|---|
//! | B + X together | switch manual / automatic (starts automatic; `LARP_MANUAL_START=1` starts manual) |
//! | B (tap) | shift up (manual) |
//! | X (tap) | shift down (manual; refused when it would over-rev past 115% of the top) |
//! | B / X (held past 250 ms) | the game's own action (smash window / melee, duck) |
//! | LB (held) | the clutch (manual): no drive to the wheels, the engine revs free |
//! | RT / LT / A | gas / brake and reverse / handbrake, as stock (reverse: stop in 1st, hold LT) |
//!
//! Never L3 + R3 as the switch: that is the game's special ability.
//! `LARP_MANUAL_KEYS=up,down` other shift buttons (A B X Y LB RB LS RS UP DOWN
//! LEFT RIGHT VIEW), `LARP_MANUAL_CLUTCH=<button>` (`off`: none),
//! `LARP_MANUAL_SEAT=0` finds the player's car by its throttle alone (not by
//! `crate::vehicle::seat`), `LARP_MANUAL_HUD=<file>` the gear display's line
//! (Manual 6's `tools/Gear-Overlay.ps1`), `LARP_MANUAL_LOG=1` the gearboxes in
//! the log twice a second, `LARP_MANUAL_DUMP=1` (`LARP_MANUAL_DUMP_DIR`) the
//! player's gearbox and handling data once a car.
//!
//! The game (RVAs from the preferred base 0x140000000, checked against the
//! image of the same build): the gearbox update
//! 0x145199c60 (`41 57 41 56 41 55 41 54`; reached by a `jmp` at 0x145199945
//! from 0x1451998f0, which the drivetrain update 0x145198890 calls at
//! 0x145198b80 with the engine's idle and top speed from its +0x74 / +0x70)
//! ends by clamping the wanted gear `+0xcc` into `[+0xdc, +0xd8]`; the drive
//! state function 0x145199b70 (`mov eax, [rcx+0x50]`, called at 0x145198bd5)
//! gives the wheels the torque by `+0x50`; the rev limiter 0x14519e150 reads
//! the engaged gear `+0xc4`.
//!
//! Manual 6's own notes follow.
//!
//! (Manual 6:) Manual gearbox for GTA VI (Xbox Series build 1.0.2.1) on VIctory-family
//! layers. Drop this folder into your layer's crate, call [`install`] with the title's
//! mapped image base before title code runs, and pass every gamepad reading through
//! [`filter_pad`]. See README.md / AI-INSTALL.md / SPEC.md beside it.
//! License: GPL-3.0-or-later (derived from VIctory's call hooks).
//!
//! (Build 1.0.2.1; RVAs from the preferred base 0x140000000.)
//!
//! The game's gearbox already has a lowest and a highest allowed gear: its
//! update 0x145199c60 (rcx = the gearbox) ends by clamping the gear it wants
//! (`+0xcc`) into `[+0xdc, +0xd8]`, then shifts there with its own clutch,
//! shift time and torque cut, and its rev limiter (0x14519e150) cuts the
//! throttle at the top of a gear. Manual mode holds both limits on the gear
//! the driver picked for the length of that update (restored on its
//! return), so the car shifts only when told, with the game's own shift.
//!
//! Gearbox fields: `+0x08` handling, `+0x28` ratios (f32 per gear, index
//! `+0xe4` reverse (negative), `+0xe8` first, up to `+0xd4 - 1` top),
//! `+0x74`, `+0x78` the speed-to-revs factors, `+0xc4` engaged gear, `+0xcc`
//! wanted gear, `+0xd8` / `+0xdc` highest / lowest allowed gear. The update's
//! arguments (seen in a drive, 2026-12-04): xmm1 the throttle (0 to 1, the
//! pad's RT a little smoothed), xmm2 / xmm3 the engine's idle and top speed
//! (rad/s: 78.54 = 750 rpm, 628.3 = 6000 rpm; the engine's `+0x74`, `+0x70`),
//! the fifth (stack) the engine's speed now (rad/s; the update multiplies it
//! by 60/2pi).
//!
//! Which gearbox is the player's: the one whose throttle follows the pad's
//! RT (a partly pressed trigger, or a released one while AI cars drive on,
//! tells them apart). Only that one is touched; every other vehicle drives
//! as before.
//!
//! Controls (pad, while the player drives): B and X pressed together switch
//! manual on and off (`LARP_MANUAL_START=1` starts on; not L3 + R3: that is the
//! game's special ability); B shifts up, X down (taps; holding either past
//! [`TAP`] gives the game its own action back, in automatic at once). A
//! downshift that would over-rev is refused. `LARP_MANUAL_KEYS=up,down`
//! picks other buttons (names: A B X Y LB RB LS RS UP DOWN LEFT RIGHT VIEW).
//! LB held (manual) is the clutch: the gearbox's drive state (`+0x50`) is 3, no
//! torque to the wheels, from each update's return to the next's entry, where
//! the game's own comes back (`LARP_MANUAL_CLUTCH=<button>`, `off` none).
//! Optional layer hooks: [`set_in_vehicle`] (the game's word on sitting in a
//! vehicle: nothing on foot) and [`set_reading_sink`] (readings for a gauge).
//! `LARP_MANUAL_LOG=1` logs the gearboxes twice a second.
//! `LARP_MANUAL_HUD=<file>`: a line for the gear display (`Gear-Overlay.ps1`)
//! is kept in that file, rewritten when it changes (at most ten times a second):
//! `<driving 0/1> <manual 0/1> <gear: R, N or 1..> <revs share> <rpm> <refused 0/1>`.

use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use larp_loader::callhook::{self, Regs};

const PREFERRED: usize = 0x1_4000_0000;
const UPDATE: usize = 0x0519_9c60;
/// `push r15; push r14; push r13; push r12`.
const UPDATE_PROLOGUE: [u8; 8] = [0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54];

const RATIOS: u64 = 0x28;
const ENGAGED: u64 = 0xc4;
const WANTED: u64 = 0xcc;
const GEARS: u64 = 0xd4;
const HIGHEST: u64 = 0xd8;
const LOWEST: u64 = 0xdc;
const REVERSE: u64 = 0xe4;
const FIRST: u64 = 0xe8;
/// The gearbox's drive state (`0x145199b70`, after the update, gives the wheels the engine's torque by it:
/// 0 all, 1 and 2 all unless the byte at +0x6c is set, 3 none, 4 times the clutch at +0x58, others none).
const DRIVE_STATE: u64 = 0x50;
/// The state the clutch held puts it in: no torque to the wheels.
const DRIVE_NONE: i32 = 3;

/// A press shorter than this is a shift; longer, the game gets the button.
const TAP: Duration = Duration::from_millis(250);
/// A downshift landing above this share of the gear's top revs is refused
/// (a "money shift"); up to it the car lands at or past the top and the
/// game's own limiter and engine braking take it from there (playtest,
/// 2026-12-04: a downshift should bring the revs up to the top).
const OVER_REV: f32 = 1.15;

/// Pad buttons (the GameInput bits `modules::gameinput` uses).
pub mod pad {
    pub const A: u32 = 0x4;
    pub const B: u32 = 0x8;
    pub const X: u32 = 0x10;
    pub const Y: u32 = 0x20;
    pub const UP: u32 = 0x40;
    pub const DOWN: u32 = 0x80;
    pub const LEFT: u32 = 0x100;
    pub const RIGHT: u32 = 0x200;
    pub const LB: u32 = 0x400;
    pub const RB: u32 = 0x800;
    pub const LS: u32 = 0x1000;
    pub const RS: u32 = 0x2000;
    pub const VIEW: u32 = 0x2;

    pub fn named(name: &str) -> Option<u32> {
        Some(match name.trim().to_ascii_uppercase().as_str() {
            "A" => A,
            "B" => B,
            "X" => X,
            "Y" => Y,
            "UP" => UP,
            "DOWN" => DOWN,
            "LEFT" => LEFT,
            "RIGHT" => RIGHT,
            "LB" => LB,
            "RB" => RB,
            "LS" | "L3" => LS,
            "RS" | "R3" => RS,
            "VIEW" => VIEW,
            _ => return None,
        })
    }
}

static BASE: AtomicUsize = AtomicUsize::new(0);
static AFTER: AtomicUsize = AtomicUsize::new(0);
/// Manual mode on (the driver's switch).
static MANUAL: AtomicBool = AtomicBool::new(false);
/// Shifts asked for and not yet applied: + up, - down.
static PENDING: AtomicI32 = AtomicI32::new(0);
/// The pad's triggers as last read (f32 bits): left, right.
static TRIGGERS: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
/// The player's gearbox, and when it was last updated (ms since start).
static PLAYER: AtomicU64 = AtomicU64::new(0);
static PLAYER_SEEN: AtomicU64 = AtomicU64::new(0);
/// The gear manual mode holds (gearbox index), -1 for none yet.
static HELD: AtomicI32 = AtomicI32::new(-1);
/// For the display: the player's engaged gear as a driver counts it (0
/// reverse, 1 first, ...), the revs as a share of the top (f32 bits), rpm,
/// and when a downshift was last refused (ms).
static SHOWN_GEAR: AtomicI32 = AtomicI32::new(-1);
static SHOWN_REVS: AtomicU32 = AtomicU32::new(0);
static SHOWN_RPM: AtomicU32 = AtomicU32::new(0);
static REFUSED_AT: AtomicU64 = AtomicU64::new(0);

static START: LazyLock<Instant> = LazyLock::new(Instant::now);

fn ms() -> u64 {
    START.elapsed().as_millis() as u64
}

fn env_on(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1")
}

static KEYS: LazyLock<(u32, u32)> = LazyLock::new(|| {
    let default = (pad::B, pad::X);
    let Ok(text) = std::env::var("LARP_MANUAL_KEYS") else { return default };
    let mut it = text.split(',').map(pad::named);
    match (it.next().flatten(), it.next().flatten()) {
        (Some(up), Some(down)) if up != down => (up, down),
        _ => {
            tracing::warn!(keys = %text, "LARP_MANUAL_KEYS: want two different buttons as up,down; B,X kept");
            default
        }
    }
});

static LOG: LazyLock<bool> = LazyLock::new(|| env_on("LARP_MANUAL_LOG"));
/// `LARP_MANUAL_DUMP=1`: the player's gearbox and its handling data in the log, once a car (to find more
/// of the car's figures: its power, its brakes).
static DUMP: LazyLock<bool> = LazyLock::new(|| env_on("LARP_MANUAL_DUMP"));

/// Whether `len` bytes at `at` are committed and readable (one region).
fn readable(at: u64, len: u64) -> bool {
    use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_GUARD, PAGE_NOACCESS, VirtualQuery};
    // SAFETY: a query of our own address space into a struct of ours.
    let mut info: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let n = unsafe { VirtualQuery(at as *const _, &mut info, std::mem::size_of::<MEMORY_BASIC_INFORMATION>()) };
    n != 0
        && info.State == MEM_COMMIT
        && info.Protect & (PAGE_NOACCESS | PAGE_GUARD) == 0
        && at + len <= info.BaseAddress as u64 + info.RegionSize as u64
}

/// # Safety
/// `gb` is a live gearbox.
unsafe fn dump(gb: u64, idle: f32, top: f32) {
    let words = |at: u64, len: u64| -> String {
        (0..len / 4)
            .map(|i| {
                // SAFETY: the caller's promise for the gearbox; the handling pointer checked below.
                let bits: u32 = unsafe { rd(at, 4 * i) };
                let v = f32::from_bits(bits);
                if v.is_finite() && v != 0.0 && v.abs() > 1e-6 && v.abs() < 1e7 { format!("{v}") } else { format!("#{bits:x}") }
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    tracing::info!(gearbox = format_args!("{gb:#x}"), idle_rpm = idle * 9.549_297, top_rpm = top * 9.549_297, words = %words(gb, 0x100), "manual gearbox dump: gearbox");
    // SAFETY: as above.
    let handling: u64 = unsafe { rd(gb, 0x08) };
    // `LARP_MANUAL_DUMP_DIR=<folder>`: 64 KB around it in a file (raw bytes, 4 KB pages that are not
    // readable left zero), named by the transmission's address, for offline search.
    if pointer_ok(handling)
        && let Some(dir) = std::env::var_os("LARP_MANUAL_DUMP_DIR")
    {
        let from = (handling & !0xfff).saturating_sub(0x8000);
        let mut bytes = vec![0u8; 0x10000];
        for page in 0..16u64 {
            let at = from + page * 0x1000;
            if readable(at, 0x1000) {
                // SAFETY: committed, readable, a page of our own address space.
                unsafe { std::ptr::copy_nonoverlapping(at as *const u8, bytes.as_mut_ptr().add(page as usize * 0x1000), 0x1000) };
            }
        }
        let path = std::path::Path::new(&dir).join(format!("handling-{handling:x}-from-{from:x}-idle{:.0}-top{:.0}.bin", idle * 9.549_297, top * 9.549_297));
        match std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, &bytes)) {
            Ok(()) => tracing::info!(path = %path.display(), "manual gearbox dump: 64 KB written"),
            Err(e) => tracing::warn!(error = %e, "manual gearbox dump: not written"),
        }
    }
    if pointer_ok(handling) {
        for part in (0..4u64).take_while(|p| readable(handling + p * 0x100, 0x100)) {
            tracing::info!(handling = format_args!("{handling:#x}"), from = format_args!("+{:#x}", part * 0x100), words = %words(handling + part * 0x100, 0x100), "manual gearbox dump: handling");
        }
    }
}

/// The clutch button: held in manual while driving, the drive is out after every gearbox update (the
/// throttle revs the engine, the wheels are free), and the title does not see the button. `LARP_MANUAL_CLUTCH=<button>` (default LB, the game's holster / trunk button in a car;
/// on foot it passes untouched), `off` for none.
static CLUTCH_KEY: LazyLock<u32> = LazyLock::new(|| match std::env::var("LARP_MANUAL_CLUTCH") {
    Ok(v) if matches!(v.trim(), "0" | "off" | "none") => 0,
    Ok(v) => pad::named(&v).unwrap_or_else(|| {
        tracing::warn!(key = %v, "LARP_MANUAL_CLUTCH: not a button name; LB kept");
        pad::LB
    }),
    Err(_) => pad::LB,
});
/// What the gearbox shows of the player's car, for a layer's gauge ([`set_reading_sink`]).
#[derive(Clone, Copy, Debug)]
pub struct Reading {
    /// Engine revs now.
    pub rpm: f32,
    /// The engine's top (its rev limiter), rpm.
    pub top_rpm: f32,
    /// -1 reverse, 0 neutral, 1.. the forward gears.
    pub gear: i32,
    /// The clutch button is held.
    pub clutch: bool,
    /// Manual (else automatic).
    pub manual: bool,
}

static IN_VEHICLE: std::sync::OnceLock<fn() -> Option<bool>> = std::sync::OnceLock::new();
static SINK: std::sync::OnceLock<fn(Reading)> = std::sync::OnceLock::new();

/// Optional, from the layer, once: whether the player sits in a vehicle by the game's own word (for example
/// the natives IS_PED_SITTING_IN_ANY_VEHICLE and not IS_PED_ON_FOOT, see SPEC.md); `None` when it cannot
/// tell. With it the mod never acts on foot (the player's car is otherwise found by its throttle alone, and
/// a parked car beside the player can look like it). Without it, as before.
pub fn set_in_vehicle(f: fn() -> Option<bool>) {
    let _ = IN_VEHICLE.set(f);
}

/// Optional, from the layer, once: called with each update of the player's gearbox while the player sits in
/// a vehicle, for a gauge drawn by the layer (rpm, limiter, gear, clutch).
pub fn set_reading_sink(f: fn(Reading)) {
    let _ = SINK.set(f);
}

fn in_vehicle() -> Option<bool> {
    IN_VEHICLE.get().and_then(|f| f())
}

/// The clutch is held (manual, driving).
static CLUTCH: AtomicBool = AtomicBool::new(false);
/// The player's gearbox and its own drive state, while the clutch held replaced it (put back at the next
/// update's entry, so the gearbox's own logic never sees ours).
static DRIVE_SAVED: Mutex<Option<(u64, i32)>> = Mutex::new(None);

/// Whether the player drives a car with a gearbox right now.
fn driving() -> bool {
    // The layer's word first ([`set_in_vehicle`]): on foot beside a car whose throttle looks like the pad's,
    // nothing.
    in_vehicle() != Some(false)
        && PLAYER.load(Relaxed) != 0
        && ms().saturating_sub(PLAYER_SEEN.load(Relaxed)) < 300
}

/// Pad-side state of the two shift buttons.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Key {
    Up,
    /// Just pressed: held back while it may still become the switch.
    Deciding(Instant),
    /// Manual: held back; a tap shifts, a hold gives the game its button.
    Shift(Instant),
    /// The game has it.
    Passed,
    /// Part of the switch: held back until let go.
    Switch,
}

struct PadSide {
    keys: [Key; 2],
    /// A tap held back in automatic is given to the game until then.
    pulse: [Option<Instant>; 2],
}

static PAD: Mutex<PadSide> = Mutex::new(PadSide { keys: [Key::Up, Key::Up], pulse: [None, None] });

/// Both shift buttons pressed this close together: the switch.
const TOGETHER: Duration = Duration::from_millis(150);
/// How long a held-back tap is given to the game in automatic.
const PULSE: Duration = Duration::from_millis(60);

/// Called with every pad reading before the title sees it: takes the shift
/// taps and the switch out while the player drives, and returns the buttons
/// the title gets.
pub fn filter_pad(buttons: u32, left_trigger: f32, right_trigger: f32, now: Instant) -> u32 {
    read_seat();
    TRIGGERS[0].store(left_trigger.to_bits(), Relaxed);
    TRIGGERS[1].store(right_trigger.to_bits(), Relaxed);
    let mut side = PAD.lock().unwrap_or_else(PoisonError::into_inner);
    let (mut out, shift, toggled) = step(&mut side, buttons, now, driving(), MANUAL.load(Relaxed), *KEYS);
    drop(side);
    // In manual, in a car (by the layer's word when it has one, else the found car): the clutch button is
    // the clutch's alone, held or not, so the game never gets it there (LB, the drive-by weapon, came
    // through whenever the found car was lost for a moment, and in manual the press to put it away did not).
    let in_car = match in_vehicle() {
        Some(inside) => inside,
        None => driving(),
    };
    let ours = *CLUTCH_KEY != 0 && MANUAL.load(Relaxed) && in_car;
    let clutch = ours && buttons & *CLUTCH_KEY != 0;
    if CLUTCH.swap(clutch, Relaxed) != clutch && *LOG {
        tracing::info!(clutch, "manual gearbox: clutch {}", if clutch { "in" } else { "out" });
    }
    if ours {
        out &= !*CLUTCH_KEY;
    }
    if toggled {
        let on = !MANUAL.load(Relaxed);
        MANUAL.store(on, Relaxed);
        HELD.store(-1, Relaxed);
        PENDING.store(0, Relaxed);
        tracing::info!(manual = on, "manual gearbox switched {}", if on { "on" } else { "off" });
    }
    if shift != 0 {
        PENDING.fetch_add(shift, Relaxed);
    }
    out
}

/// One pad reading through the filter: the buttons the title gets, the
/// shift asked for (+n, -n, 0), and whether the switch (both shift buttons
/// together) was pressed. On foot everything passes untouched.
fn step(side: &mut PadSide, buttons: u32, now: Instant, driving: bool, manual: bool, keys: (u32, u32)) -> (u32, i32, bool) {
    let masks = [keys.0, keys.1];
    let mut out = buttons;
    let mut shift = 0;
    let mut toggled = false;
    if !driving {
        for i in 0..2 {
            side.keys[i] = if buttons & masks[i] != 0 { Key::Passed } else { Key::Up };
            side.pulse[i] = None;
        }
        return (out, 0, false);
    }
    // Newly pressed: deciding.
    for i in 0..2 {
        if buttons & masks[i] != 0 && side.keys[i] == Key::Up {
            side.keys[i] = Key::Deciding(now);
        }
    }
    // Both deciding: the switch.
    if let (Key::Deciding(a), Key::Deciding(b)) = (side.keys[0], side.keys[1])
        && (a.max(b) - a.min(b)) <= TOGETHER
    {
        side.keys = [Key::Switch, Key::Switch];
        toggled = true;
    }
    for (i, dir) in [(0, 1), (1, -1)] {
        let down = buttons & masks[i] != 0;
        side.keys[i] = match (down, side.keys[i]) {
            (true, Key::Deciding(t)) if now.duration_since(t) >= TOGETHER => {
                if manual { Key::Shift(t) } else { Key::Passed }
            }
            (true, Key::Shift(t)) if now.duration_since(t) >= TAP => Key::Passed,
            (true, k) => k,
            (false, Key::Deciding(_)) => {
                if manual {
                    shift += dir;
                } else {
                    side.pulse[i] = Some(now + PULSE);
                }
                Key::Up
            }
            (false, Key::Shift(t)) => {
                if now.duration_since(t) < TAP {
                    shift += dir;
                }
                Key::Up
            }
            (false, _) => Key::Up,
        };
        if down && side.keys[i] != Key::Passed {
            out &= !masks[i];
        }
        match side.pulse[i] {
            Some(until) if now < until => out |= masks[i],
            Some(_) => side.pulse[i] = None,
            None => {}
        }
    }
    (out, shift, toggled)
}

/// The player's gearbox: the one whose throttle follows the pad's RT. Each
/// update is evidence: a partly pressed trigger the throttle follows is
/// strong (+3), a full or released one it agrees with weak (+1: parked and
/// stopped cars agree with a released trigger, cars on the gas with a full
/// one), any disagreement costs [`NEEDED`]. The player is kept until its own
/// evidence fails, so a moment where every car looks alike (a red light)
/// changes nothing.
struct Finder {
    candidates: Vec<(u64, u32, u64)>,
    player: u64,
}

const NEEDED: u32 = 20;

static FINDER: Mutex<Finder> = Mutex::new(Finder { candidates: Vec::new(), player: 0 });

impl Finder {
    /// `throttle` the update's, `rt` the pad's right trigger, `cut` whether
    /// the game may be holding the throttle shut itself (a shift under way,
    /// the limiter); whether `gearbox` is the player's.
    fn see(&mut self, gearbox: u64, throttle: f32, rt: f32, cut: bool, now: u64) -> bool {
        self.candidates.retain(|c| now.saturating_sub(c.2) < 2000);
        if !self.candidates.iter().any(|c| c.0 == self.player) {
            self.player = 0;
        }
        let gain = if rt > 0.05 && rt < 0.95 {
            if (throttle - rt).abs() < 0.1 { 3 } else { -1 }
        } else if rt <= 0.05 {
            if throttle < 0.05 { 1 } else if throttle > 0.3 { -1 } else { 0 }
        } else if throttle > 0.9 {
            1
        } else {
            -1
        };
        let at = match self.candidates.iter().position(|c| c.0 == gearbox) {
            Some(at) => at,
            None => {
                self.candidates.push((gearbox, 0, now));
                self.candidates.len() - 1
            }
        };
        // A shut throttle under a pressed trigger is the game's doing while it shifts or limits.
        let gain = if gain < 0 && cut && throttle < 0.05 { 0 } else { gain };
        // The player loses its place slowly (a stray update), a stranger at once.
        let cost = if self.player == gearbox { 4 } else { NEEDED };
        let c = &mut self.candidates[at];
        c.2 = now;
        c.1 = match gain {
            g if g > 0 => (c.1 + g as u32).min(NEEDED * 4),
            g if g < 0 => c.1.saturating_sub(cost),
            _ => c.1,
        };
        let score = c.1;
        if self.player == gearbox && score < NEEDED / 2 {
            self.player = 0;
        }
        if self.player == 0 && score >= NEEDED {
            let best = self.candidates.iter().map(|c| c.1).max().unwrap_or(0);
            if score >= best {
                self.player = gearbox;
            }
        }
        self.player == gearbox
    }
}

/// A gearbox as read at the update's entry.
#[derive(Clone, Copy, Debug)]
struct Box_ {
    engaged: i32,
    wanted: i32,
    gears: i32,
    highest: i32,
    lowest: i32,
    reverse: i32,
    first: i32,
}

impl Box_ {
    /// Whether this looks like a gearbox with a reverse-less forward range to pick in.
    fn sane(&self) -> bool {
        self.gears >= 2
            && self.gears <= 16
            && self.first >= 0
            && self.first < self.gears
            && self.engaged >= 0
            && self.engaged < self.gears
            && self.highest < self.gears
            && self.lowest >= 0
            && self.lowest <= self.highest
    }
    fn top(&self) -> i32 {
        self.gears - 1
    }
}

/// The gear to hold after the pending shifts: `revs(g)` is the share of
/// gear `g`'s top revs at the present speed (None when unknown).
fn decide(b: &Box_, held: i32, mut pending: i32, revs: impl Fn(i32) -> Option<f32>) -> (i32, i32) {
    let mut gear = if held >= b.first && held <= b.top() { held } else { b.engaged.max(b.first) };
    let mut refused = 0;
    while pending > 0 {
        if gear < b.top() {
            gear += 1;
        }
        pending -= 1;
    }
    while pending < 0 {
        if gear > b.first {
            if revs(gear - 1).is_some_and(|r| r > OVER_REV) {
                refused += 1;
            } else {
                gear -= 1;
            }
        }
        pending += 1;
    }
    (gear, refused)
}

/// The limits to write: the held gear inside what the game itself allows;
/// in first, reverse stays reachable (stopping and backing up as stock).
fn limits(b: &Box_, gear: i32) -> (i32, i32) {
    let gear = gear.clamp(b.lowest.max(b.first), b.highest.max(b.first));
    let lowest = if gear == b.first && b.reverse >= 0 && b.reverse < b.first { b.lowest.min(b.reverse) } else { gear };
    (gear, lowest)
}

thread_local! {
    /// Updates under way on this thread: the return address, the gearbox,
    /// and its limits before we wrote them.
    static UNDER_WAY: std::cell::RefCell<Vec<(u64, u64, i32, i32)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// # Safety
/// `at` is a live gearbox (the update's own argument).
unsafe fn rd<T: Copy>(at: u64, off: u64) -> T {
    // SAFETY: the caller's promise.
    unsafe { ((at + off) as *const T).read_unaligned() }
}

/// # Safety
/// As [`rd`], during the update.
unsafe fn wr<T: Copy>(at: u64, off: u64, v: T) {
    // SAFETY: the caller's promise.
    unsafe { ((at + off) as *mut T).write_unaligned(v) }
}

fn pointer_ok(at: u64) -> bool {
    at >= 0x1_0000 && at >> 47 == 0 && at & 7 == 0
}

unsafe extern "C" fn update_entered(regs: *mut Regs) {
    // SAFETY: the thunk's saved registers, during this call.
    let regs = unsafe { &mut *regs };
    let gb = regs.rcx;
    if !pointer_ok(gb) {
        return;
    }
    // The drive state the clutch replaced after the last update: the game's own back first.
    if let Some((saved_gb, state)) = DRIVE_SAVED.lock().ok().and_then(|mut s| s.take_if(|s| s.0 == gb)) {
        // SAFETY: the gearbox the title is about to update.
        unsafe { wr(saved_gb, DRIVE_STATE, state) };
    }
    // SAFETY: the update's float arguments as the thunk saved them; the fifth
    // argument on the caller's stack, above the return address (`ret` is that slot).
    let (throttle, idle, redline, revs_now) = unsafe {
        (
            callhook::saved_xmm_f32(regs, 1),
            callhook::saved_xmm_f32(regs, 2),
            callhook::saved_xmm_f32(regs, 3),
            ((&raw const regs.ret as u64 + 0x28) as *const f32).read_unaligned(),
        )
    };
    // SAFETY: the gearbox the title is about to update.
    let b = unsafe {
        Box_ {
            engaged: rd(gb, ENGAGED),
            wanted: rd(gb, WANTED),
            gears: rd(gb, GEARS),
            highest: rd(gb, HIGHEST),
            lowest: rd(gb, LOWEST),
            reverse: rd(gb, REVERSE),
            first: rd(gb, FIRST),
        }
    };
    let now = ms();
    let triggers = [f32::from_bits(TRIGGERS[0].load(Relaxed)), f32::from_bits(TRIGGERS[1].load(Relaxed))];
    let cut = b.engaged != b.wanted || (redline > 0.0 && revs_now >= 0.95 * redline);
    let player = FINDER.lock().unwrap_or_else(PoisonError::into_inner).see(gb, throttle, triggers[1], cut, now);
    if player {
        if PLAYER.swap(gb, Relaxed) != gb {
            HELD.store(-1, Relaxed);
            PENDING.store(0, Relaxed);
            tracing::info!(gearbox = format_args!("{gb:#x}"), gears = b.gears, first = b.first, "manual gearbox: the player's car found");
            if *DUMP {
                // SAFETY: the gearbox the title is updating; its handling pointer checked before it is read.
                unsafe { dump(gb, idle, redline) };
            }
        }
        PLAYER_SEEN.store(now, Relaxed);
    }
    if *LOG {
        log_line(gb, &b, [throttle, idle, redline, revs_now], triggers, player);
    }
    if player && b.sane() {
        let gear = if b.engaged < b.first { 0 } else { b.engaged - b.first + 1 };
        SHOWN_GEAR.store(gear, Relaxed);
        let share = if redline > 0.0 { (revs_now / redline).clamp(0.0, 1.5) } else { 0.0 };
        SHOWN_REVS.store(share.to_bits(), Relaxed);
        SHOWN_RPM.store((revs_now * 9.549_297).max(0.0) as u32, Relaxed);
        // The layer's gauge ([`set_reading_sink`]): in manual and automatic alike, only while the player sits
        // in a vehicle.
        let shown_gear = if b.reverse >= 0 && b.engaged == b.reverse {
            -1
        } else if b.engaged < b.first {
            0
        } else {
            b.engaged - b.first + 1
        };
        if in_vehicle() != Some(false)
            && let Some(sink) = SINK.get()
        {
            sink(Reading {
                rpm: (revs_now * 9.549_297).max(0.0),
                top_rpm: redline * 9.549_297,
                gear: shown_gear,
                clutch: CLUTCH.load(Relaxed),
                manual: MANUAL.load(Relaxed),
            });
        }
    }
    if !player || PLAYER.load(Relaxed) != gb || !MANUAL.load(Relaxed) || !b.sane() || in_vehicle() == Some(false) {
        return;
    }
    // SAFETY: the ratio table of a sane gearbox has `gears` entries.
    let ratios: Vec<f32> = unsafe {
        let table: u64 = rd(gb, RATIOS);
        if !pointer_ok(table & !7) {
            return;
        }
        (0..b.gears as u64).map(|g| ((table + 4 * g) as *const f32).read_unaligned()).collect()
    };
    // The engine's revs in gear `g` at this road speed, as a share of its top:
    // they scale with the ratio (the wheels turn as fast in either gear).
    let now_ratio = ratios.get(b.engaged as usize).copied().unwrap_or(0.0);
    let revs = |g: i32| {
        let r = ratios.get(g as usize).copied()?;
        let share = revs_now * r / now_ratio / redline;
        (share.is_finite() && r > 0.0).then_some(share)
    };
    // Only when the numbers look like an engine turning in a forward gear.
    let trusted = now_ratio > 0.0 && redline > idle && idle > 0.0 && revs_now >= 0.0 && revs_now <= 1.5 * redline;
    let pending = PENDING.swap(0, Relaxed);
    let (gear, refused) = decide(&b, HELD.load(Relaxed), pending, |g| if trusted { revs(g) } else { None });
    if refused > 0 {
        REFUSED_AT.store(now.max(1), Relaxed);
        tracing::info!(gear, "manual gearbox: downshift refused (over-rev)");
    }
    HELD.store(gear, Relaxed);
    let (highest, lowest) = limits(&b, gear);
    UNDER_WAY.with(|u| u.borrow_mut().push((regs.ret, gb, b.highest, b.lowest)));
    // SAFETY: the player's gearbox during its update; restored on return.
    unsafe {
        wr(gb, HIGHEST, highest);
        wr(gb, LOWEST, lowest);
    }
    regs.ret = AFTER.load(Relaxed) as u64;
}

unsafe extern "C" fn update_returned(_rax: u64, slot: *mut u64) {
    let Some((ret, gb, highest, lowest)) = UNDER_WAY.with(|u| u.borrow_mut().pop()) else {
        // Every taken return was pushed: cannot happen.
        std::process::abort();
    };
    // SAFETY: the stub's slot; the gearbox the update just finished with.
    unsafe {
        *slot = ret;
        wr(gb, HIGHEST, highest);
        wr(gb, LOWEST, lowest);
        // The clutch held: no torque to the wheels for the rest of this step (the drivetrain after the
        // update reads the drive state); the game's own state goes back at the next update's entry.
        if CLUTCH.load(Relaxed) && PLAYER.load(Relaxed) == gb {
            let own: i32 = rd(gb, DRIVE_STATE);
            if (0..=4).contains(&own) {
                if let Ok(mut saved) = DRIVE_SAVED.lock() {
                    *saved = Some((gb, own));
                }
                wr(gb, DRIVE_STATE, DRIVE_NONE);
            }
        }
    }
}

fn log_line(gb: u64, b: &Box_, engine: [f32; 4], triggers: [f32; 2], player: bool) {
    static LAST: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
    let now = ms();
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    last.retain(|l| now.saturating_sub(l.1) < 5000);
    if let Some(l) = last.iter_mut().find(|l| l.0 == gb) {
        if now.saturating_sub(l.1) < 500 {
            return;
        }
        l.1 = now;
    } else if last.len() < 12 {
        last.push((gb, now));
    } else {
        return;
    }
    tracing::info!(
        gearbox = format_args!("{gb:#x}"),
        engaged = b.engaged,
        wanted = b.wanted,
        gears = b.gears,
        highest = b.highest,
        lowest = b.lowest,
        reverse = b.reverse,
        first = b.first,
        throttle = engine[0],
        rpm = engine[3] * 9.549_297,
        idle_rpm = engine[1] * 9.549_297,
        top_rpm = engine[2] * 9.549_297,
        lt = triggers[0],
        rt = triggers[1],
        player,
        manual = MANUAL.load(Relaxed),
        held = HELD.load(Relaxed),
        "manual gearbox: seen"
    );
}

/// The display's line now.
fn hud_line() -> String {
    let gear = match SHOWN_GEAR.load(Relaxed) {
        g if g < 0 => "N".to_owned(),
        0 => "R".to_owned(),
        g => g.to_string(),
    };
    let refused = ms().saturating_sub(REFUSED_AT.load(Relaxed)) < 600 && REFUSED_AT.load(Relaxed) != 0;
    format!(
        "{} {} {} {:.3} {} {} {}",
        u8::from(driving()),
        u8::from(MANUAL.load(Relaxed)),
        gear,
        f32::from_bits(SHOWN_REVS.load(Relaxed)),
        SHOWN_RPM.load(Relaxed),
        u8::from(refused),
        u8::from(CLUTCH.load(Relaxed))
    )
}

/// Keeps `LARP_MANUAL_HUD`'s file up to date (a thread of ours: no file
/// work in the title's update).
fn hud_thread(path: std::path::PathBuf) {
    let _ = std::thread::Builder::new().name("larp-manual-hud".into()).spawn(move || {
        let mut last = String::new();
        loop {
            std::thread::sleep(Duration::from_millis(100));
            let line = hud_line();
            if line != last {
                let tmp = path.with_extension("tmp");
                if std::fs::write(&tmp, &line).is_ok() {
                    let _ = std::fs::rename(&tmp, &path);
                }
                last = line;
            }
        }
    });
}

/// The first 16 hex digits of build 1.0.2.1's BLAKE3 hash.
const BUILD_1_0_2_1: &str = "b99f876b74d4a77f";

/// Whether the option is on (`LARP_MANUAL_GEARBOX=1`; the settings menu's
/// start option sets the variable before the title starts).
pub fn wanted() -> bool {
    env_on("LARP_MANUAL_GEARBOX")
}

/// The hook is placed (the option on, build 1.0.2.1).
static INSTALLED: AtomicBool = AtomicBool::new(false);

/// Whether the hook is placed: `modules::gameinput` then passes the pads through [`filter_pad`].
pub fn installed() -> bool {
    INSTALLED.load(Relaxed)
}

/// Where the player sits as `crate::vehicle::seat` last said (read on the pad's thread, in
/// [`filter_pad`]): 0 cannot tell, 1 not in a vehicle, 2 in one.
static SEATED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static SEAT_READ: AtomicBool = AtomicBool::new(false);

fn larp_in_vehicle() -> Option<bool> {
    match SEATED.load(Relaxed) {
        1 => Some(false),
        2 => Some(true),
        _ => None,
    }
}

/// Reads the player's seat for [`set_in_vehicle`] (once a pad poll, beside keyboard driving's
/// own reading of it).
fn read_seat() {
    if SEAT_READ.load(Relaxed) {
        let seated = if crate::vehicle::seat() == crate::vehicle::Seat::None { 1 } else { 2 };
        SEATED.store(seated, Relaxed);
    }
}

/// Places the gearbox hook when the option is on and the image is build
/// 1.0.2.1 (`blake3_hex`); it then acts on the player's car only, and only in
/// manual mode. Refuses, with a log line, if the function's bytes differ.
///
/// # Safety
/// `base` is the title's mapped image, and no title code runs yet.
pub unsafe fn install(blake3_hex: &str, base: usize) {
    if !wanted() {
        return;
    }
    if !blake3_hex.to_ascii_lowercase().starts_with(BUILD_1_0_2_1) {
        tracing::warn!("manual gearbox: not for this game build, not installed");
        println!("mods           manual gearbox: not for this game build (1.0.2.1 only), off");
        return;
    }
    BASE.store(base, Relaxed);
    MANUAL.store(env_on("LARP_MANUAL_START"), Relaxed);
    let stub = match callhook::after_stub(update_returned) {
        Ok(stub) => stub,
        Err(e) => {
            tracing::warn!(error = %e, "manual gearbox not installed: no stub");
            return;
        }
    };
    AFTER.store(stub, Relaxed);
    // SAFETY: the caller's promise; `hook_entry` checks the prologue.
    match unsafe { callhook::hook_entry(base + UPDATE, &UPDATE_PROLOGUE, update_entered) } {
        Ok(()) => {
            INSTALLED.store(true, Relaxed);
            if std::env::var("LARP_MANUAL_SEAT").map_or(true, |v| v.trim() != "0") {
                // SAFETY: the caller's promise (build checked above).
                unsafe { crate::vehicle::track_seat(blake3_hex, base) };
                SEAT_READ.store(true, Relaxed);
                set_in_vehicle(larp_in_vehicle);
            }
            if let Some(path) = std::env::var_os("LARP_MANUAL_HUD") {
                hud_thread(path.into());
            }
            tracing::info!(
                at = format_args!("{:#x}", PREFERRED + UPDATE),
                manual = MANUAL.load(Relaxed),
                keys = ?*KEYS,
                clutch = *CLUTCH_KEY,
                seat = SEAT_READ.load(Relaxed),
                "manual gearbox hooked (both shift buttons together switch it; LARP_MANUAL_KEYS up,down; clutch LARP_MANUAL_CLUTCH)"
            );
            println!("mods           manual gearbox on: B + X switches manual / automatic, B / X tap shift, LB clutch (LARP_MANUAL_GEARBOX)");
        }
        Err(e) => {
            tracing::warn!(error = %e, "manual gearbox: update title+0x5199c60 not hooked (bytes differ), not installed");
            println!("mods           manual gearbox: the gearbox update's bytes differ, off");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gearbox() -> Box_ {
        // Reverse at 0, first at 1, six forward gears (0..=6).
        Box_ { engaged: 2, wanted: 2, gears: 7, highest: 6, lowest: 0, reverse: 0, first: 1 }
    }

    fn fresh() -> PadSide {
        PadSide { keys: [Key::Up, Key::Up], pulse: [None, None] }
    }

    #[test]
    fn taps_shift_and_holds_pass_through() {
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);
        let mut s = fresh();
        let keys = (pad::B, pad::X);
        // A tap of B while driving in manual: hidden from the title, one shift up.
        assert_eq!(step(&mut s, pad::B | pad::A, ms(0), true, true, keys), (pad::A, 0, false));
        assert_eq!(step(&mut s, pad::A, ms(100), true, true, keys), (pad::A, 1, false));
        // A slower tap (past the switch window, inside the tap time): still a shift, down.
        assert_eq!(step(&mut s, pad::X, ms(200), true, true, keys), (0, 0, false));
        assert_eq!(step(&mut s, pad::X, ms(380), true, true, keys), (0, 0, false));
        assert_eq!(step(&mut s, 0, ms(420), true, true, keys), (0, -1, false));
        // Held past the tap time: the title gets X, no shift.
        assert_eq!(step(&mut s, pad::X, ms(500), true, true, keys), (0, 0, false));
        assert_eq!(step(&mut s, pad::X, ms(700), true, true, keys), (0, 0, false));
        assert_eq!(step(&mut s, pad::X, ms(800), true, true, keys), (pad::X, 0, false));
        assert_eq!(step(&mut s, 0, ms(900), true, true, keys), (0, 0, false));
        // On foot: untouched, at once.
        assert_eq!(step(&mut s, pad::B, ms(1000), false, true, keys), (pad::B, 0, false));
        assert_eq!(step(&mut s, 0, ms(1050), false, true, keys), (0, 0, false));
    }

    #[test]
    fn automatic_gives_the_buttons_back() {
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);
        let mut s = fresh();
        let keys = (pad::B, pad::X);
        // Held: the title gets it after the switch window.
        assert_eq!(step(&mut s, pad::B, ms(0), true, false, keys), (0, 0, false));
        assert_eq!(step(&mut s, pad::B, ms(200), true, false, keys), (pad::B, 0, false));
        assert_eq!(step(&mut s, 0, ms(300), true, false, keys), (0, 0, false));
        // A quick tap: given to the title right after, briefly.
        assert_eq!(step(&mut s, pad::X, ms(400), true, false, keys), (0, 0, false));
        assert_eq!(step(&mut s, 0, ms(450), true, false, keys), (pad::X, 0, false));
        assert_eq!(step(&mut s, 0, ms(480), true, false, keys), (pad::X, 0, false));
        assert_eq!(step(&mut s, 0, ms(520), true, false, keys), (0, 0, false));
    }

    #[test]
    fn both_shift_buttons_together_switch_once_and_are_hidden() {
        let t0 = Instant::now();
        let ms = |n| t0 + Duration::from_millis(n);
        let mut s = fresh();
        let keys = (pad::B, pad::X);
        let both = pad::B | pad::X;
        assert_eq!(step(&mut s, pad::B, ms(0), true, false, keys), (0, 0, false));
        assert_eq!(step(&mut s, both, ms(60), true, false, keys), (0, 0, true));
        assert_eq!(step(&mut s, both, ms(400), true, false, keys), (0, 0, false));
        assert_eq!(step(&mut s, pad::X, ms(450), true, true, keys), (0, 0, false));
        assert_eq!(step(&mut s, 0, ms(500), true, true, keys), (0, 0, false));
        // Too far apart: not the switch (B passes in automatic, X is decided on its own).
        assert_eq!(step(&mut s, pad::B, ms(600), true, false, keys), (0, 0, false));
        assert_eq!(step(&mut s, pad::B, ms(800), true, false, keys), (pad::B, 0, false));
        assert_eq!(step(&mut s, both, ms(900), true, false, keys), (pad::B, 0, false));
        // L3 + R3 are the game's (its special ability): never touched.
        let sticks = pad::LS | pad::RS;
        assert_eq!(step(&mut fresh(), sticks, ms(0), true, false, keys), (sticks, 0, false));
    }

    #[test]
    fn shifts_stay_in_the_forward_range_and_refuse_over_rev() {
        let b = gearbox();
        let free = |_| Some(0.5);
        assert_eq!(decide(&b, -1, 1, free), (3, 0));
        assert_eq!(decide(&b, 6, 2, free), (6, 0));
        assert_eq!(decide(&b, 1, -3, free), (1, 0));
        // Down from 4 to 3 would land at 1.2 of 3rd's top revs: refused.
        assert_eq!(decide(&b, 4, -1, |g| Some(if g == 3 { 1.2 } else { 0.6 })), (4, 1));
        // Unknown revs: allowed.
        assert_eq!(decide(&b, 4, -1, |_| None), (3, 0));
        // In reverse (engaged 0), held unknown: starts from first.
        let mut r = b;
        r.engaged = 0;
        assert_eq!(decide(&r, -1, 0, free), (1, 0));
    }

    #[test]
    fn limits_keep_reverse_in_first_and_respect_the_games_own() {
        let b = gearbox();
        assert_eq!(limits(&b, 3), (3, 3));
        assert_eq!(limits(&b, 1), (1, 0));
        let mut capped = b;
        capped.highest = 2; // a mission caps the car at second
        assert_eq!(limits(&capped, 5), (2, 2));
        let mut no_reverse = b;
        no_reverse.reverse = -1;
        assert_eq!(limits(&no_reverse, 1), (1, 1));
    }

    fn finder() -> Finder {
        Finder { candidates: Vec::new(), player: 0 }
    }

    #[test]
    fn the_player_is_the_car_following_a_partly_pressed_trigger() {
        let mut f = finder();
        let mut player = false;
        for i in 0..NEEDED {
            let t = 0.3 + i as f32 * 0.01;
            // Smoothed: a little behind the trigger (seen 0.953 for 0.941, 0.773 for 0.796).
            player = f.see(0x1000, t - 0.03, t, false, u64::from(i));
            assert!(!f.see(0x2000, 1.0, t, false, u64::from(i)), "an AI car at full throttle");
        }
        assert!(player);
        // The throttle stops following: no longer.
        for i in 0..20 {
            player = f.see(0x1000, 0.9, 0.4, false, 200 + i);
        }
        assert!(!player);
    }

    #[test]
    fn floored_and_released_find_the_player_and_a_red_light_keeps_it() {
        let mut f = finder();
        let (me, parked, ai) = (0x1000, 0x2000, 0x3000);
        let mut t = 0;
        let mut tick = |f: &mut Finder, rt: f32, mine: f32, theirs: f32| {
            t += 1;
            let r = (f.see(me, mine, rt, false, t), f.see(parked, 0.0, rt, false, t), f.see(ai, theirs, rt, false, t));
            r
        };
        // Floored, AI also on the gas: the parked car drops out; nobody is sure yet.
        for _ in 0..10 {
            tick(&mut f, 1.0, 1.0, 1.0);
        }
        // Released, AI keeps going: it drops out too.
        for _ in 0..30 {
            tick(&mut f, 0.0, 0.0, 1.0);
        }
        assert_eq!(tick(&mut f, 0.0, 0.0, 1.0), (true, false, false));
        // A red light: everyone at rest, for a long time. Still the player.
        for _ in 0..200 {
            tick(&mut f, 0.0, 0.0, 0.0);
        }
        assert_eq!(tick(&mut f, 1.0, 1.0, 0.0), (true, false, false));
    }

    #[test]
    fn a_shift_or_the_limiter_shutting_the_throttle_keeps_the_player() {
        let mut f = finder();
        for i in 0..NEEDED {
            f.see(0x1000, 0.5, 0.5, false, u64::from(i));
        }
        // Floored, but the game holds the throttle shut while it shifts: no loss.
        for i in 0..50 {
            assert!(f.see(0x1000, 0.0, 1.0, true, 100 + i));
        }
        // An AI car at full throttle all along never takes over.
        for i in 0..200 {
            assert!(!f.see(0x2000, 1.0, 1.0, false, 200 + i));
            assert!(f.see(0x1000, 1.0, 1.0, false, 200 + i));
        }
    }
}
