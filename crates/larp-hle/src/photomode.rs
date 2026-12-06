//! Photo mode with wider look limits and photos kept on this computer
//! (`LARP_PHOTO_UNLOCKED=1`, off by default; RVAs from the preferred base
//! `0x140000000`, the bytes at each place changed checked first).
//!
//! The title's photo mode camera (class `0x7fcbdb51`, vtable `0x63d95c0`)
//! stays where the gameplay camera was and turns only within limits its
//! update (`0x3220c70`) clamps to: heading `[+0xc30, +0xc34]` (about
//! ±0.12 rad) and pitch `[+0xc40, +0xc44]` (about 0 to 0.09 rad). Two of its
//! parts rewrite those limits every frame (the calls to `0x306e20` for
//! `+0xae0` and `+0xb80`), just before the clamps. The second call is hooked
//! here: once it returns, while photo mode is on (the state at
//! `[0xa02d000]` is 2), the heading limits become a full turn and the pitch
//! limits as much as keeps the view between ±83° from level.
//!
//! The free photo camera (class `0x12fb39d9`, vtable `0x63d96d0`) stops
//! at walls: its update (`0x3222d50`) sweeps from its last good place to
//! the one it wants (`0x4b913e0`, radius `[meta + 0x420]`, 0.15 m) and
//! stays short of a hit. That sweep is made to hit nothing. It also goes
//! no further than 10 m from the player; its metadata (`+0x6f00`) holds
//! 10 at `0x21c`, `0x238` and `0x2cc`, and as it updates those become
//! 1000 m (the fields that are 10 are logged once). That alone did not
//! lift it: the place it wants (`+0x3b50`) still stopped exactly 10 m from
//! the point it turns around (`+0x35b0`) while the collision helper
//! measured more asked for (`+0x6d04`). So before its update reads that
//! place, a place the cap pulled in is moved back out to the distance asked.
//!
//! Undressed, photo mode gave only the fixed camera ("currently
//! unavailable"): the director that builds the photo camera decides each
//! frame whether the free one is allowed, and that answer is made yes.
//!
//! Photos are kept on this computer: the console's photo store is not
//! there, so the title's save of a photo never finished ("couldn't save").
//! When a script starts a photo (`BEGIN_TAKE_HIGH_QUALITY_PHOTO`, its
//! handler's call of `0x3c368f0`), the picture shown two presents later is
//! saved whole as a PNG ([`larp_gpu::capture::photo`]) in `LARP_PHOTO_DIR`, or
//! `larp photos` in the user's Pictures folder. The title's own save
//! (`SAVE_HIGH_QUALITY_PHOTO`) is not started and reports it started, and
//! its status (`GET_STATUS_OF_SAVE_HIGH_QUALITY_PHOTO`) reports done (0).

use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use larp_loader::callhook::{self, Regs};

/// The camera's update: `lea rcx, [rsi + 0xb80]; xor edx, edx; call 0x306e20`.
const LIMITS_CALL_SITE: usize = 0x0322_0cef;
const LIMITS_UPDATE: usize = 0x0030_6e20;
const SITE_HEAD: usize = 0x0322_0ce6;
const SITE_HEAD_BYTES: [u8; 9] = [0x48, 0x8d, 0x8e, 0x80, 0x0b, 0x00, 0x00, 0x31, 0xd2];
/// The clamps that follow: `vmovss xmm3, [rsi + 0xc34]; vmovss xmm2, [rsi + 0xc30]`
/// and `vmovss xmm2, [rsi + 0xc44]; vmovss xmm1, [rsi + 0xc40]`.
const HEADING_CLAMP: usize = 0x0322_0d4a;
const HEADING_CLAMP_BYTES: [u8; 16] =
    [0xc5, 0xfa, 0x10, 0x9e, 0x34, 0x0c, 0, 0, 0xc5, 0xfa, 0x10, 0x96, 0x30, 0x0c, 0, 0];
const PITCH_CLAMP: usize = 0x0322_0d76;
const PITCH_CLAMP_BYTES: [u8; 16] =
    [0xc5, 0xfa, 0x10, 0x96, 0x44, 0x0c, 0, 0, 0xc5, 0xfa, 0x10, 0x8e, 0x40, 0x0c, 0, 0];

/// The part whose update is hooked sits at `camera + 0xb80`.
const PART_OFF: u64 = 0xb80;
/// The camera's forward row, its heading / pitch limits and its pitch.
const FORWARD_Z: u64 = 0x38;
const HEADING_MIN: u64 = 0xc30;
const HEADING_MAX: u64 = 0xc34;
const PITCH_MIN: u64 = 0xc40;
const PITCH_MAX: u64 = 0xc44;
const PITCH: u64 = 0xc64;

/// The pointer to photo mode's state object; its first dword is 2 while on.
const PHOTO_STATE: usize = 0x0a02_d000;
const PHOTO_ON: u32 = 2;

/// How far the view may tilt from level, either way (83°).
const MAX_TILT: f32 = 1.45;

/// `BEGIN_TAKE_HIGH_QUALITY_PHOTO`'s handler (`0x3c05cc0`) calls the take here.
const TAKE_CALL_SITE: usize = 0x03c0_5cde;
const TAKE: usize = 0x03c3_68f0;
/// `SAVE_HIGH_QUALITY_PHOTO`'s handler (`0x3c12140`): `call 0x3c28a10`, its
/// byte result the native's; made `mov al, 1` (started).
const SAVE_CALL_SITE: usize = 0x03c1_215e;
const SAVE_CALL: [u8; 5] = [0xe8, 0xad, 0x68, 0x01, 0x00];
const SAVE_STARTED: [u8; 5] = [0xb0, 0x01, 0x90, 0x90, 0x90];
/// `GET_STATUS_OF_SAVE_HIGH_QUALITY_PHOTO`'s handler (`0x3c0c7c0`):
/// `call 0x3c2dce0`, its dword result the native's (0 done, 1 busy, 2
/// failed); made `xor eax, eax` (done).
const SAVE_STATUS_CALL_SITE: usize = 0x03c0_c7de;
const SAVE_STATUS_CALL: [u8; 5] = [0xe8, 0xfd, 0x14, 0x02, 0x00];
const SAVE_DONE: [u8; 5] = [0x31, 0xc0, 0x90, 0x90, 0x90];

/// The free photo camera: class `0x12fb39d9`, vtable `0x63d96d0`, its
/// metadata at `+0x6f00` (shared with the follow camera it derives from).
const FREE_VTABLE: usize = 0x063d_96d0;
const FREE_META: u64 = 0x6f00;
/// Its update (`0x3222d50`) starts with `lea rdi, [rcx + 0x198]; ...; call
/// 0x51245b0` (`rcx = camera + 0x198`).
const FREE_UPDATE_CALL_SITE: usize = 0x0322_2db2;
const FREE_UPDATE_CALL: usize = 0x0512_45b0;
const FREE_PART_OFF: u64 = 0x198;
/// Its sweep from its last good place to the one it wants (`call
/// 0x4b913e0`, `al` = hit something), made `xor eax, eax` (nothing hit).
const FREE_SWEEP_SITE: usize = 0x0322_3361;
const FREE_SWEEP_CALL: [u8; 5] = [0xe8, 0x7a, 0xe0, 0x96, 0x01];
const NOTHING_HIT: [u8; 5] = [0x31, 0xc0, 0x90, 0x90, 0x90];
/// The photo camera director's update (`0x3223910`, from `0xbe0780`) works
/// out each frame whether the free camera is allowed (`r14b`, 4 or 0; 0 for
/// one undressed) and keeps it in `[director + 0x435]`: bit 2 allowed, bit 1
/// set when not (the fixed camera, metadata `+0x34`, is built instead of the
/// free one, `+0x38`). Here: `test r14b, r14b` (then `sete cl`, "not
/// allowed") made `test esp, esp; nop` (never zero), and `or dl, r14b` made
/// `or dl, 4` (allowed). It runs only while photo mode is on.
const FREE_ALLOWED_TEST: usize = 0x0322_3d87;
const FREE_ALLOWED_TEST_BYTES: [u8; 3] = [0x45, 0x84, 0xf6];
const FREE_ALWAYS_TEST: [u8; 3] = [0x85, 0xe4, 0x90];
const FREE_ALLOWED_OR: usize = 0x0322_3dde;
const FREE_ALLOWED_OR_BYTES: [u8; 3] = [0x44, 0x08, 0xf2];
const FREE_ALWAYS_OR: [u8; 3] = [0x80, 0xca, 0x04];
/// The metadata's 10 m fields, one of them how far it may go from the
/// player; each is made `FREE_RANGE` where it is still 10.
const FREE_RANGE_FIELDS: [u64; 3] = [0x21c, 0x238, 0x2cc];
const FREE_RANGE_WAS: f32 = 10.0;
const FREE_RANGE: f32 = 1000.0;
/// The metadata already seen (logged once).
static FREE_META_SEEN: AtomicUsize = AtomicUsize::new(0);

/// Where photos go.
static PHOTO_FOLDER: OnceLock<PathBuf> = OnceLock::new();

static BASE: AtomicUsize = AtomicUsize::new(0);
static IMAGE_SIZE: AtomicUsize = AtomicUsize::new(0);
static AFTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Limit updates under way on this thread: `(real_ret, camera)`.
    static CALLS: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
}

/// `LARP_PHOTO_UNLOCKED=1`.
pub fn wanted() -> bool {
    std::env::var("LARP_PHOTO_UNLOCKED").is_ok_and(|v| v.trim() == "1")
}

fn ptr_ok(at: u64) -> bool {
    at >= 0x1_0000 && (at >> 47) == 0 && (at & 3) == 0
}

/// The pitch limits that keep the view within `±MAX_TILT` of level, given
/// the camera's forward row height now (`forward_z`) and its pitch now (its
/// view's pitch is the base pitch plus that): `(min, max)`, with
/// `min <= 0 <= max` so the view the camera started with always stays allowed.
pub(crate) fn pitch_limits(forward_z: f32, pitch: f32) -> (f32, f32) {
    let base = if forward_z.is_finite() && pitch.is_finite() {
        forward_z.clamp(-1.0, 1.0).asin() - pitch
    } else {
        0.0
    };
    ((-MAX_TILT - base).min(0.0), (MAX_TILT - base).max(0.0))
}

/// Hooks the camera's limit update and the photo natives when
/// `LARP_PHOTO_UNLOCKED=1`.
///
/// # Safety
/// `base` is the mapped title image of `size` bytes, and no title thread runs yet.
pub unsafe fn install(base: usize, size: usize) {
    if !wanted() {
        return;
    }
    // SAFETY: the caller's promise.
    unsafe {
        install_look(base, size);
        install_free_camera(base, size);
        install_photos(base, size);
    }
}

/// The free camera goes through walls and further from the player.
///
/// # Safety
/// As [`install`].
unsafe fn install_free_camera(base: usize, size: usize) {
    if FREE_SWEEP_SITE.max(FREE_UPDATE_CALL_SITE).max(FREE_ALLOWED_OR) + 5 > size || FREE_VTABLE >= size {
        tracing::warn!("photo mode: not this title build (image too small): free camera kept");
        return;
    }
    IMAGE_SIZE.store(size, Ordering::Relaxed);
    BASE.store(base, Ordering::Release);
    // SAFETY: the caller's promise; refused unless the call is there.
    match unsafe { callhook::patch_bytes(base + FREE_SWEEP_SITE, &FREE_SWEEP_CALL, &NOTHING_HIT) } {
        Ok(()) => tracing::info!("photo mode: the free camera goes through walls"),
        Err(e) => tracing::warn!(error = %e, "photo mode: free camera collision kept"),
    }
    // SAFETY: the caller's promise; each refuses unless its bytes are there.
    // "Allowed" first: alone it changes nothing (the fixed camera is checked
    // first), while "never not allowed" alone would leave no camera at all.
    let always = unsafe {
        callhook::patch_bytes(base + FREE_ALLOWED_OR, &FREE_ALLOWED_OR_BYTES, &FREE_ALWAYS_OR)
            .and_then(|()| callhook::patch_bytes(base + FREE_ALLOWED_TEST, &FREE_ALLOWED_TEST_BYTES, &FREE_ALWAYS_TEST))
    };
    match always {
        Ok(()) => tracing::info!("photo mode: the free camera is always allowed (undressed too)"),
        Err(e) => tracing::warn!(error = %e, "photo mode: the free camera is still refused at times"),
    }
    // SAFETY: the caller's promise; `redirect_call` checks the 5 bytes are that call.
    match unsafe { callhook::redirect_call(base + FREE_UPDATE_CALL_SITE, base + FREE_UPDATE_CALL, free_camera_updating) } {
        Ok(()) => {
            println!("mods           photo mode free camera: no walls, range {FREE_RANGE} m (LARP_PHOTO_UNLOCKED)");
            tracing::info!(range = FREE_RANGE, "photo mode: the free camera's 10 m fields are widened");
        }
        Err(e) => tracing::warn!(error = %e, "photo mode: free camera update not hooked, its range kept"),
    }
}

/// Where the free camera wants to be (`+0x3b50`, xyz then the two sector
/// words), the point it turns around (`+0x35b0`), the direction from there
/// to it reversed (`+0x2f40`) and the distance it asked for (`+0x6d04`, the
/// collision helper's, measured before the cap).
const FREE_WANTED: u64 = 0x3b50;
const FREE_PIVOT: u64 = 0x35b0;
const FREE_DIR: u64 = 0x2f40;
const FREE_ASKED: u64 = 0x6d04;
/// The cap seen in game: the wanted place is never further than this from the pivot.
const FREE_CAP: f32 = 10.0;

/// The wanted place `pivot - dir * asked` when the cap shortened it, else `None`.
pub(crate) fn uncapped(wanted: [f32; 3], pivot: [f32; 3], dir: [f32; 3], asked: f32) -> Option<[f32; 3]> {
    let dist = |a: [f32; 3], b: [f32; 3]| ((a[0] - b[0]).powi(2) + (a[1] - b[1]).powi(2) + (a[2] - b[2]).powi(2)).sqrt();
    let len = dist(dir, [0.0; 3]);
    let now = dist(wanted, pivot);
    let capped = (now - FREE_CAP).abs() < 0.02;
    if !capped || !asked.is_finite() || asked <= now + 0.01 || asked > FREE_RANGE || !(0.9..1.1).contains(&len) {
        return None;
    }
    Some([pivot[0] - dir[0] * asked, pivot[1] - dir[1] * asked, pivot[2] - dir[2] * asked])
}

/// The free camera's wanted place, moved out to where it asked to be when
/// the 10 m cap pulled it in (same sector only).
///
/// # Safety
/// `camera` is the free camera, before its update reads `+0x3b50`.
unsafe fn past_the_cap(camera: u64) {
    // SAFETY: the caller's promise; fields of the camera.
    unsafe {
        let v3 = |off: u64| ((camera + off) as *const [f32; 3]).read();
        let sector = |off: u64| ((camera + off + 12) as *const u32).read();
        if sector(FREE_WANTED) != sector(FREE_PIVOT) {
            return;
        }
        let asked = ((camera + FREE_ASKED) as *const f32).read();
        if let Some(to) = uncapped(v3(FREE_WANTED), v3(FREE_PIVOT), v3(FREE_DIR), asked) {
            ((camera + FREE_WANTED) as *mut [f32; 3]).write(to);
        }
    }
}

/// As the free camera updates: its metadata's 10 m fields become
/// `FREE_RANGE`, and the place it wants goes past the 10 m cap.
unsafe extern "C" fn free_camera_updating(regs: *mut Regs) {
    // SAFETY: `callhook`'s saved volatile registers.
    let regs = unsafe { &*regs };
    let base = BASE.load(Ordering::Acquire);
    let camera = regs.rcx.wrapping_sub(FREE_PART_OFF);
    if base == 0 || !ptr_ok(camera) {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: the camera being updated (`rcx` of the call is a part of
        // it), checked to be the free camera by its vtable, and its metadata.
        unsafe {
            if (camera as *const u64).read() != (base + FREE_VTABLE) as u64 {
                return;
            }
            if crate::photowatch::wanted() {
                crate::photowatch::arm(base, IMAGE_SIZE.load(Ordering::Relaxed), camera);
            }
            let meta = ((camera + FREE_META) as *const u64).read();
            if !ptr_ok(meta) {
                return;
            }
            let f = |off: u64| (meta + off) as *mut f32;
            if FREE_META_SEEN.swap(meta as usize, Ordering::Relaxed) != meta as usize {
                let tens: Vec<String> = (0..0x430u64)
                    .step_by(4)
                    .filter(|&off| f(off).read() == FREE_RANGE_WAS)
                    .map(|off| format!("{off:#x}"))
                    .collect();
                tracing::info!(
                    meta = format_args!("{meta:#x}"),
                    tens = %tens.join(" "),
                    "photo mode: the free camera's metadata (fields that are 10)"
                );
            }
            for off in FREE_RANGE_FIELDS {
                if f(off).read() == FREE_RANGE_WAS {
                    f(off).write(FREE_RANGE);
                }
            }
            past_the_cap(camera);
        }
    });
}

/// Where photos go, the console screenshot's too
/// (`crate::modules::display`): see [`photo_folder`].
pub(crate) fn folder() -> PathBuf {
    PHOTO_FOLDER.get_or_init(photo_folder).clone()
}

/// The folder photos go to: `LARP_PHOTO_DIR`, else `larp photos` in the
/// user's Pictures folder (where Windows has it, OneDrive's included).
fn photo_folder() -> PathBuf {
    if let Some(dir) = std::env::var_os("LARP_PHOTO_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    let pictures = pictures_folder()
        .or_else(|| std::env::var_os("USERPROFILE").map(|home| PathBuf::from(home).join("Pictures")))
        .unwrap_or_else(|| PathBuf::from("."));
    pictures.join("larp photos")
}

/// The user's Pictures folder, as Explorer's shell folders name it.
fn pictures_folder() -> Option<PathBuf> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_SZ, RegGetValueW};
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
    let value = wide("My Pictures");
    let mut buffer = vec![0u16; 1024];
    let mut bytes = (buffer.len() * 2) as u32;
    // SAFETY: terminated strings and a buffer of `bytes` bytes. An
    // expandable value comes back expanded (`RRF_RT_REG_SZ` without
    // `RRF_NOEXPAND`).
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != 0 {
        return None;
    }
    let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    let path = String::from_utf16_lossy(&buffer[..len]);
    (!path.is_empty()).then(|| PathBuf::from(path))
}

/// Photos kept on this computer (see the module).
///
/// # Safety
/// As [`install`].
unsafe fn install_photos(base: usize, size: usize) {
    if TAKE_CALL_SITE.max(SAVE_CALL_SITE).max(SAVE_STATUS_CALL_SITE) + 5 > size || TAKE >= size {
        tracing::warn!("photo mode: not this title build (image too small): photos not kept");
        return;
    }
    let folder = PHOTO_FOLDER.get_or_init(photo_folder);
    // The take first: without it, a save reported done would keep nothing.
    // SAFETY: the caller's promise; `redirect_call` checks the 5 bytes are that call.
    if let Err(e) = unsafe { callhook::redirect_call(base + TAKE_CALL_SITE, base + TAKE, taking_photo) } {
        tracing::warn!(error = %e, "photo mode: photo take not hooked, photos not kept");
        return;
    }
    // SAFETY: the caller's promise; each refuses unless the call is there.
    let patched = unsafe {
        callhook::patch_bytes(base + SAVE_CALL_SITE, &SAVE_CALL, &SAVE_STARTED)
            .and_then(|()| callhook::patch_bytes(base + SAVE_STATUS_CALL_SITE, &SAVE_STATUS_CALL, &SAVE_DONE))
    };
    match patched {
        Ok(()) => {
            println!("mods           photo mode photos saved to {} (LARP_PHOTO_UNLOCKED)", folder.display());
            tracing::info!(folder = %folder.display(), "photo mode: photos are saved here as PNG files");
        }
        // The take stays hooked: photos are still written, the title just says it could not save.
        Err(e) => tracing::warn!(
            error = %e,
            folder = %folder.display(),
            "photo mode: the title's save not replaced; photos are saved here but the title says it could not"
        ),
    }
}

/// Before the title takes a photo: larp takes its own of the picture shown.
unsafe extern "C" fn taking_photo(_regs: *mut Regs) {
    let _ = std::panic::catch_unwind(|| {
        if let Some(folder) = PHOTO_FOLDER.get() {
            larp_gpu::capture::photo(folder.clone());
            tracing::debug!("photo mode: a photo is being taken");
        }
    });
}

/// The camera's look limits widened (see the module).
///
/// # Safety
/// As [`install`].
unsafe fn install_look(base: usize, size: usize) {
    if PITCH_CLAMP + PITCH_CLAMP_BYTES.len() > size {
        tracing::warn!("photo mode: not this title build (image too small): look limits kept");
        return;
    }
    // SAFETY: inside the mapped image (checked above).
    let at = |rva: usize, n: usize| unsafe { std::slice::from_raw_parts((base + rva) as *const u8, n) };
    if at(SITE_HEAD, SITE_HEAD_BYTES.len()) != SITE_HEAD_BYTES
        || at(HEADING_CLAMP, HEADING_CLAMP_BYTES.len()) != HEADING_CLAMP_BYTES
        || at(PITCH_CLAMP, PITCH_CLAMP_BYTES.len()) != PITCH_CLAMP_BYTES
    {
        tracing::warn!("photo mode: not this title build (camera update differs): look limits kept");
        return;
    }
    let stub = match callhook::after_stub(limits_updated) {
        Ok(stub) => stub,
        Err(e) => {
            tracing::warn!(error = %e, "photo mode: look limits kept (after_stub failed)");
            return;
        }
    };
    AFTER.store(stub, Ordering::Relaxed);
    BASE.store(base, Ordering::Release);
    // SAFETY: the caller's promise; `redirect_call` checks the 5 bytes are that call.
    match unsafe { callhook::redirect_call(base + LIMITS_CALL_SITE, base + LIMITS_UPDATE, limits_updating) } {
        Ok(()) => {
            println!("mods           photo mode look limits widened (LARP_PHOTO_UNLOCKED)");
            tracing::info!("photo mode: look limits widened, a full turn and ±83° (LARP_PHOTO_UNLOCKED=1)");
        }
        Err(e) => tracing::warn!(error = %e, "photo mode: limit update not hooked, look limits kept"),
    }
}

/// Photo mode is on.
fn photo_on(base: usize) -> bool {
    // SAFETY: a global of the mapped image; the object it points to is checked.
    unsafe {
        let s = ((base + PHOTO_STATE) as *const u64).read_volatile();
        ptr_ok(s) && (s as *const u32).read_volatile() == PHOTO_ON
    }
}

/// Before the part at `camera + 0xb80` rewrites the limits: while photo mode
/// is on, its return is taken so [`limits_updated`] can widen them.
unsafe extern "C" fn limits_updating(regs: *mut Regs) {
    // SAFETY: `callhook`'s saved volatile registers and stack return slot.
    let regs = unsafe { &mut *regs };
    let base = BASE.load(Ordering::Acquire);
    let camera = regs.rcx.wrapping_sub(PART_OFF);
    if base == 0 || !ptr_ok(camera) || !std::panic::catch_unwind(|| photo_on(base)).unwrap_or(false) {
        return;
    }
    CALLS.with(|c| c.borrow_mut().push((regs.ret, camera)));
    regs.ret = AFTER.load(Ordering::Relaxed) as u64;
}

unsafe extern "C" fn limits_updated(_rax: u64, slot: *mut u64) {
    let Some((ret, camera)) = CALLS.with(|c| c.borrow_mut().pop()) else {
        std::process::abort();
    };
    // SAFETY: the after stub's return-address slot on the stack.
    unsafe { *slot = ret };
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: the photo mode camera being updated (`rsi` of its update),
        // its fields at the offsets its update reads.
        unsafe {
            let f = |off: u64| (camera + off) as *mut f32;
            let (lo, hi) = pitch_limits(f(FORWARD_Z).read(), f(PITCH).read());
            f(HEADING_MIN).write(-std::f32::consts::PI);
            f(HEADING_MAX).write(std::f32::consts::PI);
            f(PITCH_MIN).write(lo);
            f(PITCH_MAX).write(hi);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{MAX_TILT, pitch_limits};

    #[test]
    fn level_camera_tilts_either_way() {
        let (lo, hi) = pitch_limits(0.0, 0.0);
        assert!((lo + MAX_TILT).abs() < 1e-6 && (hi - MAX_TILT).abs() < 1e-6);
    }

    #[test]
    fn limits_follow_the_base_pitch() {
        // Seen in game: forward z 0.178 with pitch 0.09 (base about 0.089 rad up).
        let (lo, hi) = pitch_limits(0.178, 0.09);
        let base = 0.178f32.asin() - 0.09;
        assert!((base + lo + MAX_TILT).abs() < 1e-5, "lowest view {}", base + lo);
        assert!((base + hi - MAX_TILT).abs() < 1e-5, "highest view {}", base + hi);
    }

    #[test]
    fn the_starting_view_stays_allowed() {
        for (z, p) in [(0.99, -0.5), (-0.99, 0.5), (1.0, 0.0), (-1.0, 0.0)] {
            let (lo, hi) = pitch_limits(z, p);
            assert!(lo <= 0.0 && hi >= 0.0, "{z} {p}: {lo} {hi}");
        }
    }

    #[test]
    fn the_cap_lets_go_as_far_as_asked() {
        use super::uncapped;
        // Seen in game: the wanted place 10.00 m out, 10.37 m asked.
        let pivot = [-16.64, -17.33, 6.73];
        let dir = [-0.670, -0.605, -0.430];
        let at = |d: f32| [pivot[0] - dir[0] * d, pivot[1] - dir[1] * d, pivot[2] - dir[2] * d];
        let len = (dir[0] * dir[0] + dir[1] * dir[1] + dir[2] * dir[2]) as f32;
        let wanted = at(10.0 / len.sqrt());
        let to = uncapped(wanted, pivot, dir, 10.37).expect("capped");
        assert!((to[0] - at(10.37)[0]).abs() < 1e-4 && (to[2] - at(10.37)[2]).abs() < 1e-4);
        // Inside the cap, or asked for no more: left alone.
        assert_eq!(uncapped(at(5.0), pivot, dir, 7.0), None);
        assert_eq!(uncapped(wanted, pivot, dir, 9.9), None);
        assert_eq!(uncapped(wanted, pivot, dir, f32::NAN), None);
    }

    #[test]
    fn bad_reads_fall_back_to_level() {
        assert_eq!(pitch_limits(f32::NAN, 0.0), (-MAX_TILT, MAX_TILT));
        assert_eq!(pitch_limits(0.0, f32::INFINITY), (-MAX_TILT, MAX_TILT));
    }
}
