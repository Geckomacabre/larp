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
//! limits as much as keeps the view between ±89° from level (not 90: the
//! limits are worked out from `asin` of the forward row, which cannot say
//! which way the camera faces past straight up or down).
//!
//! The free photo camera (class `0x12fb39d9`, vtable `0x63d96d0`) stops
//! at walls: its update (`0x3222d50`) sweeps from its last good place to
//! the one it wants (`0x4b913e0`, radius `[meta + 0x420]`, 0.15 m) and
//! stays short of a hit. That sweep is made to hit nothing. It also goes
//! no further than 10 m from the player; its metadata (`+0x6f00`) holds
//! 10 at `0x21c`, `0x238` and `0x2cc`, and as it updates those become
//! `FREE_RANGE` (the fields that are 10 are logged once). That alone did not
//! lift it: the place it wants (`+0x3b50`) still stopped exactly 10 m from
//! the point it turns around (`+0x35b0`) while the collision helper
//! measured more asked for (`+0x6d04`). So before its update reads that
//! place, a place the cap pulled in is moved back out to the distance asked
//! (in the 32 m sectors places are kept in, so across sectors too).
//!
//! Its lens: the update turns the focal length (`+0x4970`, mm) into a
//! vertical field of view (`0xfbcf70`: `2 atan(12 / f)`, then kept within
//! 1° and 130°) and checks that range again before using it. Here that one
//! call goes to [`free_fov`] (0.1° to 175°: past 180° there is no picture)
//! and the check is gone. What range the menu gives the focal length is not
//! known yet (`LARP_PHOTO_WATCH=1` logs it).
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

/// How far the view may tilt from level, either way: 89°, just short of
/// straight up or down, where [`pitch_limits`]' `asin` of the forward row
/// stops telling which way the camera faces (and heading is undefined).
const MAX_TILT: f32 = 1.553_343;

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
/// Two more ways the director falls back to the fixed camera or stops:
/// `call 0x7d35d0` (bit 4 of the flags `0x73d260` keeps at `[0xa02cf1c]`,
/// set when the lookup of `0x1c46ad2` in the current level's table gives
/// `0xa6d965b7`; it goes straight into bit 1 of `[director + 0x435]`, the
/// fixed camera) made `xor eax, eax`; and `jne 0x3223e12` after asking the
/// global object `[0x98c14e8]` (its second virtual, a yes/no for a hash)
/// about `0x71b8d27b` (yes: the update stops, the camera choice left as it
/// was) made a no-op. What either hash names is not known.
const FIXED_FLAG_CALL: usize = 0x0322_3a67;
const FIXED_FLAG_CALL_BYTES: [u8; 5] = [0xe8, 0x64, 0xfb, 0x5a, 0xfd];
const NEVER_FIXED: [u8; 5] = [0x31, 0xc0, 0x90, 0x90, 0x90];
const DIRECTOR_STOP: usize = 0x0322_3989;
const DIRECTOR_STOP_BYTES: [u8; 6] = [0x0f, 0x85, 0x83, 0x04, 0x00, 0x00];
/// The metadata's 10 m fields, one of them how far it may go from the
/// player; each is made `FREE_RANGE` where it is still 10.
const FREE_RANGE_FIELDS: [u64; 3] = [0x21c, 0x238, 0x2cc];
const FREE_RANGE_WAS: f32 = 10.0;
/// 50 km: further than the map is wide; places are kept as 32 m sectors
/// (16 bit) and a local offset, good to about 1000 km.
const FREE_RANGE: f32 = 50_000.0;
/// The metadata already seen (logged once).
static FREE_META_SEEN: AtomicUsize = AtomicUsize::new(0);

/// The free camera update's lens: `vmovss xmm0, [rsi + 0x4970]; call
/// 0xfbcf70` (focal length to field of view, kept within [1°, 130°]), then
/// `vucomiss xmm0, 1.0; jb 0x3223659` and `vucomiss 130, xmm0; jb
/// 0x3223659` (the same range again). The call goes to [`free_fov`], the
/// two jumps become no-ops.
const FREE_FOV_CALL_SITE: usize = 0x0322_3153;
const FREE_FOV_CALL: [u8; 5] = [0xe8, 0x18, 0x9e, 0xd9, 0xfd];
const FREE_FOV_BELOW: usize = 0x0322_3160;
const FREE_FOV_BELOW_BYTES: [u8; 6] = [0x0f, 0x82, 0xf3, 0x04, 0x00, 0x00];
const FREE_FOV_ABOVE: usize = 0x0322_3172;
const FREE_FOV_ABOVE_BYTES: [u8; 6] = [0x0f, 0x82, 0xe1, 0x04, 0x00, 0x00];
const NOP6: [u8; 6] = [0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00];
/// The field of view kept within these (degrees): above 0 and short of 180,
/// where the projection has no picture left.
const FOV_MIN: f32 = 0.1;
const FOV_MAX: f32 = 175.0;
/// The lenses' half frame height (mm) and two radians in degrees, as `0xfbcf70`.
const HALF_FRAME_MM: f32 = 12.0;
const TWO_RAD_DEG: f32 = 114.591_56;
/// What `0xfbcf70` gives for no focal length.
const FOV_NO_LENS: f32 = 45.0;

/// The director's update (`call 0x3223910` in `0xbe0780`, `rcx` = the
/// director): hooked only for `LARP_PHOTO_WATCH=1`, to watch its fields.
const DIRECTOR_CALL_SITE: usize = 0x00be_078a;
const DIRECTOR_UPDATE: usize = 0x0322_3910;

/// Limits the director fills in as photo mode starts (seen in game, ten
/// floats from `+0x3d0`): `+0x3d8` / `+0x3dc` the zoom's narrowest and
/// widest field of view (20° and the gameplay view's, 49.55° or 51.12°),
/// `+0x3e0` / `+0x3e4` the pitch (±90°) and `+0x3f4` how far the free
/// camera may go (10 m, 36.58 m: it varies by place). While photo mode is
/// on each is written before every update of the director when it holds a
/// sane value ([`sane`]), whatever that value is.
const DIRECTOR_FOV_MIN: u64 = 0x3d8;
const DIRECTOR_FOV_MAX: u64 = 0x3dc;
const DIRECTOR_RANGE: u64 = 0x3f4;
/// What the zoom may reach (degrees): within [`FOV_MIN`, `FOV_MAX`].
const ZOOM_FOV_MIN: f32 = 0.2;
const ZOOM_FOV_MAX: f32 = 160.0;
/// The free camera's lens (`+0x4950`, its focal length at `+0x20`) keeps
/// the focal length between `+0x30` and `+0x34` (`0x306fd0`); widened to
/// these (mm), which give about 170° and 0.07°.
const LENS_MIN: u64 = 0x4980;
const LENS_MAX: u64 = 0x4984;
const LENS_MIN_MM: f32 = 1.0;
const LENS_MAX_MM: f32 = 10_000.0;
/// The zoom itself (found from test 2: writing the director's `+0x3d8` /
/// `+0x3dc` changed nothing). The script sends a zoom position `t` in 0..1
/// (settings float 4, director `+0x3a0`, 1 as photo mode starts, steps of
/// 0.01 to 0.04 per tick: a share of the range, not a fixed angle).
/// `0x425c8c0` (lens = `rcx`, settings = `rdx`, called once, from
/// `0x425c8b3` in `0x425c880`) makes it a field of view
/// `[[lens+0x48]+0x80] + t * ([lens+0x430] - that)` (20° to the gameplay
/// view's 51.12°), then a focal length `12 / tan(fov / 2)` (at most 9999)
/// into `[lens+0x1c8]`, which the free camera's lens takes. The call goes to
/// [`zoom_lens`], which calls it and then writes [`zoom_focal`]`(t)` there.
const ZOOM_CALL_SITE: usize = 0x0425_c8b3;
const ZOOM_CALL: [u8; 5] = [0xe8, 0x08, 0x00, 0x00, 0x00];
const ZOOM_LENS: usize = 0x0425_c8c0;
const ZOOM_FOCAL_OUT: u64 = 0x1c8;
const ZOOM_WIDE_FIELD: u64 = 0x430;
const ZOOM_META: u64 = 0x48;
const ZOOM_NARROW_FIELD: u64 = 0x80;
/// The settings float that holds `t`.
const ZOOM_T: usize = 4;
/// The view at `t` = 1, where photo mode starts (degrees), and at `t` = 0.
const ZOOM_WIDEST: f32 = ZOOM_FOV_MAX;
const ZOOM_NARROWEST: f32 = ZOOM_FOV_MIN;
static ZOOM_LINES: AtomicUsize = AtomicUsize::new(16);

/// Lines left for logging the title's own values of those limits, logged
/// whenever it set them again (they differ from ours).
static TITLE_LIMIT_LINES: AtomicUsize = AtomicUsize::new(32);

/// The most photos the title keeps (`0x199A58B6202B1C44`'s handler
/// `0x3c0b9e0`: `mov qword [rax], 0x20`); scripts refuse a photo when the
/// count (`_GET_CURRENT_NUMBER_OF_LOCAL_PHOTOS`) is not below it and show
/// it as "count / most". Made 9999: photos go to PNG files here and the
/// title's own store, which the count is of, gets none.
const PHOTO_MAX_SITE: usize = 0x03c0_ba05;
const PHOTO_MAX_BYTES: [u8; 7] = [0x48, 0xc7, 0x00, 0x20, 0x00, 0x00, 0x00];
const PHOTO_MAX_MANY: [u8; 7] = [0x48, 0xc7, 0x00, 0x0f, 0x27, 0x00, 0x00];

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
    if FREE_SWEEP_SITE.max(FREE_UPDATE_CALL_SITE).max(FREE_ALLOWED_OR).max(FREE_FOV_ABOVE) + 6 > size || FREE_VTABLE >= size {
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
    // SAFETY: the caller's promise; each refuses unless its bytes are there.
    match unsafe { callhook::patch_bytes(base + FIXED_FLAG_CALL, &FIXED_FLAG_CALL_BYTES, &NEVER_FIXED) } {
        Ok(()) => tracing::info!("photo mode: the [0xa02cf1c] bit 4 fixed-camera fallback is gone"),
        Err(e) => tracing::warn!(error = %e, "photo mode: the [0xa02cf1c] bit 4 fixed-camera fallback kept"),
    }
    // SAFETY: as above.
    match unsafe { callhook::patch_bytes(base + DIRECTOR_STOP, &DIRECTOR_STOP_BYTES, &NOP6) } {
        Ok(()) => tracing::info!("photo mode: the director no longer stops on 0x71b8d27b"),
        Err(e) => tracing::warn!(error = %e, "photo mode: the director still stops on 0x71b8d27b"),
    }
    // SAFETY: the caller's promise; each refuses unless its bytes are there.
    // The call first: without it the checks would let 0xfbcf70's range through anyway.
    let lens = match unsafe { larp_loader::call_site(base + FREE_FOV_CALL_SITE, &FREE_FOV_CALL, free_fov as *const () as usize) } {
        Ok(()) => unsafe {
            callhook::patch_bytes(base + FREE_FOV_BELOW, &FREE_FOV_BELOW_BYTES, &NOP6)
                .and_then(|()| callhook::patch_bytes(base + FREE_FOV_ABOVE, &FREE_FOV_ABOVE_BYTES, &NOP6))
                .map_err(|e| e.to_string())
        },
        Err(e) => Err(e.to_string()),
    };
    match lens {
        Ok(()) => tracing::info!(min = FOV_MIN, max = FOV_MAX, "photo mode: the free camera's field of view is no longer kept within 1-130°"),
        Err(e) => tracing::warn!(error = %e, "photo mode: the free camera's field of view kept within 1-130°"),
    }
    // SAFETY: the caller's promise; refused unless the call is there.
    match unsafe { larp_loader::call_site(base + ZOOM_CALL_SITE, &ZOOM_CALL, zoom_lens as *const () as usize) } {
        Ok(()) => tracing::info!(
            narrowest = ZOOM_NARROWEST,
            widest = ZOOM_WIDEST,
            "photo mode: the zoom goes from the narrowest to the widest view (degrees), the same ratio per step"
        ),
        Err(e) => tracing::warn!(error = %e, "photo mode: zoom not hooked, kept within the title's 20° to the gameplay view"),
    }
    // SAFETY: the caller's promise; `redirect_call` checks the 5 bytes are that call.
    match unsafe { callhook::redirect_call(base + DIRECTOR_CALL_SITE, base + DIRECTOR_UPDATE, director_updating) } {
        Ok(()) => tracing::info!(
            zoom_min = ZOOM_FOV_MIN,
            zoom_max = ZOOM_FOV_MAX,
            "photo mode: the director's zoom and range limits are written as it updates"
        ),
        Err(e) => tracing::warn!(error = %e, "photo mode: director update not hooked, its zoom and range limits kept"),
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

/// The size of the sectors places are kept in (x and y; z is not).
const SECTOR_M: f32 = 32.0;

/// `local` (x, y, z within the sector) and the sector words (x, y) of a
/// place, given relative to the sector `(rx, ry)`.
pub(crate) fn relative(local: [f32; 3], sector: [i16; 2], to: [i16; 2]) -> [f32; 3] {
    [
        local[0] + f32::from(sector[0].wrapping_sub(to[0])) * SECTOR_M,
        local[1] + f32::from(sector[1].wrapping_sub(to[1])) * SECTOR_M,
        local[2],
    ]
}

/// A place relative to the sector `from` kept as the title keeps it (see
/// `0x3222e97`): whole sectors (towards zero) moved into the sector words.
/// `None` if the sector would not fit.
pub(crate) fn resectored(at: [f32; 3], from: [i16; 2]) -> Option<([f32; 3], [i16; 2])> {
    let sx = (at[0] / SECTOR_M).trunc();
    let sy = (at[1] / SECTOR_M).trunc();
    let nx = i16::try_from(i32::from(from[0]).checked_add(sx as i32)?).ok()?;
    let ny = i16::try_from(i32::from(from[1]).checked_add(sy as i32)?).ok()?;
    Some(([at[0] - sx * SECTOR_M, at[1] - sy * SECTOR_M, at[2]], [nx, ny]))
}

/// The free camera's wanted place, moved out to where it asked to be when
/// the 10 m cap pulled it in.
///
/// # Safety
/// `camera` is the free camera, before its update reads `+0x3b50`.
unsafe fn past_the_cap(camera: u64) {
    // SAFETY: the caller's promise; fields of the camera.
    unsafe {
        let v3 = |off: u64| ((camera + off) as *const [f32; 3]).read();
        let sector = |off: u64| ((camera + off + 12) as *const [i16; 2]).read();
        let pivot_sector = sector(FREE_PIVOT);
        let wanted = relative(v3(FREE_WANTED), sector(FREE_WANTED), pivot_sector);
        let asked = ((camera + FREE_ASKED) as *const f32).read();
        let Some(to) = uncapped(wanted, v3(FREE_PIVOT), v3(FREE_DIR), asked) else {
            return;
        };
        if let Some((local, words)) = resectored(to, pivot_sector) {
            ((camera + FREE_WANTED) as *mut [f32; 3]).write(local);
            ((camera + FREE_WANTED + 12) as *mut [i16; 2]).write(words);
        }
    }
}

/// The free camera's field of view (degrees) for a focal length (mm), as
/// `0xfbcf70` works it out but kept only within `[FOV_MIN, FOV_MAX]`.
pub(crate) fn fov_for(focal: f32) -> f32 {
    if focal.is_nan() || focal.abs() <= 1e-6 {
        return FOV_NO_LENS;
    }
    let fov = (HALF_FRAME_MM / focal).atan() * TWO_RAD_DEG;
    if fov.is_nan() { FOV_NO_LENS } else { fov.clamp(FOV_MIN, FOV_MAX) }
}

/// Stands in for `0xfbcf70` at the free camera's one call (`xmm0` in and out).
unsafe extern "C" fn free_fov(focal: f32) -> f32 {
    fov_for(focal)
}

/// The focal length (mm) for a field of view (degrees), as `0x425c8c0`.
fn focal_for(fov: f32) -> f32 {
    HALF_FRAME_MM / (fov / TWO_RAD_DEG).tan()
}

/// The focal length (mm) for the script's zoom position `t` (0..1, kept
/// within): from [`ZOOM_NARROWEST`] at 0 to [`ZOOM_WIDEST`] at 1, by the same
/// ratio for each step of `t` (8% per 0.01), so every step zooms alike.
pub(crate) fn zoom_focal(t: f32) -> f32 {
    let t = if t.is_nan() { 1.0 } else { t.clamp(0.0, 1.0) };
    let (wide, narrow) = (focal_for(ZOOM_WIDEST), focal_for(ZOOM_NARROWEST));
    wide * (narrow / wide).powf(1.0 - t)
}

/// Stands in for `0x425c8c0` at its one call: calls it, then, while photo
/// mode is on, writes the focal length for the zoom position over its own.
unsafe extern "C" fn zoom_lens(lens: u64, settings: *const f32) {
    type ZoomLens = unsafe extern "C" fn(u64, *const f32);
    let base = BASE.load(Ordering::Acquire);
    // SAFETY: the title's function this call went to, with its arguments.
    unsafe {
        let original: ZoomLens = std::mem::transmute(base + ZOOM_LENS);
        original(lens, settings);
    }
    if !photo_on(base) || !ptr_ok(lens) || !ptr_ok(settings as u64) {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: the lens `0x425c8c0` just wrote to, its settings (eight
        // floats) and its metadata, checked.
        unsafe {
            let t = settings.add(ZOOM_T).read();
            if !t.is_finite() {
                return;
            }
            let focal = zoom_focal(t);
            let out = (lens + ZOOM_FOCAL_OUT) as *mut f32;
            let was = out.read();
            if (was - focal).abs() > 1.0e-3 * focal && ZOOM_LINES.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)).is_ok() {
                let meta = ((lens + ZOOM_META) as *const u64).read();
                let narrow = if ptr_ok(meta) { ((meta + ZOOM_NARROW_FIELD) as *const f32).read() } else { f32::NAN };
                let wide = ((lens + ZOOM_WIDE_FIELD) as *const f32).read();
                tracing::info!(
                    t,
                    title_narrow = narrow,
                    title_wide = wide,
                    title_focal = was,
                    focal,
                    fov = fov_for(focal),
                    "photo mode: zoom (the title's limits and focal length, ours)"
                );
            }
            out.write(focal);
        }
    });
}

/// A field that holds a limit, not garbage: finite, above 0 and below 1e6.
/// Only such fields are overwritten.
pub(crate) fn sane(v: f32) -> bool {
    v.is_finite() && 0.0 < v && v < 1.0e6
}

/// One line for the title's own values, while lines are left.
fn title_limit_line() -> bool {
    TITLE_LIMIT_LINES.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)).is_ok()
}

/// Before the photo camera director's update: while photo mode is on, its
/// zoom limits and its range are written (where sane); its fields watched
/// with `LARP_PHOTO_WATCH=1`.
unsafe extern "C" fn director_updating(regs: *mut Regs) {
    // SAFETY: `callhook`'s saved volatile registers.
    let director = unsafe { (*regs).rcx };
    let base = BASE.load(Ordering::Acquire);
    if base == 0 || !ptr_ok(director) {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: the director being updated; its fields up to `+0x440`,
        // which its update uses, and its metadata (`+0x270`), which it reads.
        unsafe {
            if crate::photowatch::wanted() {
                crate::photowatch::dump_once("director", director, 0x440);
                crate::photowatch::fields("director", director, &[(0x380, 0x440)]);
                let meta = ((director + 0x270) as *const u64).read();
                if ptr_ok(meta) {
                    crate::photowatch::dump_once("director metadata", meta, 0x100);
                }
            }
            if !photo_on(base) {
                return;
            }
            let f = |off: u64| (director + off) as *mut f32;
            let (narrow, wide, range) = (f(DIRECTOR_FOV_MIN).read(), f(DIRECTOR_FOV_MAX).read(), f(DIRECTOR_RANGE).read());
            let ours = [(DIRECTOR_FOV_MIN, narrow, ZOOM_FOV_MIN), (DIRECTOR_FOV_MAX, wide, ZOOM_FOV_MAX), (DIRECTOR_RANGE, range, FREE_RANGE)];
            if ours.iter().any(|&(_, was, to)| sane(was) && was != to) && title_limit_line() {
                tracing::info!(
                    director = format_args!("{director:#x}"),
                    narrow,
                    wide,
                    range,
                    "photo mode: the director's limits as the title set them (zoom field of view, range)"
                );
            }
            for (off, was, to) in ours {
                if sane(was) && was != to {
                    f(off).write(to);
                }
            }
        }
    });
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
            if crate::photowatch::wanted() {
                crate::photowatch::dump_once("free camera metadata", meta, 0x440);
                crate::photowatch::fields(
                    "free camera",
                    camera,
                    &[(0x20, 0x80), (0x4960, 0x4990), (0x5788, 0x5798), (0x59a0, 0x59b0), (0x6d00, 0x6d08), (0x6f08, 0x6f78)],
                );
            }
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
            let lens = |off: u64| (camera + off) as *mut f32;
            let (lo, hi) = (lens(LENS_MIN).read(), lens(LENS_MAX).read());
            if sane(lo) && sane(hi) && (lo, hi) != (LENS_MIN_MM, LENS_MAX_MM) {
                if title_limit_line() {
                    tracing::info!(min = lo, max = hi, "photo mode: the free camera's focal length limits as the title set them (mm)");
                }
                lens(LENS_MIN).write(LENS_MIN_MM);
                lens(LENS_MAX).write(LENS_MAX_MM);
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
    if TAKE_CALL_SITE.max(SAVE_CALL_SITE).max(SAVE_STATUS_CALL_SITE).max(PHOTO_MAX_SITE) + 7 > size || TAKE >= size {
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
    // SAFETY: the caller's promise; refused unless the bytes are there.
    match unsafe { callhook::patch_bytes(base + PHOTO_MAX_SITE, &PHOTO_MAX_BYTES, &PHOTO_MAX_MANY) } {
        Ok(()) => tracing::info!("photo mode: up to 9999 photos (was 32)"),
        Err(e) => tracing::warn!(error = %e, "photo mode: the 32 photo limit kept"),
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
            tracing::info!("photo mode: look limits widened, a full turn and ±89° (LARP_PHOTO_UNLOCKED=1)");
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
            if crate::photowatch::wanted() {
                crate::photowatch::dump_once("fixed camera", camera + 0xc00, 0x80);
                crate::photowatch::fields("fixed camera", camera, &[(0x20, 0x80), (0xc20, 0xc70)]);
            }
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
    fn sectors_round_trip() {
        use super::{relative, resectored};
        // A place 40 m out in x from a pivot near a sector edge: one sector over.
        let (local, words) = resectored([15.0 + 40.0, -3.0, 2.0], [10, -4]).expect("fits");
        assert_eq!(words, [11, -4]);
        assert!((local[0] - 23.0).abs() < 1e-4 && (local[1] + 3.0).abs() < 1e-6);
        let back = relative(local, words, [10, -4]);
        assert!((back[0] - 55.0).abs() < 1e-4 && (back[1] + 3.0).abs() < 1e-6 && back[2] == 2.0);
        // Negative ways go towards zero as the title's `vroundps .., 3` does.
        assert_eq!(resectored([-70.0, 0.0, 0.0], [0, 0]).expect("fits").1, [-2, 0]);
        assert_eq!(resectored([0.0, 1.0e7, 0.0], [0, 32000]), None);
    }

    #[test]
    fn far_asks_are_kept() {
        use super::{FREE_RANGE, uncapped};
        let pivot = [0.0, 0.0, 0.0];
        let dir = [1.0, 0.0, 0.0];
        let to = uncapped([-10.0, 0.0, 0.0], pivot, dir, 5000.0).expect("capped");
        assert!((to[0] + 5000.0).abs() < 1e-2);
        assert_eq!(uncapped([-10.0, 0.0, 0.0], pivot, dir, FREE_RANGE * 2.0), None);
    }

    #[test]
    fn the_lens_as_the_title_but_wider() {
        use super::{FOV_MAX, FOV_MIN, fov_for};
        // 0xfbcf70: 2 atan(12 / f) in degrees; 24 mm gives 53.13°.
        assert!((fov_for(24.0) - 53.130_1).abs() < 1e-2);
        assert!(fov_for(2000.0) < 1.0, "zoomed past the title's 1°");
        assert!(fov_for(3.0) > 130.0, "wider than the title's 130°");
        assert_eq!(fov_for(1.0e9), FOV_MIN);
        assert!(fov_for(0.01) <= FOV_MAX);
        assert_eq!(fov_for(0.0), 45.0);
        assert_eq!(fov_for(f32::NAN), 45.0);
        assert_eq!(fov_for(-5.0), FOV_MIN);
    }

    #[test]
    fn zoom_spans_the_range_by_equal_steps() {
        use super::{ZOOM_NARROWEST, ZOOM_WIDEST, fov_for, zoom_focal};
        assert!((fov_for(zoom_focal(1.0)) - ZOOM_WIDEST).abs() < 0.01);
        assert!((fov_for(zoom_focal(0.0)) - ZOOM_NARROWEST).abs() < 0.001);
        assert_eq!(zoom_focal(2.0), zoom_focal(1.0));
        assert_eq!(zoom_focal(-1.0), zoom_focal(0.0));
        assert_eq!(zoom_focal(f32::NAN), zoom_focal(1.0));
        let ratio = |t: f32| zoom_focal(t - 0.01) / zoom_focal(t);
        assert!((ratio(0.5) - ratio(0.99)).abs() < 1.0e-3, "each step zooms alike");
        assert!(ratio(0.5) < 1.1, "8% a step");
        assert!(zoom_focal(0.0) < 9999.0, "within the title's 9999 mm");
    }

    #[test]
    fn only_sane_limits_are_written() {
        use super::sane;
        // Seen in game: 20°, 51.12°, a range of 36.58 m, a lens of 6-120 mm.
        for seen in [20.0, 51.123_42, 36.581_673, 6.0, 120.0, 10.0] {
            assert!(sane(seen), "{seen}");
        }
        assert!(!sane(0.0));
        assert!(!sane(-1.0));
        assert!(!sane(f32::NAN));
        assert!(!sane(f32::INFINITY));
        assert!(!sane(1.0e6), "garbage, not a limit");
        assert!(!sane(f32::from_bits(0x7fc0_0000)));
    }

    #[test]
    fn bad_reads_fall_back_to_level() {
        assert_eq!(pitch_limits(f32::NAN, 0.0), (-MAX_TILT, MAX_TILT));
        assert_eq!(pitch_limits(0.0, f32::INFINITY), (-MAX_TILT, MAX_TILT));
    }
}
