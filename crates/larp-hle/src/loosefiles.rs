//! Loose files and streamed assets from a mods folder, without repacking
//! the title's archives (build 1.0.2.1 only), off by default: the start
//! option `loose_files` (the settings menu, kept in its own file) or
//! `LARP_LOOSE_FILES=1`. Off, nothing is hooked and nothing is scanned.
//!
//! The folder is `LARP_LOOSE_FILES_DIR`, else `mods` in the data folder
//! (`LARP_DATA_DIR`, else `%LOCALAPPDATA%\larp\data`): not the `mods` folder
//! beside larp.exe, whose DLLs `apps/larp` loads. It is scanned once, before
//! the title starts, and given a drive letter of its own
//! (`crate::modules::files::mount`), so the title opens our files by short
//! paths (`Z:\common\data\handling.meta`) through its own file functions.
//!
//! - Layer 1, `<mods>\<mount>\<path>`: replaces the title's
//!   `<mount>:/<path>` (`mods\common\data\handling.meta` is
//!   `common:/data/handling.meta`; `mods\g\...` the package's `g:/...`).
//!   The title asks `rage::fiDevice::GetDevice(path, read_only)` for the
//!   device of every path; its 16-byte thunk at title+0x968480 (`jmp
//!   title+0x968490`, then `int3`s) is made a jump to [`get_device`], which
//!   answers our device for a path with a file of ours and calls the body
//!   (title+0x968490) for any other. Our device is the title's local device
//!   (`fiDeviceLocal`, vtable title+0x62FDAE0, 81 slots) with its 17 slots
//!   that take a path (and its name) replaced: each gives the local device
//!   our file's path in place of the title's (`index::Index`).
//! - Layer 2, `<mods>\stream\**`: each file is a streamed asset by its name
//!   (`car.yft`): it replaces the title's asset of that name and type, or is
//!   added when the title has none. `strPackfileManager::RegisterStreamingFile`
//!   (title+0x258E220) is replaced by [`stream`]'s detour (its 16-byte
//!   prologue copied out to call it). At its first call with the title's
//!   raw streamer up, the files are given to the raw streamer, then every
//!   one is registered, or an existing slot not loaded pointed at it; later
//!   registrations of an archive's asset of that name take ours.
//!   `LARP_LOOSE_FILES_STREAM=0` leaves this layer out.
//!
//! Every file served is logged the first time the title opens it (layer 1)
//! or registered (layer 2). The hooks check the title's bytes first and
//! refuse, with a log line, when they differ.
//!
//! Ported from VISE (github.com/letilav0/VISE, `plugins/vise-vfs`, commit
//! b1b9fae; RVAs from its `docs/re-deep/rage9-fidevice-vfs-1.0.2.1.md`,
//! each checked against the image of the same build),
//! as a part of larp, not a plugin: without its menu, rescans, config file
//! and unhooking. Its code is under the MIT License:
//!
//! > MIT License
//! >
//! > Copyright (c) 2026 letilav0
//! >
//! > Permission is hereby granted, free of charge, to any person obtaining a copy
//! > of this software and associated documentation files (the "Software"), to deal
//! > in the Software without restriction, including without limitation the rights
//! > to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
//! > copies of the Software, and to permit persons to whom the Software is
//! > furnished to do so, subject to the following conditions:
//! >
//! > The above copyright notice and this permission notice shall be included in all
//! > copies or substantial portions of the Software.
//! >
//! > THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
//! > IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
//! > FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
//! > AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
//! > LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
//! > OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
//! > SOFTWARE.

pub mod index;
mod stream;

use std::collections::HashSet;
use std::ffi::{CStr, c_char};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use larp_loader::callhook;

/// The first 16 hex digits of build 1.0.2.1's BLAKE3 hash.
const BUILD_1_0_2_1: &str = "b99f876b74d4a77f";

/// `rage::fiDevice::GetDevice`'s thunk: `jmp title+0x968490`, eleven `int3`.
const GET_DEVICE_THUNK: usize = 0x0096_8480;
const GET_DEVICE_THUNK_BYTES: [u8; 16] = [0xE9, 0x0B, 0, 0, 0, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC];
/// Its body: `push rsi; push rdi; push rbx; sub rsp, 0x30`.
const GET_DEVICE_BODY: usize = 0x0096_8490;
const GET_DEVICE_BODY_BYTES: [u8; 7] = [0x56, 0x57, 0x53, 0x48, 0x83, 0xEC, 0x30];
/// `rage::fiDeviceLocal::sm_Instance` (what GetDevice answers for `t:`, `R:`
/// and as its default) and its vtable.
const LOCAL_DEVICE: usize = 0x078F_5EB0;
const LOCAL_VTABLE: usize = 0x062F_DAE0;
const SLOTS: usize = 81;

/// The local device's slots that take a path, and what each must hold in
/// this build (slot, title RVA).
const PATH_SLOTS: [(usize, usize); 17] = [
    (1, 0x01B9_8040),  // OpenEx(path, read_only, share, flags)
    (5, 0x028C_8220),  // OpenBulk(path, out)
    (7, 0x028C_82E0),  // CreateBulk(path)
    (8, 0x01C0_9750),  // CreateEx(path, share, flags)
    (23, 0x028C_8420), // Delete(path)
    (24, 0x028C_8450), // Rename(from, to)
    (26, 0x05A1_7330), // MakeDirectory(path)
    (27, 0x028C_84B0), // UnmakeDirectory(path)
    (28, 0x028C_84E0), // GetDiskFreeSpace(path)
    (31, 0x028C_8530), // GetFileSize(path)
    (33, 0x028C_8580), // GetFileTime(path)
    (34, 0x05CD_3C20), // SetFileTime(path, time)
    (35, 0x028C_85C0), // FindFileBeginEx(path, out, filter)
    (36, 0x05BB_7530), // FindFileBegin(path, out)
    (40, 0x0064_3BE0), // FixRelativeName(dest, size, src)
    (45, 0x0573_D7F0), // GetAttributes(path)
    (46, 0x028C_86B0), // SetAttributes(path, attributes)
];
const RENAME: usize = 24;
const FIX_RELATIVE_NAME: usize = 40;
/// GetDebugName (title+0x28C86F0 answers "Local").
const DEBUG_NAME: (usize, usize) = (62, 0x028C_86F0);

/// The image, once layer 1 is placed.
static BASE: AtomicUsize = AtomicUsize::new(0);
static INDEX: OnceLock<index::Index> = OnceLock::new();
/// The local device's slots as the title has them.
static ORIGINAL: OnceLock<[usize; SLOTS]> = OnceLock::new();
/// Our device's vtable.
static VTABLE: OnceLock<[usize; SLOTS]> = OnceLock::new();

/// Our device: a vtable pointer (the local device's methods read nothing
/// else of `this`), and room after it.
#[repr(C, align(16))]
struct Device {
    vtable: AtomicUsize,
    _rest: [usize; 7],
}

static DEVICE: Device = Device { vtable: AtomicUsize::new(0), _rest: [0; 7] };

/// Whether the option is on (`LARP_LOOSE_FILES=1`; the settings menu's start
/// option sets the variable before the title starts).
pub fn wanted() -> bool {
    std::env::var("LARP_LOOSE_FILES").is_ok_and(|v| v.trim() == "1")
}

/// The mods folder (see the module).
pub fn folder() -> PathBuf {
    if let Some(dir) = std::env::var_os("LARP_LOOSE_FILES_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(data) = std::env::var_os("LARP_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(data).join("mods");
    }
    larp_core::Config::load().map_or_else(|_| PathBuf::from("mods"), |c| c.data_dir.join("mods"))
}

/// Scans the folder and places the hooks it needs, when the option is on
/// and the image is build 1.0.2.1 (`blake3_hex`).
///
/// # Safety
/// `base` is the title's mapped image, and no title code runs yet.
pub unsafe fn install(blake3_hex: &str, base: usize) {
    if !wanted() {
        return;
    }
    if !blake3_hex.to_ascii_lowercase().starts_with(BUILD_1_0_2_1) {
        tracing::warn!("loose files: not for this game build, off");
        println!("mods           loose files: not for this game build (1.0.2.1 only), off");
        return;
    }
    let root = folder();
    if !root.is_dir() {
        tracing::warn!(folder = %root.display(), "loose files: no such folder, off");
        println!("mods           loose files: no folder {} (LARP_LOOSE_FILES_DIR), off", root.display());
        return;
    }
    let Some(letter) = crate::modules::files::mount(&root) else {
        tracing::warn!(folder = %root.display(), "loose files: no drive letter free for the folder, off");
        return;
    };
    // The title's GetDevice gives `g:`, `t:` and `R:` paths devices of their own.
    if matches!(letter.to_ascii_uppercase(), 'G' | 'T' | 'R') {
        tracing::warn!(%letter, "loose files: only drive letter {letter}: was free, which the title treats as its own; off");
        return;
    }
    let drive = format!("{letter}:");
    let (index, stream, stats) = index::scan(&root, &drive, index::MAX_FILES);
    tracing::info!(
        folder = %root.display(),
        drive = %drive,
        files = stats.files,
        mounts = ?stats.mounts,
        stream_files = stats.stream_files,
        skipped_links = stats.skipped_links,
        skipped_long = stats.skipped_long,
        skipped_invalid = stats.skipped_invalid,
        skipped_notes = stats.skipped_notes,
        hit_limit = stats.hit_limit,
        "loose files: folder scanned"
    );
    let stream_on = std::env::var("LARP_LOOSE_FILES_STREAM").map_or(true, |v| v.trim() != "0");
    let mut placed = Vec::new();
    if !index.is_empty() {
        let files = index.len();
        let _ = INDEX.set(index);
        // SAFETY: the caller's promise.
        match unsafe { place_device_hook(base) } {
            Ok(()) => placed.push(format!("{files} loose file(s) in {}", stats.mounts.join(", "))),
            Err(e) => tracing::warn!("loose files: GetDevice not hooked, loose files off: {e}"),
        }
    }
    if !stream.is_empty() {
        if stream_on {
            let n = stream.len();
            // SAFETY: the caller's promise.
            match unsafe { stream::install(base, stream) } {
                Ok(()) => placed.push(format!("{n} streamed file(s)")),
                Err(e) => tracing::warn!("loose files: RegisterStreamingFile not hooked, the stream folder is off: {e}"),
            }
        } else {
            tracing::info!("loose files: the stream folder is off (LARP_LOOSE_FILES_STREAM=0)");
        }
    }
    if placed.is_empty() {
        println!("mods           loose files: nothing served from {}", root.display());
    } else {
        println!("mods           loose files on: {} from {} (as {drive}) (LARP_LOOSE_FILES)", placed.join(", "), root.display());
    }
}

/// Our device from the local device's vtable, and GetDevice's thunk made a
/// jump to [`get_device`].
///
/// # Safety
/// As [`install`].
unsafe fn place_device_hook(base: usize) -> Result<(), String> {
    // SAFETY: the mapped image: its code, and its vtable (relocated, in `.rdata`).
    let (body, slots) = unsafe {
        (
            std::slice::from_raw_parts((base + GET_DEVICE_BODY) as *const u8, GET_DEVICE_BODY_BYTES.len()),
            std::ptr::read_unaligned((base + LOCAL_VTABLE) as *const [usize; SLOTS]),
        )
    };
    if body != GET_DEVICE_BODY_BYTES {
        return Err(format!("GetDevice's body at title+{GET_DEVICE_BODY:#x} is {body:02x?}, not {GET_DEVICE_BODY_BYTES:02x?}"));
    }
    for &(slot, rva) in PATH_SLOTS.iter().chain([&DEBUG_NAME]) {
        if slots[slot] != base + rva {
            return Err(format!("the local device's slot {slot} is title+{:#x}, not title+{rva:#x}", slots[slot].wrapping_sub(base)));
        }
    }
    let mut ours = slots;
    for &(slot, _) in &PATH_SLOTS {
        ours[slot] = match slot {
            RENAME => slot_rename as *const () as usize,
            FIX_RELATIVE_NAME => slot_fix_relative_name as *const () as usize,
            _ => PATH_SLOT_FNS[slot_fn_index(slot)] as *const () as usize,
        };
    }
    ours[DEBUG_NAME.0] = slot_debug_name as *const () as usize;
    let _ = ORIGINAL.set(slots);
    let vtable = VTABLE.get_or_init(|| ours);
    DEVICE.vtable.store(vtable.as_ptr() as usize, Ordering::Release);
    BASE.store(base, Ordering::Release);
    let mut jump = vec![0xFF, 0x25, 0, 0, 0, 0];
    jump.extend((get_device as *const () as usize as u64).to_le_bytes());
    jump.extend([0x90, 0x90]);
    // SAFETY: the caller's promise; `patch_bytes` checks the thunk's 16 bytes first.
    unsafe { callhook::patch_bytes(base + GET_DEVICE_THUNK, &GET_DEVICE_THUNK_BYTES, &jump) }.map_err(|e| e.to_string())?;
    tracing::info!(
        thunk = format_args!("title+{GET_DEVICE_THUNK:#x}"),
        "loose files: rage::fiDevice::GetDevice hooked, our device over the local one (title+{LOCAL_DEVICE:#x})"
    );
    Ok(())
}

/// The keys already logged as served.
static SERVED: Mutex<Option<HashSet<Vec<u8>>>> = Mutex::new(None);

/// The title path of our file for the title's `path`, if one replaces it.
///
/// # Safety
/// `path` is null or a NUL-terminated string.
unsafe fn ours_for(path: *const c_char) -> Option<&'static [u8]> {
    if path.is_null() {
        return None;
    }
    // SAFETY: the caller's promise.
    let raw = unsafe { CStr::from_ptr(path) }.to_bytes();
    INDEX.get()?.lookup(raw)
}

/// Logs a file served, the first time.
fn note_served(raw: &[u8], ours: &[u8]) {
    let mut served = SERVED.lock().unwrap_or_else(|e| e.into_inner());
    if served.get_or_insert_with(HashSet::new).insert(raw.to_ascii_lowercase()) {
        let ours = ours.strip_suffix(&[0]).unwrap_or(ours);
        tracing::info!(
            title = %String::from_utf8_lossy(raw),
            file = %String::from_utf8_lossy(ours),
            "loose files: served"
        );
    }
}

/// `rage::fiDevice::GetDevice(path, read_only)`: our device for a path with
/// a file of ours, else the title's answer.
extern "C" fn get_device(path: *const c_char, read_only: u64) -> usize {
    // SAFETY: the title passes a NUL-terminated path (or null).
    if let Some(ours) = unsafe { ours_for(path) } {
        // SAFETY: as above, not null.
        note_served(unsafe { CStr::from_ptr(path) }.to_bytes(), ours);
        return &DEVICE as *const Device as usize;
    }
    // SAFETY: the body of the thunk we replaced (bytes checked), its own arguments.
    let body: extern "C" fn(*const c_char, u64) -> usize = unsafe { std::mem::transmute(BASE.load(Ordering::Acquire) + GET_DEVICE_BODY) };
    body(path, read_only)
}

/// The local device's own slot `slot` and the local device.
fn original(slot: usize) -> (usize, usize) {
    let orig = ORIGINAL.get().map_or(0, |s| s[slot]);
    (orig, BASE.load(Ordering::Acquire) + LOCAL_DEVICE)
}

/// Our path for the title's, or the title's.
///
/// # Safety
/// As [`ours_for`].
unsafe fn translated(path: *const c_char) -> *const c_char {
    // SAFETY: the caller's promise.
    unsafe { ours_for(path) }.map_or(path, |p| p.as_ptr().cast())
}

type PathSlot = extern "C" fn(usize, *const c_char, u64, u64, u64) -> u64;

/// A slot whose first argument is a path: the local device's, with our path.
/// Every slot gets the three arguments after it passed on as they came (the
/// registers and the first stack slot), whatever it takes.
macro_rules! path_slots {
    ($($slot:literal => $name:ident),* $(,)?) => {
        $(
            extern "C" fn $name(_this: usize, path: *const c_char, a: u64, b: u64, c: u64) -> u64 {
                let (orig, local) = original($slot);
                // SAFETY: the local device's slot as the title has it (checked at install).
                let f: PathSlot = unsafe { std::mem::transmute(orig) };
                // SAFETY: the title's path argument.
                f(local, unsafe { translated(path) }, a, b, c)
            }
        )*
        const PATH_SLOT_IDS: &[usize] = &[$($slot),*];
        const PATH_SLOT_FNS: &[PathSlot] = &[$($name),*];
    };
}

path_slots! {
    1 => slot_open_ex,
    5 => slot_open_bulk,
    7 => slot_create_bulk,
    8 => slot_create_ex,
    23 => slot_delete,
    26 => slot_make_directory,
    27 => slot_unmake_directory,
    28 => slot_disk_free_space,
    31 => slot_get_file_size,
    33 => slot_get_file_time,
    34 => slot_set_file_time,
    35 => slot_find_file_begin_ex,
    36 => slot_find_file_begin,
    45 => slot_get_attributes,
    46 => slot_set_attributes,
}

fn slot_fn_index(slot: usize) -> usize {
    PATH_SLOT_IDS.iter().position(|&s| s == slot).expect("a path slot")
}

/// Rename(from, to): both ours where they are.
extern "C" fn slot_rename(_this: usize, from: *const c_char, to: *const c_char, b: u64, c: u64) -> u64 {
    let (orig, local) = original(RENAME);
    // SAFETY: the local device's slot (checked at install).
    let f: extern "C" fn(usize, *const c_char, *const c_char, u64, u64) -> u64 = unsafe { std::mem::transmute(orig) };
    // SAFETY: the title's paths.
    unsafe { f(local, translated(from), translated(to), b, c) }
}

/// FixRelativeName(dest, size, src): our path into `dest` for one of ours.
extern "C" fn slot_fix_relative_name(_this: usize, dest: *mut c_char, size: i32, src: *const c_char) -> *mut c_char {
    // SAFETY: the title's path argument.
    if let Some(ours) = unsafe { ours_for(src) }
        && !dest.is_null()
        && size > 0
    {
        let ours = ours.strip_suffix(&[0]).unwrap_or(ours);
        let n = ours.len().min(size as usize - 1);
        // SAFETY: `dest` holds `size` bytes (the title's buffer).
        unsafe {
            std::ptr::copy_nonoverlapping(ours.as_ptr(), dest.cast::<u8>(), n);
            *dest.add(n) = 0;
        }
        return dest;
    }
    let (orig, local) = original(FIX_RELATIVE_NAME);
    // SAFETY: the local device's slot (checked at install).
    let f: extern "C" fn(usize, *mut c_char, i32, *const c_char) -> *mut c_char = unsafe { std::mem::transmute(orig) };
    f(local, dest, size, src)
}

extern "C" fn slot_debug_name(_this: usize) -> *const c_char {
    c"LarpLoose".as_ptr()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_path_slot_but_two_has_a_routine_of_its_own() {
        for &(slot, _) in &PATH_SLOTS {
            if slot != RENAME && slot != FIX_RELATIVE_NAME {
                assert_eq!(PATH_SLOT_IDS[slot_fn_index(slot)], slot);
            }
        }
        assert_eq!(PATH_SLOT_IDS.len() + 2, PATH_SLOTS.len());
        assert!(PATH_SLOTS.iter().all(|&(s, _)| s < SLOTS) && DEBUG_NAME.0 < SLOTS);
    }

    #[test]
    fn the_device_is_a_vtable_pointer_first() {
        assert_eq!(std::mem::offset_of!(Device, vtable), 0);
        assert_eq!(GET_DEVICE_THUNK + 5 + 0x0B, GET_DEVICE_BODY);
    }
}
