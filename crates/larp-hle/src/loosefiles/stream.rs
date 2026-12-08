//! Layer 2 of `crate::loosefiles`: the stream folder's files as the
//! title's streamed assets (ported from VISE's `stream_hook.cpp`, MIT; the
//! notice is in `crate::loosefiles`). The decisions are `index::Router`'s;
//! this is the title's side of them ([`Live`]) and the hook.
//!
//! `strPackfileManager::RegisterStreamingFile(out, handle)` (title+0x258E220)
//! registers one asset of a collection (`handle >> 16`; 0 is the raw
//! streamer, whose entries are loose files): it asks the collection for the
//! asset's type (vtable +0x2C0) and name hashes (+0x2B0, +0x2B8), finds the
//! type's streaming module (title+0x55AEC90), and looks the name up there
//! (module vtable +0x10, by the 64-bit hash when +0xC8 says so). A new name
//! gets a slot (and `out` its streaming index, title+0x4D9EDB0 from the
//! module's base index at +0x08); an existing one is only looked up, and
//! the title stops (`int3`) if that slot is loaded.
//!
//! Unlike VISE, which attaches to a running title and syncs from a tick of
//! its own, this is placed before the title starts, so every registration
//! comes through [`register`]: the first one made while the raw streamer
//! (`RawStreamer::sm_Instance`, title+0x7BC7FC0, vtable title+0x631CDD0) is
//! up gives it our files (its `GetEntryIndex`, vtable +0x2A8, the call the
//! title's own loose-file registration title+0x1DEE6C0 makes before it
//! registers) and registers each the title has no slot for, on that thread,
//! in the title's own registration context. A later registration of an
//! archive's asset of the same name finds our slot and is answered with it
//! (`Decision::Keep`): the title's archive order (first registered wins)
//! made ours first. An asset registered before ours were given gets ours if
//! its slot is not loaded (title+0x5561790 `SetObjectHandle`, title+0x55AEC40
//! its resource flag), else is left (logged).

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use larp_loader::callhook;

use super::index::{self, Asset, Decision, Event, Found, Game, Router, Slot, Table};

/// `strPackfileManager::RegisterStreamingFile`: `push r15; push r14; push
/// r13; push r12; push rsi; push rdi; push rbp; push rbx; sub rsp, 0x48`.
const REGISTER: usize = 0x0258_E220;
const REGISTER_PROLOGUE: [u8; 16] = [0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x56, 0x57, 0x55, 0x53, 0x48, 0x83, 0xEC, 0x48];

/// `RawStreamer::sm_Instance` (a pointer) and its vtable.
const RAW_STREAMER: usize = 0x07BC_7FC0;
const RAW_STREAMER_VTABLE: usize = 0x0631_CDD0;
/// The collections (a pointer) `fiCollection::GetCollection(collections, handle)` takes.
const COLLECTIONS: usize = 0x098D_4B30;

/// Title functions called, and their first bytes.
const GET_COLLECTION: (usize, &[u8]) = (0x04EF_C9F0, &[0x48, 0x83, 0xEC, 0x28, 0xE8]);
const GET_MODULE: (usize, &[u8]) = (0x055A_EC90, &[0x81, 0xF9, 0xFF, 0x00, 0x00, 0x00]);
const MAKE_STR_INDEX: (usize, &[u8]) = (0x04D9_EDB0, &[0x41, 0x81, 0xE0, 0xFF, 0xFF, 0x3F, 0x00]);
const IS_LOADED: (usize, &[u8]) = (0x04E5_1F40, &[0x56, 0x48, 0x83, 0xEC, 0x20, 0x89, 0xCE]);
const SET_OBJECT_HANDLE: (usize, &[u8]) = (0x0556_1790, &[0x56, 0x57, 0x48, 0x83, 0xEC, 0x28]);
const SET_RESOURCE_FLAG: (usize, &[u8]) = (0x055A_EC40, &[0x81, 0xE1, 0xFF, 0xFF, 0xFF, 0x0F]);

/// The raw streamer's slots (and their functions in this build).
const GET_ENTRY_INDEX: (usize, usize) = (0x2A8, 0x013D_EF20);
const HASH32: (usize, usize) = (0x2B0, 0x009E_D480);
const HASH64: (usize, usize) = (0x2B8, 0x01FB_F160);
const FILE_TYPE: (usize, usize) = (0x2C0, 0x02A8_9930);
const IS_RESOURCE: (usize, usize) = (0x308, 0x000F_63B0);

/// A streaming module's base index, and its slots: find a slot by a key,
/// whether it names assets by their 64-bit hash.
const MODULE_BASE_INDEX: usize = 0x08;
const MODULE_FIND_SLOT: usize = 0x10;
const MODULE_USES_HASH64: usize = 0xC8;

static BASE: AtomicUsize = AtomicUsize::new(0);
/// The title's RegisterStreamingFile (its prologue, then a jump back).
static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
static TABLE: Mutex<Option<Table>> = Mutex::new(None);
/// States the registrations of swapped handles left, for the table the next
/// time it is held (never held while title code runs).
static NOTES: Mutex<Vec<(usize, u32)>> = Mutex::new(Vec::new());
/// 0 waiting for the raw streamer, 1 giving it our files, 2 given, 3 off.
static PHASE: AtomicU8 = AtomicU8::new(0);
/// Entries whose module did not exist at the last pass.
static RETRY: AtomicBool = AtomicBool::new(false);
static CALLS: AtomicU32 = AtomicU32::new(0);

thread_local! {
    /// This thread is in our own handling of a registration.
    static INSIDE: Cell<bool> = const { Cell::new(false) };
}

/// Hooks RegisterStreamingFile for `found` (the stream folder's files).
///
/// # Safety
/// `base` is the title's mapped image (build 1.0.2.1), and no title code runs yet.
pub(super) unsafe fn install(base: usize, found: Vec<Found>) -> Result<(), String> {
    for (rva, bytes) in [GET_COLLECTION, GET_MODULE, MAKE_STR_INDEX, IS_LOADED, SET_OBJECT_HANDLE, SET_RESOURCE_FLAG] {
        // SAFETY: the mapped image's code.
        let there = unsafe { std::slice::from_raw_parts((base + rva) as *const u8, bytes.len()) };
        if there != bytes {
            return Err(format!("title+{rva:#x} is {there:02x?}, not {bytes:02x?}"));
        }
    }
    *table() = Some(Table::new(found));
    BASE.store(base, Ordering::Release);
    // SAFETY: the caller's promise; `detour_entry` checks the 16 bytes first.
    let original = unsafe { callhook::detour_entry(base + REGISTER, &REGISTER_PROLOGUE, register as *const () as usize) }
        .map_err(|e| e.to_string())?;
    ORIGINAL.store(original, Ordering::Release);
    tracing::info!("loose files: strPackfileManager::RegisterStreamingFile (title+{REGISTER:#x}) hooked for the stream folder");
    Ok(())
}

fn table() -> MutexGuard<'static, Option<Table>> {
    TABLE.lock().unwrap_or_else(|e| e.into_inner())
}

fn call_original(out: *mut u32, handle: u64) -> u64 {
    // SAFETY: the title's function (its relocated prologue), its own arguments.
    let f: extern "C" fn(*mut u32, u64) -> u64 = unsafe { std::mem::transmute(ORIGINAL.load(Ordering::Acquire)) };
    f(out, handle)
}

/// What [`register`] does with a registration.
enum Route {
    Call(u64, Option<usize>),
    Keep(u32),
}

/// `RegisterStreamingFile(out, handle)`.
extern "C" fn register(out: *mut u32, handle: u64) -> u64 {
    if INSIDE.get() || out.is_null() {
        return call_original(out, handle);
    }
    INSIDE.set(true);
    let route = std::panic::catch_unwind(|| route(handle as u32)).unwrap_or(Route::Call(handle, None));
    INSIDE.set(false);
    match route {
        Route::Keep(str_index) => {
            // SAFETY: the title's out argument, not null.
            unsafe { out.write(str_index) };
            out as u64
        }
        Route::Call(h, swapped) => {
            let r = call_original(out, h);
            if let Some(entry) = swapped {
                // SAFETY: as above.
                let str_index = unsafe { out.read() };
                NOTES.lock().unwrap_or_else(|e| e.into_inner()).push((entry, str_index));
            }
            r
        }
    }
}

fn route(handle: u32) -> Route {
    let base = BASE.load(Ordering::Acquire);
    let mut game = Live { base };
    // The first registration with the raw streamer up gives it our files.
    if PHASE.load(Ordering::Acquire) == 0 && game.raw_streamer().is_some() && PHASE.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        let mut t = table();
        let ok = t.as_mut().is_some_and(|t| bind(t, &mut game));
        let later = ok && t.as_mut().is_some_and(|t| sync(t, &mut game));
        RETRY.store(later, Ordering::Release);
        PHASE.store(if ok { 2 } else { 3 }, Ordering::Release);
    }
    if PHASE.load(Ordering::Acquire) != 2 {
        return Route::Call(u64::from(handle), None);
    }
    // Another thread may be in the title with the table held: never wait for it here.
    let Ok(mut held) = TABLE.try_lock() else { return Route::Call(u64::from(handle), None) };
    let Some(t) = held.as_mut() else { return Route::Call(u64::from(handle), None) };
    for (entry, str_index) in NOTES.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
        Router::after_swap(t, entry, str_index);
        let e = &t.entries[entry];
        if e.state == index::State::Intercepted {
            tracing::info!(file = %e.shown(), str_index, "loose files: streamed, in place of an archive's asset");
        } else {
            tracing::warn!(file = %e.shown(), "loose files: the title did not register it (in place of an archive's asset)");
        }
    }
    if RETRY.load(Ordering::Acquire) && CALLS.fetch_add(1, Ordering::Relaxed) % 256 == 0 {
        RETRY.store(sync(t, &mut game), Ordering::Release);
    }
    match Router::on_register(t, &mut game, handle) {
        Decision::Pass => Route::Call(u64::from(handle), None),
        Decision::Swap { entry, raw } => Route::Call(u64::from(raw), Some(entry)),
        Decision::Keep { entry, str_index } => {
            tracing::debug!(file = %t.entries[entry].shown(), "loose files: an archive's asset of this name left for ours");
            Route::Keep(str_index)
        }
    }
}

/// Gives the raw streamer every pending file; false when the raw streamer is
/// not the one this was written for.
fn bind(t: &mut Table, game: &mut Live) -> bool {
    let Some(rs) = game.raw_streamer() else { return false };
    // SAFETY: the raw streamer's vtable (checked to be the build's).
    let vt = unsafe { (rs as *const usize).read() };
    for (off, rva) in [GET_ENTRY_INDEX, HASH32, HASH64, FILE_TYPE, IS_RESOURCE] {
        // SAFETY: inside the vtable (81 slots and more).
        let f = unsafe { ((vt + off) as *const usize).read() };
        if f != game.base + rva {
            tracing::warn!("loose files: the raw streamer's slot +{off:#x} is title+{:#x}, not title+{rva:#x}: the stream folder is off", f.wrapping_sub(game.base));
            return false;
        }
    }
    let (mut bound, mut failed) = (0, 0);
    for i in 0..t.entries.len() {
        if t.entries[i].state != index::State::Pending {
            continue;
        }
        let (raw, asset, rsc) = game.give(rs, vt, &t.entries[i].found.title_path);
        match t.bind(i, raw, asset, rsc) {
            Ok(()) => bound += 1,
            Err(why) => {
                failed += 1;
                tracing::warn!(file = %t.entries[i].shown(), type_id = asset.type_id, "loose files: not streamed: {why}");
            }
        }
    }
    tracing::info!(bound, failed, "loose files: the stream folder given to the title's raw streamer");
    true
}

/// [`Router::sync`] with its events logged; whether entries wait for a module.
fn sync(t: &mut Table, game: &mut Live) -> bool {
    let mut events = Vec::new();
    let later = Router::sync(t, game, &mut events);
    for e in events {
        match e {
            Event::Added { entry, str_index } => {
                tracing::info!(file = %t.entries[entry].shown(), str_index, "loose files: streamed (registered as the title's asset of its name)")
            }
            Event::ReplacedLate { entry, str_index } => {
                tracing::info!(file = %t.entries[entry].shown(), str_index, "loose files: streamed (in place of the title's asset, registered before)")
            }
            Event::SkippedLoaded { entry, str_index } => {
                tracing::warn!(file = %t.entries[entry].shown(), str_index, "loose files: not streamed: the title's asset of its name was already loaded")
            }
            Event::NotRegistered { entry } => {
                tracing::warn!(file = %t.entries[entry].shown(), "loose files: not streamed: the title did not register it (resource version?)")
            }
        }
    }
    later
}

/// The title, called from its own registration (see the module).
struct Live {
    base: usize,
}

/// The key a streaming module finds a slot by: 3 a 32-bit hash, 4 a 64-bit one.
#[repr(C)]
struct LookupKey {
    kind: u32,
    pad: u32,
    hash: u64,
}

impl Live {
    fn at<T>(&self, rva: usize) -> T {
        // SAFETY: a function of the build (its bytes checked at install) as `T`, an `extern "C" fn`.
        unsafe { std::mem::transmute_copy(&(self.base + rva)) }
    }

    /// The raw streamer, once the title made it.
    fn raw_streamer(&self) -> Option<usize> {
        // SAFETY: a pointer in the image's `.data`.
        let rs = unsafe { ((self.base + RAW_STREAMER) as *const usize).read_volatile() };
        // SAFETY: the object it points to, whose first field is its vtable.
        (rs != 0 && unsafe { (rs as *const usize).read() } == self.base + RAW_STREAMER_VTABLE).then_some(rs)
    }

    /// Gives the raw streamer the file at `path` (NUL-ended): its entry, the
    /// asset it is, and whether it is a resource.
    fn give(&self, rs: usize, vt: usize, path: &[u8]) -> (u16, Asset, bool) {
        let slot = |off: usize| -> usize {
            // SAFETY: the raw streamer's vtable (its slots checked).
            unsafe { ((vt + off) as *const usize).read() }
        };
        // SAFETY: the raw streamer's own functions (checked), on itself.
        unsafe {
            let entry: extern "C" fn(usize, *const u8) -> u64 = std::mem::transmute(slot(GET_ENTRY_INDEX.0));
            let raw = (entry(rs, path.as_ptr()) & 0xFFFF) as u16;
            if raw == index::NO_RAW {
                return (raw, Asset::default(), false);
            }
            let h = u64::from(raw);
            let type_of: extern "C" fn(usize, u64) -> u32 = std::mem::transmute(slot(FILE_TYPE.0));
            let type_id = type_of(rs, h);
            if type_id >= index::NO_TYPE {
                return (raw, Asset { type_id, ..Default::default() }, false);
            }
            let h32: extern "C" fn(usize, u64) -> u32 = std::mem::transmute(slot(HASH32.0));
            let h64: extern "C" fn(usize, u64) -> u64 = std::mem::transmute(slot(HASH64.0));
            let rsc: extern "C" fn(usize, u64) -> u8 = std::mem::transmute(slot(IS_RESOURCE.0));
            (raw, Asset { type_id, hash32: h32(rs, h), hash64: h64(rs, h) }, rsc(rs, h) != 0)
        }
    }
}

impl Game for Live {
    fn asset(&mut self, handle: u32) -> Option<Asset> {
        // SAFETY: a pointer in the image's `.data`.
        let collections = unsafe { ((self.base + COLLECTIONS) as *const usize).read_volatile() };
        if collections == 0 {
            return None;
        }
        let get: extern "C" fn(usize, u64) -> usize = self.at(GET_COLLECTION.0);
        let col = get(collections, u64::from(handle));
        if col == 0 {
            return None;
        }
        // SAFETY: a collection: its vtable first, the slots RegisterStreamingFile calls.
        unsafe {
            let vt = (col as *const usize).read();
            let f = |off: usize| ((vt + off) as *const usize).read();
            let type_of: extern "C" fn(usize, u64) -> u32 = std::mem::transmute(f(FILE_TYPE.0));
            let type_id = type_of(col, u64::from(handle));
            if type_id >= index::NO_TYPE {
                return None;
            }
            let h32: extern "C" fn(usize, u64) -> u32 = std::mem::transmute(f(HASH32.0));
            let h64: extern "C" fn(usize, u64) -> u64 = std::mem::transmute(f(HASH64.0));
            Some(Asset { type_id, hash32: h32(col, u64::from(handle)), hash64: h64(col, u64::from(handle)) })
        }
    }

    fn find_slot(&mut self, asset: Asset) -> Option<Slot> {
        let get: extern "C" fn(u64) -> usize = self.at(GET_MODULE.0);
        let module = get(u64::from(asset.type_id));
        if module == 0 {
            return None;
        }
        // SAFETY: a streaming module: its vtable first, its base index at +8.
        unsafe {
            let vt = (module as *const usize).read();
            let f = |off: usize| ((vt + off) as *const usize).read();
            let base_index = ((module + MODULE_BASE_INDEX) as *const u32).read();
            let uses64: extern "C" fn(usize) -> u8 = std::mem::transmute(f(MODULE_USES_HASH64));
            let key = if uses64(module) != 0 {
                LookupKey { kind: 4, pad: 0, hash: asset.hash64 }
            } else {
                LookupKey { kind: 3, pad: 0, hash: u64::from(asset.hash32) }
            };
            let mut local = index::SLOT_MASK;
            let find: extern "C" fn(usize, *mut u32, *const LookupKey) = std::mem::transmute(f(MODULE_FIND_SLOT));
            find(module, &mut local, &key);
            if index::is_no_slot(local) {
                return Some(Slot { local, str_index: index::NO_STR_INDEX });
            }
            let mut str_index = index::NO_STR_INDEX;
            let make: extern "C" fn(u64, *mut u32, u64) = self.at(MAKE_STR_INDEX.0);
            make(u64::from(base_index), &mut str_index, u64::from(local));
            Some(Slot { local, str_index })
        }
    }

    fn is_loaded(&mut self, str_index: u32) -> bool {
        let f: extern "C" fn(u64) -> u8 = self.at(IS_LOADED.0);
        f(u64::from(str_index)) != 0
    }

    fn register(&mut self, handle: u32) -> u32 {
        let mut out = index::NO_STR_INDEX;
        call_original(&mut out, u64::from(handle));
        out
    }

    fn replace(&mut self, str_index: u32, handle: u32, is_resource: bool) {
        let mut at = str_index;
        let set: extern "C" fn(*mut u32, u64) = self.at(SET_OBJECT_HANDLE.0);
        set(&mut at, u64::from(handle));
        let flag: extern "C" fn(u64, u64) = self.at(SET_RESOURCE_FLAG.0);
        flag(u64::from(str_index), u64::from(is_resource));
    }
}
