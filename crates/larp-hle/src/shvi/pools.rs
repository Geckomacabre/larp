//! `world_get_all` for SDK plugins: the title's ped, vehicle and object pools, walked as the engine
//! walks them, each live item turned into its 16-byte script reference by the engine's own maker.
//!
//! Ported from modpapi/scripthook-vi (GPL-3.0-or-later: `src/games/gta6/gta6_profile.cpp`
//! `WorldGetAll`, `src/games/gta6/vi_ecs.h` `pool::`, `LiveItems`), whose host's walk was seen in the
//! game on this build (PE timestamp 1794606036, larp's b99f876b...: 30 peds, 146 vehicles, 4,290
//! objects). No native lists entities of a kind on this build (`native-names.txt` has nearby and
//! volume queries only), so this is a walk of the pools, by RVA, each site checked byte for byte.
//!
//! - Pools (`vi_ecs.h`): `{ items +0x00, u32 stride +0x08, u32 capacity +0x0C, u32 live +0x10,
//!   free list +0x20, u32* info +0x28, u32 required flags +0x30 }`; an item is live when its info has
//!   every required flag (the engine's walk, 0x140518D30). The three pool pointers are globals the
//!   engine fills at boot: peds `0xABB6918` (read by 0x140D36890), vehicles `0xABBE8C8` (created as
//!   pool config "Vehicles", 0x1424DE2E0), objects `0xABBE2E8` ("Object", 0x145AD8EC0). This build
//!   has no pickup pool (the pickup natives return objects): that kind is unsupported.
//! - References: `make_ref(object*, ref16* out, mode)` (0x1402A6520). Mode 2, what every script
//!   command passes, gives the entity's reference and makes one when it has none; mode 0 only looks.
//!   A new reference takes an entry of a fixed pool (`[0x98F84A0]`: capacity +0x0C, in use +0x10) that
//!   the entity keeps until it dies, and the engine traps when that pool is empty (their run of
//!   2026-12-06 ended the process so). So mode 0 first, and mode 2 only while the pool keeps a reserve:
//!   a quarter of it for peds and vehicles, half for objects (thousands), at least 256 entries. An
//!   entity left without a reference is a null one in the list.
//!
//! larp has no structured exception handling (a fault is a crash): every read is checked first, the
//! pool's header and info committed and readable, and an item's first qword readable and (its vtable)
//! inside the image before the maker is given it. The first listing of each pool is logged (live
//! against the header's count, nulls, the reference pool), and a pool that does not read as one, why.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
};

/// `SHVI_ENTITY_OBJECT` (peds are 0, vehicles 1, in the order of [`SITES`]).
const OBJECT: u32 = 2;

/// Statuses of the walk (the caller maps them to the SDK's).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Walk {
    /// How many items are live (may be more than were listed).
    Live(usize),
    /// Not this kind, or not this build.
    Unsupported,
    /// The pool does not read as one now.
    NotReady,
}

/// `make_ref(object*, ref16* out, mode)`, and its bytes but for two short jumps' offsets
/// ([`MAKE_REF_HEAD`]: `?` at 30 and 36).
const MAKE_REF: usize = 0x2A_6520;
const MAKE_REF_HEAD: [u8; 41] = [
    0x41, 0x56, 0x56, 0x57, 0x53, 0x48, 0x83, 0xEC, 0x38, 0xC5, 0xF8, 0x57, 0xC0, 0x48, 0x89, 0xD6, 0x48, 0x89, 0xCF,
    0xC5, 0xF8, 0x29, 0x44, 0x24, 0x20, 0x41, 0x83, 0xF8, 0x02, 0x74, 0x00, 0x41, 0x83, 0xF8, 0x01, 0x75, 0x00, 0x48,
    0x89, 0xF9, 0xE8,
];
const MAKE_REF_ANY: [usize; 2] = [30, 36];

/// A pool global and the code that names it: `site` holds `head` and, at `disp`, the rip-relative
/// displacement of an instruction that ends at `disp + 4` and reads or stores the global.
struct Site {
    name: &'static str,
    global: usize,
    site: usize,
    head: &'static [u8],
    /// The opcode bytes right before the displacement.
    op: [u8; 3],
    disp: usize,
}

const SITES: [Site; 3] = [
    // 0x140D36890 turns a CPed into a pool handle: mov rbx, rax; jmp; mov rcx, [pool]; xor edx, edx; sub rbx, [rcx].
    Site { name: "peds", global: 0xABB_6918, site: 0xD3_6939, head: &[0x48, 0x89, 0xC3, 0xEB], op: [0x48, 0x8B, 0x0D], disp: 8 },
    // Pool creation: mov r8d, atStringHash("Vehicles"); mov r9d, 1; ... mov [pool], rdi.
    Site {
        name: "vehicles",
        global: 0xABB_E8C8,
        site: 0x24D_E2ED,
        head: &[0x41, 0xB8, 0xE3, 0x1B, 0xB3, 0x74, 0x41, 0xB9, 0x01, 0x00, 0x00, 0x00],
        op: [0x48, 0x89, 0x3D],
        disp: 71,
    },
    // The same for atStringHash("Object").
    Site {
        name: "objects",
        global: 0xABB_E2E8,
        site: 0x5AD_8ECD,
        head: &[0x41, 0xB8, 0x61, 0x82, 0x95, 0x39, 0x41, 0xB9, 0x01, 0x00, 0x00, 0x00],
        op: [0x48, 0x89, 0x3D],
        disp: 98,
    },
];

/// The reference pool's global, and a load of it in the engine's allocation of a new reference:
/// `mov rcx, [refs]; mov r8, FFFFFFFF00000000h; mov rax, [rcx+20h]; cmp eax, 0FFFFFEh` (free list empty).
const REF_POOL: usize = 0x98F_84A0;
const REF_POOL_SITE: usize = 0xD3_BB32;
const REF_POOL_TAIL: [u8; 19] =
    [0x49, 0xB8, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x48, 0x8B, 0x41, 0x20, 0x3D, 0xFE, 0xFF, 0xFF, 0x00];

/// The pool layout (`vi_ecs.h` `pool::`).
const P_ITEMS: usize = 0x00;
const P_STRIDE: usize = 0x08;
const P_CAPACITY: usize = 0x0C;
const P_LIVE: usize = 0x10;
const P_INFO: usize = 0x28;
const P_REQUIRED: usize = 0x30;
const P_SIZE: usize = 0x38;
/// The engine's "no index": capacities stay below it.
const NO_INDEX: u32 = 0x1FFFF;

static BASE: AtomicUsize = AtomicUsize::new(0);
static SIZE: AtomicUsize = AtomicUsize::new(0);
/// The checked globals (0: that kind is off).
static GLOBALS: [AtomicUsize; 3] = [AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0)];
static REFS: AtomicUsize = AtomicUsize::new(0);
static MAKER: AtomicUsize = AtomicUsize::new(0);
/// Logs: the first walk of each kind, new references made (a few), the reserve reached (once).
static FIRST: [AtomicBool; 3] = [AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false)];
static MADE_SAID: AtomicU32 = AtomicU32::new(0);
static REFUSED_SAID: [AtomicBool; 3] = [AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false)];
static FULL_SAID: AtomicBool = AtomicBool::new(false);
/// Per kind, a pool's item array found committed and readable whole (start, length): pools are made
/// at start and never freed, so later listings read its items without a VirtualQuery each (one
/// per region made a listing of ~250 peds take 15-18 ms, 2026-12-08).
static ARRAY_OK: [std::sync::Mutex<(usize, usize)>; 3] = [const { std::sync::Mutex::new((0, 0)) }; 3];
/// When a slow listing was last logged (ms since the first, +1; 0 never).
static SLOW_SAID_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The global a site names (its rva), when its bytes are this build's.
fn site_global(image: &[u8], s: &Site) -> Option<usize> {
    let at = s.site;
    let end = at + s.disp + 4;
    if end > image.len() || image[at..at + s.head.len()] != *s.head || image[at + s.disp - 3..at + s.disp] != s.op {
        return None;
    }
    let disp = i32::from_le_bytes(image[at + s.disp..end].try_into().ok()?);
    Some((end as i64 + i64::from(disp)) as usize)
}

/// Whether `make_ref`'s bytes are this build's.
fn maker_ok(image: &[u8]) -> bool {
    image.get(MAKE_REF..MAKE_REF + MAKE_REF_HEAD.len()).is_some_and(|code| {
        code.iter().zip(MAKE_REF_HEAD).enumerate().all(|(i, (b, want))| MAKE_REF_ANY.contains(&i) || *b == want)
    })
}

/// Whether the reference pool's load is this build's.
fn ref_pool_ok(image: &[u8]) -> bool {
    let s = Site { name: "references", global: REF_POOL, site: REF_POOL_SITE, head: &[], op: [0x48, 0x8B, 0x0D], disp: 3 };
    site_global(image, &s) == Some(REF_POOL)
        && image.get(REF_POOL_SITE + 7..REF_POOL_SITE + 7 + REF_POOL_TAIL.len()) == Some(&REF_POOL_TAIL[..])
}

/// Checks the sites; the kinds whose every site matches are on.
///
/// # Safety
/// `base` is the mapped title image of `size` bytes.
pub(super) unsafe fn install(base: usize, size: usize) {
    // SAFETY: the caller's promise.
    let image = unsafe { std::slice::from_raw_parts(base as *const u8, size) };
    if !maker_ok(image) {
        tracing::warn!("shvi: world_get_all off: the engine's reference maker differs on this build");
        return;
    }
    if !ref_pool_ok(image) {
        tracing::warn!("shvi: world_get_all off: the reference pool's load differs on this build");
        return;
    }
    let mut on = Vec::new();
    for (i, s) in SITES.iter().enumerate() {
        match site_global(image, s) {
            Some(g) if g == s.global && g + 8 <= size => {
                GLOBALS[i].store(base + g, Ordering::Relaxed);
                on.push(s.name);
            }
            _ => tracing::warn!(pool = s.name, "shvi: world_get_all: this pool's site differs on this build: that kind is off"),
        }
    }
    BASE.store(base, Ordering::Relaxed);
    SIZE.store(size, Ordering::Relaxed);
    REFS.store(base + REF_POOL, Ordering::Relaxed);
    MAKER.store(base + MAKE_REF, Ordering::Release);
    tracing::info!(pools = ?on, "shvi: world_get_all on (the title's pools, references by the engine's maker)");
}

// ---------------------------------------------------------------------------------------------
// Reads, checked

/// The committed, readable region `[start, end)` that holds `at`, if any.
/// Regions found committed and readable, kept a few seconds: a listing walks hundreds of items in
/// a few regions, and a VirtualQuery for each took a listing of ~250 peds to 15 ms (2026-12-08).
static REGIONS: std::sync::Mutex<(Option<std::time::Instant>, Vec<(usize, usize)>)> = std::sync::Mutex::new((None, Vec::new()));

/// [`region_uncached`], from [`REGIONS`] when it holds `at`.
fn region(at: usize) -> Option<(usize, usize)> {
    {
        let mut c = REGIONS.lock().unwrap_or_else(|e| e.into_inner());
        if c.0.is_none_or(|t| t.elapsed() > std::time::Duration::from_secs(5)) {
            *c = (Some(std::time::Instant::now()), Vec::new());
        }
        if let Some(r) = c.1.iter().find(|(s, e)| *s <= at && at < *e) {
            return Some(*r);
        }
    }
    let r = region_uncached(at)?;
    let mut c = REGIONS.lock().unwrap_or_else(|e| e.into_inner());
    if c.1.len() < 256 {
        c.1.push(r);
    }
    Some(r)
}

fn region_uncached(at: usize) -> Option<(usize, usize)> {
    // SAFETY: plain query of a zeroed structure.
    let mut m: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if at == 0 || unsafe { VirtualQuery(at as _, &mut m, std::mem::size_of_val(&m)) } == 0 {
        return None;
    }
    let ok = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    if m.State != MEM_COMMIT || m.Protect & (PAGE_GUARD | PAGE_NOACCESS) != 0 || m.Protect & ok == 0 {
        return None;
    }
    let (start, end) = (m.BaseAddress as usize, (m.BaseAddress as usize).saturating_add(m.RegionSize));
    (start <= at && at < end).then_some((start, end))
}

/// Whether `[at, at + len)` is committed and readable (every region it spans).
fn readable(at: usize, len: usize) -> bool {
    if at == 0 || len == 0 {
        return at != 0;
    }
    let Some(end) = at.checked_add(len) else { return false };
    let mut p = at;
    while p < end {
        let Some((_, next)) = region(p) else { return false };
        p = next;
    }
    true
}

fn rd32(at: usize) -> u32 {
    // SAFETY: callers check the range first.
    unsafe { (at as *const u32).read_unaligned() }
}

fn rd64(at: usize) -> u64 {
    // SAFETY: callers check the range first.
    unsafe { (at as *const u64).read_unaligned() }
}

/// A pool's header, read once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    items: usize,
    stride: usize,
    capacity: u32,
    live: u32,
    info: usize,
    required: u32,
}

/// The pool at `p`, when its header and info read as a pool's (`ok(at, len)`: readable); else what
/// did not. Items are checked one by one as they are listed (a pool's items may be committed as used).
fn header(p: usize, ok: &dyn Fn(usize, usize) -> bool) -> Result<Header, String> {
    if !ok(p, P_SIZE) {
        return Err(format!("header at {p:#x} unreadable"));
    }
    let h = Header {
        items: rd64(p + P_ITEMS) as usize,
        stride: rd32(p + P_STRIDE) as usize,
        capacity: rd32(p + P_CAPACITY),
        live: rd32(p + P_LIVE),
        info: rd64(p + P_INFO) as usize,
        required: rd32(p + P_REQUIRED),
    };
    let cap = h.capacity as usize;
    let why = if h.items == 0 {
        "no items"
    } else if h.info == 0 {
        "no info"
    } else if !(1..=0x10_0000).contains(&h.stride) {
        "stride out of range"
    } else if h.capacity >= NO_INDEX {
        "capacity past the index range"
    } else if h.live > h.capacity {
        "more live than capacity"
    } else if cap != 0 && !ok(h.info, 4 * cap) {
        "info unreadable"
    } else {
        return Ok(h);
    };
    Err(format!("{why}: {h:x?}"))
}

/// The engine's walk: the live items' addresses (up to `max` of them, those whose first qword passes
/// `object`), and how many are live.
fn live_items(h: &Header, max: usize, object: &dyn Fn(usize) -> bool) -> (Vec<usize>, usize) {
    let mut out = Vec::with_capacity(max.min(h.capacity as usize));
    let mut live = 0;
    for i in 0..h.capacity as usize {
        if h.required & !rd32(h.info + 4 * i) != 0 {
            continue;
        }
        live += 1;
        let item = h.items + h.stride * i;
        if out.len() < max && object(item) {
            out.push(item);
        }
    }
    (out, live)
}

/// Whether a new reference may be made with `used` of `capacity` entries of the reference pool in use.
fn may_make(kind: u32, capacity: u32, used: u32) -> bool {
    if capacity == 0 || used > capacity {
        return false;
    }
    let share = if kind == OBJECT { capacity / 2 } else { capacity / 4 };
    capacity - used > share.max(256)
}

/// The reference pool's `(capacity, used)`, when it reads as one.
fn ref_pool() -> Option<(u32, u32)> {
    let g = REFS.load(Ordering::Relaxed);
    if g == 0 {
        return None;
    }
    let p = rd64(g) as usize;
    if !readable(p, 0x14) {
        return None;
    }
    let (cap, used) = (rd32(p + 12), rd32(p + 16));
    (cap != 0 && used <= cap).then_some((cap, used))
}

/// Lists up to `out.len()` references to live entities of `kind` (null where none may be made).
///
/// # Safety
/// On the script thread during a plugin's tick (natives allowed); `install` ran.
pub(super) unsafe fn world_get_all(kind: u32, out: &mut [[u64; 2]]) -> Walk {
    let started = std::time::Instant::now();
    let Some(global) = GLOBALS.get(kind as usize).map(|g| g.load(Ordering::Relaxed)).filter(|g| *g != 0) else {
        return Walk::Unsupported;
    };
    let maker = MAKER.load(Ordering::Acquire);
    if maker == 0 {
        return Walk::Unsupported;
    }
    // The global is in the image (checked at install).
    let p = rd64(global) as usize;
    if p == 0 {
        return Walk::Live(0);
    }
    let h = match header(p, &readable) {
        Ok(h) => h,
        Err(why) => {
            if !REFUSED_SAID[kind as usize].swap(true, Ordering::Relaxed) {
                tracing::warn!(kind, pool = format_args!("{p:#x}"), why = %why, "shvi: world_get_all: the pool does not read as one (not ready)");
            }
            return Walk::NotReady;
        }
    };
    let (lo, hi) = (BASE.load(Ordering::Relaxed), BASE.load(Ordering::Relaxed) + SIZE.load(Ordering::Relaxed));
    // The item's first qword readable (the last region found kept: items share a few), then a vtable
    // in the image.
    let span = h.stride.saturating_mul(h.capacity as usize);
    let whole = {
        let mut ok = ARRAY_OK[(kind as usize).min(2)].lock().unwrap_or_else(|e| e.into_inner());
        if *ok != (h.items, span) && span != 0 && readable(h.items, span) {
            *ok = (h.items, span);
        }
        *ok == (h.items, span)
    };
    let known = std::cell::Cell::new(if whole { (h.items, h.items + span) } else { (0usize, 0usize) });
    let in_image = |item: usize| {
        let (start, end) = known.get();
        if !(start <= item && item + 8 <= end) {
            match region(item) {
                Some(r) if item + 8 <= r.1 => known.set(r),
                _ => return false,
            }
        }
        let vt = rd64(item) as usize;
        (lo..hi).contains(&vt)
    };
    let (items, live) = live_items(&h, out.len(), &in_image);
    let walked = started.elapsed();
    // The reference pool, checked readable once for this listing (a VirtualQuery per entity
    // without a reference made a listing of ~600 take 65-70 ms, 2026-12-08); its counts are read
    // again for each new reference.
    let refs_at = {
        let g = REFS.load(Ordering::Relaxed);
        if g == 0 { None } else { Some(rd64(g) as usize).filter(|p| readable(*p, 0x14)) }
    };
    let refs_now = || refs_at.map(|p| (rd32(p + 12), rd32(p + 16))).filter(|(cap, used)| *cap != 0 && used <= cap);
    // SAFETY: this build's maker (bytes checked at install), as every script command calls it.
    let make: extern "system" fn(usize, *mut u64, i32) = unsafe { std::mem::transmute(maker) };
    let (mut made, mut left) = (0usize, 0usize);
    let mut slots = out.iter_mut();
    for &item in &items {
        let Some(slot) = slots.next() else { break };
        *slot = [0, 0];
        make(item, slot.as_mut_ptr(), 0);
        if slot[0] != 0 {
            continue;
        }
        match refs_now() {
            Some((cap, used)) if may_make(kind, cap, used) => {
                *slot = [0, 0];
                make(item, slot.as_mut_ptr(), 2);
                made += 1;
            }
            _ => {
                *slot = [0, 0];
                left += 1;
            }
        }
    }
    // Slots past the listed items (an item that failed the vtable check) stay null.
    for slot in slots.take(live.saturating_sub(items.len())) {
        *slot = [0, 0];
    }
    // The first walk that lists, what it found: the evidence the walk reads the pool right.
    let took = started.elapsed();
    if !out.is_empty() && took.as_micros() > 5_000 {
        static T0: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        let now = T0.get_or_init(std::time::Instant::now).elapsed().as_millis() as u64 + 1;
        let last = SLOW_SAID_MS.load(Ordering::Relaxed);
        if last == 0 || now >= last + 10_000 {
            SLOW_SAID_MS.store(now, Ordering::Relaxed);
            tracing::info!(
                kind,
                live,
                listed = items.len(),
                made,
                took_ms = took.as_secs_f32() * 1000.0,
                walk_ms = walked.as_secs_f32() * 1000.0,
                "shvi: world_get_all was slow (walk = the pool and the item checks, the rest = references)"
            );
        }
    }
    if !out.is_empty() && !FIRST[kind as usize].swap(true, Ordering::Relaxed) {
        let null = out.iter().take(live).filter(|r| **r == [0, 0]).count();
        tracing::info!(
            kind,
            live,
            header_live = h.live,
            capacity = h.capacity,
            asked = out.len(),
            listed = items.len(),
            null,
            made,
            reference_pool = ?ref_pool(),
            "shvi: world_get_all: first listing of this pool"
        );
    }
    if made > 0 && MADE_SAID.fetch_add(1, Ordering::Relaxed) < 6 {
        tracing::info!(kind, live, made, reference_pool = ?ref_pool(), "shvi: world_get_all made new script references");
    }
    if left > 0 && !FULL_SAID.swap(true, Ordering::Relaxed) {
        tracing::info!(
            kind,
            left,
            reference_pool = ?ref_pool(),
            "shvi: world_get_all left entities without a reference (null in the list): the reference pool keeps its reserve for the game"
        );
    }
    Walk::Live(live)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PED: u32 = 0;
    const VEHICLE: u32 = 1;

    /// A pool of `cap` items of `stride` bytes, the live ones `live` (required flags 0x3 in their info).
    struct Fake {
        header: Vec<u64>,
        _info: Vec<u32>,
        items: Vec<u64>,
    }

    fn fake(cap: u32, stride: u32, live: &[u32]) -> Fake {
        let items = vec![0u64; (cap * stride / 8).max(1) as usize];
        let mut info = vec![0x0004_0000u32; cap.max(1) as usize];
        for &i in live {
            info[i as usize] |= 0x3;
        }
        let mut header = vec![0u64; P_SIZE / 8];
        header[0] = items.as_ptr() as u64;
        header[1] = u64::from(stride) | (u64::from(cap) << 32);
        header[2] = live.len() as u64;
        header[5] = info.as_ptr() as u64;
        header[6] = 0x3;
        Fake { header, _info: info, items }
    }

    #[test]
    fn the_walk_lists_the_live_items_and_counts_them_all() {
        let f = fake(8, 16, &[1, 4, 5, 7]);
        let all = |_: usize, _: usize| true;
        let h = header(f.header.as_ptr() as usize, &all).expect("a pool");
        assert_eq!((h.capacity, h.live, h.stride, h.required), (8, 4, 16, 3));
        let base = f.items.as_ptr() as usize;
        let (items, live) = live_items(&h, 16, &|_| true);
        assert_eq!(live, 4);
        assert_eq!(items, vec![base + 16, base + 64, base + 80, base + 112]);
        let (items, live) = live_items(&h, 2, &|_| true);
        assert_eq!((items.len(), live), (2, 4), "max lists fewer, the count is every live item");
        let (items, live) = live_items(&h, 0, &|_| true);
        assert_eq!((items.len(), live), (0, 4), "max 0 only counts");
        let (items, live) = live_items(&h, 16, &|item| item != base + 64);
        assert_eq!((items, live), (vec![base + 16, base + 80, base + 112], 4), "an item that is no object is not listed");
    }

    #[test]
    fn a_header_that_is_no_pool_is_refused() {
        let all = |_: usize, _: usize| true;
        let f = fake(4, 16, &[0]);
        let p = f.header.as_ptr() as usize;
        assert!(header(p, &|_, _| false).is_err(), "unreadable");
        assert!(header(p, &|at, _| at == p).unwrap_err().starts_with("info unreadable"), "the info unreadable");
        let mut g = fake(4, 16, &[0]);
        g.header[5] = 0;
        assert!(header(g.header.as_ptr() as usize, &all).unwrap_err().starts_with("no info"), "no info");
        let mut g = fake(4, 16, &[0]);
        g.header[1] = 16 | (u64::from(NO_INDEX) << 32);
        assert!(header(g.header.as_ptr() as usize, &all).is_err(), "capacity past the index range");
        let mut g = fake(4, 16, &[0]);
        g.header[2] = 5;
        assert!(header(g.header.as_ptr() as usize, &all).is_err(), "more live than capacity");
        let mut g = fake(4, 16, &[0]);
        g.header[1] = 4u64 << 32;
        assert!(header(g.header.as_ptr() as usize, &all).unwrap_err().starts_with("stride"), "stride 0");
        let e = fake(0, 16, &[]);
        let h = header(e.header.as_ptr() as usize, &all).expect("an empty pool is a pool");
        assert_eq!(live_items(&h, 4, &|_| true), (vec![], 0));
    }

    #[test]
    fn new_references_keep_the_reserve() {
        // Peds and vehicles stop at a quarter of the pool left (at least 256), objects at half.
        assert!(may_make(PED, 4096, 3071));
        assert!(!may_make(PED, 4096, 3072));
        assert!(may_make(VEHICLE, 4096, 3000));
        assert!(may_make(OBJECT, 4096, 2047));
        assert!(!may_make(OBJECT, 4096, 2048));
        assert!(!may_make(PED, 512, 256), "at least 256 kept");
        assert!(may_make(PED, 512, 255));
        assert!(!may_make(PED, 0, 0), "no pool");
        assert!(!may_make(PED, 100, 101), "a pool that reads wrong");
    }

    #[test]
    fn sites_give_their_globals() {
        let mut image = vec![0u8; 0x100];
        let s = Site { name: "t", global: 0x80, site: 0x10, head: &[0xAA, 0xBB], op: [0x48, 0x8B, 0x0D], disp: 5 };
        image[0x10..0x12].copy_from_slice(&[0xAA, 0xBB]);
        image[0x12..0x15].copy_from_slice(&[0x48, 0x8B, 0x0D]);
        // The instruction ends at 0x19: 0x19 + 0x67 = 0x80.
        image[0x15..0x19].copy_from_slice(&0x67i32.to_le_bytes());
        assert_eq!(site_global(&image, &s), Some(0x80));
        image[0x15..0x19].copy_from_slice(&(-0x9i32).to_le_bytes());
        assert_eq!(site_global(&image, &s), Some(0x10), "a negative displacement");
        image[0x12] = 0x4C;
        assert_eq!(site_global(&image, &s), None, "another opcode");
        image[0x12] = 0x48;
        image[0x10] = 0;
        assert_eq!(site_global(&image, &s), None, "another head");
        assert_eq!(site_global(&image[..0x16], &s), None, "past the image");
    }

    #[test]
    fn the_maker_check_skips_only_the_jump_offsets() {
        let mut image = vec![0u8; MAKE_REF + MAKE_REF_HEAD.len()];
        image[MAKE_REF..].copy_from_slice(&MAKE_REF_HEAD);
        assert!(maker_ok(&image));
        image[MAKE_REF + 30] = 0x20;
        image[MAKE_REF + 36] = 0x1E;
        assert!(maker_ok(&image), "the jump offsets are free");
        image[MAKE_REF + 29] = 0x75;
        assert!(!maker_ok(&image));
        assert!(!maker_ok(&image[..MAKE_REF + 10]), "too short");
    }

    #[test]
    fn the_layout_offsets_are_the_engines() {
        // vi_ecs.h pool:: and the build's own reads: [rcx+8] stride, [rcx+28h] info, [rax+0Ch] capacity.
        assert_eq!((P_ITEMS, P_STRIDE, P_CAPACITY, P_LIVE, P_INFO, P_REQUIRED, P_SIZE), (0, 8, 0xC, 0x10, 0x28, 0x30, 0x38));
        assert_eq!(SITES.map(|s| s.global), [0xABB_6918, 0xABB_E8C8, 0xABB_E2E8]);
    }
}
