//! What `crate::loosefiles` serves, built once before the title starts, and
//! the decisions it makes about streamed files: no title code here, so all
//! of it is tested offline. Ported from VISE's `vfs_index.hpp`,
//! `stream_index.hpp` and `stream_router.hpp` (MIT; the notice is in
//! `crate::loosefiles`).
//!
//! Layer 1, loose files: `<mods>\<mount>\<path>` replaces the title's
//! `<mount>:/<path>` (`mods\common\data\handling.meta` is
//! `common:/data/handling.meta`). Keys are lower case (ASCII), `/` and `\`
//! alike, `.` segments dropped; `..`, control characters, a second `:` and
//! mount names with other than letters, digits, `_`, `-` and `.` are refused.
//! Files directly in `<mods>` and the `stream` folder are not loose files.
//!
//! Layer 2, streamed files: every file under `<mods>\stream` (any depth) but
//! notes (`.txt`, `.md`, `.ini`, `README`) is one streamed asset, known to
//! the title by its file name's stem and extension; [`Table`] keeps them by
//! the title's type and hashes once the title's raw streamer has them, and
//! [`Router`] decides what happens when the title registers an asset of the
//! same name, and what to do for each one the title has not registered.

use std::collections::{HashMap, HashSet};
use std::path::Path;

/// The longest title path of a served file: the title's local device
/// converts names in a 256-byte buffer (`fiDeviceLocal::FixName`,
/// title+0x11348F0), VISE's limit.
pub const MAX_TITLE_PATH: usize = 250;
/// The longest virtual path looked up (VISE's limit).
const MAX_RAW: usize = 1024;
/// At most this many files are taken from the folder.
pub const MAX_FILES: usize = 65536;

/// A virtual path's key, built without allocating: `<mount>:/<path>`.
pub struct Key {
    buf: [u8; MAX_RAW + 2],
    len: usize,
}

impl Default for Key {
    fn default() -> Self {
        Key { buf: [0; MAX_RAW + 2], len: 0 }
    }
}

impl Key {
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    fn push(&mut self, b: u8) -> bool {
        if self.len == self.buf.len() {
            return false;
        }
        self.buf[self.len] = b;
        self.len += 1;
        true
    }
}

fn mount_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.')
}

/// The key of the title's virtual path `raw` (`COMMON:\Data\x.meta` ->
/// `common:/data/x.meta`), or `None` if it is not one this serves (see the
/// module).
pub fn normalize(raw: &[u8], key: &mut Key) -> bool {
    key.len = 0;
    if raw.is_empty() || raw.len() > MAX_RAW {
        return false;
    }
    let Some(colon) = raw.iter().position(|&c| c == b':') else { return false };
    if colon == 0 || colon > 64 {
        return false;
    }
    let mount = &raw[..colon];
    if mount == b"." || mount == b".." || !mount.iter().all(|&c| mount_char(c)) {
        return false;
    }
    for &c in mount {
        key.push(c.to_ascii_lowercase());
    }
    key.push(b':');
    key.push(b'/');
    let mut first = true;
    for seg in raw[colon + 1..].split(|&c| c == b'/' || c == b'\\') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." || seg.iter().any(|&c| c < 0x20 || c == 0x7F || c == b':') {
            key.len = 0;
            return false;
        }
        if !first && !key.push(b'/') {
            return false;
        }
        first = false;
        for &c in seg {
            if !key.push(c.to_ascii_lowercase()) {
                return false;
            }
        }
    }
    if first {
        key.len = 0;
        return false;
    }
    true
}

/// The key of a file at `rel` (components, relative to the mods folder):
/// its first folder is the mount. `None` for a file directly in the folder.
pub fn key_of_relative(rel: &[&str]) -> Option<Vec<u8>> {
    if rel.len() < 2 || rel.iter().any(|p| p.is_empty() || *p == "." || *p == "..") {
        return None;
    }
    let raw = format!("{}:/{}", rel[0], rel[1..].join("/"));
    let mut key = Key::default();
    normalize(raw.as_bytes(), &mut key).then(|| key.as_bytes().to_vec())
}

/// A served file's title path: the mods folder's drive (`Z:`, the virtual
/// drive `crate::modules::files` gives it) and its components, NUL-ended.
pub fn title_path(drive: &str, rel: &[&str]) -> Vec<u8> {
    let mut p = drive.as_bytes().to_vec();
    for part in rel {
        p.push(b'\\');
        p.extend_from_slice(part.as_bytes());
    }
    p.push(0);
    p
}

/// Whether a title path may be handed to the title: short enough, no
/// control characters, no `..`.
fn title_path_ok(p: &[u8]) -> bool {
    let p = p.strip_suffix(&[0]).unwrap_or(p);
    !p.is_empty()
        && p.len() <= MAX_TITLE_PATH
        && !p.iter().any(|&c| c < 0x20 || c == 0x7F)
        && !p.split(|&c| c == b'\\' || c == b'/').any(|s| s == b"..")
}

/// A note in the stream folder, not an asset: `.txt`, `.md`, `.ini`, or an
/// extensionless `README`.
pub fn is_note(stem: &str, ext: &str) -> bool {
    let ext = ext.trim_start_matches('.').to_ascii_lowercase();
    matches!(ext.as_str(), "txt" | "md" | "ini") || (ext.is_empty() && stem.eq_ignore_ascii_case("readme"))
}

/// A streamed file's stem and extension, lower case, from its name; `None`
/// with no extension or no stem.
pub fn stem_and_ext(name: &str) -> Option<(String, String)> {
    if name.chars().any(|c| c.is_control()) {
        return None;
    }
    let dot = name.rfind('.')?;
    if dot == 0 || dot + 1 >= name.len() {
        return None;
    }
    Some((name[..dot].to_ascii_lowercase(), name[dot + 1..].to_ascii_lowercase()))
}

/// What the scan found and passed over.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    pub files: usize,
    pub stream_files: usize,
    pub mounts: Vec<String>,
    pub skipped_links: usize,
    pub skipped_long: usize,
    pub skipped_invalid: usize,
    pub skipped_notes: usize,
    pub hit_limit: bool,
}

/// The loose files: key -> title path (NUL-ended).
#[derive(Debug, Default)]
pub struct Index {
    files: HashMap<Vec<u8>, Box<[u8]>>,
    /// The mounts with a file, lower case, for a quick refusal.
    mounts: HashSet<Vec<u8>>,
    longest_mount: usize,
}

impl Index {
    pub fn insert(&mut self, key: Vec<u8>, title_path: Vec<u8>) -> bool {
        if !title_path_ok(&title_path) {
            return false;
        }
        let Some(colon) = key.iter().position(|&c| c == b':') else { return false };
        self.longest_mount = self.longest_mount.max(colon);
        self.mounts.insert(key[..colon].to_vec());
        self.files.insert(key, title_path.into_boxed_slice());
        true
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// The title path (NUL-ended) that replaces the title's `raw` path, if
    /// one does. No allocation.
    pub fn lookup(&self, raw: &[u8]) -> Option<&[u8]> {
        // Most paths the title asks for are on a mount with no file of ours.
        let colon = raw.iter().take(self.longest_mount + 1).position(|&c| c == b':')?;
        let mut m = [0u8; 65];
        if colon > 64 {
            return None;
        }
        for (d, s) in m.iter_mut().zip(&raw[..colon]) {
            *d = s.to_ascii_lowercase();
        }
        if !self.mounts.contains(&m[..colon]) {
            return None;
        }
        let mut key = Key::default();
        if !normalize(raw, &mut key) {
            return None;
        }
        self.files.get(key.as_bytes()).map(|p| &p[..])
    }
}

/// A streamed file as found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Its title path, NUL-ended (`Z:\stream\pack\car.yft`).
    pub title_path: Vec<u8>,
    pub stem: String,
    pub ext: String,
}

/// Scans the mods folder `root`, whose virtual drive is `drive` (`Z:`).
pub fn scan(root: &Path, drive: &str, max_files: usize) -> (Index, Vec<Found>, Stats) {
    let mut index = Index::default();
    let mut stream = Vec::new();
    let mut stats = Stats::default();
    let mut stack: Vec<(std::path::PathBuf, Vec<String>)> = vec![(root.to_owned(), Vec::new())];
    while let Some((dir, rel)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let Ok(meta) = std::fs::symlink_metadata(e.path()) else { continue };
            let Some(name) = e.file_name().to_str().map(str::to_owned) else {
                stats.skipped_invalid += 1;
                continue;
            };
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                stats.skipped_links += 1;
                continue;
            }
            let mut parts = rel.clone();
            parts.push(name.clone());
            if meta.is_dir() {
                stack.push((e.path(), parts));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            if index.len() + stream.len() >= max_files {
                stats.hit_limit = true;
                break;
            }
            let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
            let path = title_path(drive, &refs);
            let in_stream = refs.len() >= 2 && refs[0].eq_ignore_ascii_case("stream");
            if in_stream {
                let Some((stem, ext)) = stem_and_ext(&name) else {
                    if name.eq_ignore_ascii_case("readme") {
                        stats.skipped_notes += 1;
                    } else {
                        stats.skipped_invalid += 1;
                    }
                    continue;
                };
                if is_note(&stem, &ext) {
                    stats.skipped_notes += 1;
                    continue;
                }
                if !title_path_ok(&path) {
                    stats.skipped_long += 1;
                    continue;
                }
                stream.push(Found { title_path: path, stem, ext });
                continue;
            }
            let Some(key) = key_of_relative(&refs) else {
                // A file directly in the folder (a readme): not one of ours.
                if refs.len() >= 2 {
                    stats.skipped_invalid += 1;
                }
                continue;
            };
            if path.len() - 1 > MAX_TITLE_PATH {
                stats.skipped_long += 1;
                continue;
            }
            if !index.insert(key, path) {
                stats.skipped_invalid += 1;
            }
        }
    }
    stream.sort_by(|a, b| a.title_path.cmp(&b.title_path));
    stats.files = index.len();
    stats.stream_files = stream.len();
    let mut mounts: Vec<String> = index.mounts.iter().map(|m| String::from_utf8_lossy(m).into_owned()).collect();
    mounts.sort();
    stats.mounts = mounts;
    (index, stream, stats)
}

#[cfg(windows)]
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    // FILE_ATTRIBUTE_REPARSE_POINT: junctions as well as links.
    meta.file_attributes() & 0x400 != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &std::fs::Metadata) -> bool {
    false
}

// ---------------------------------------------------------------------------------------------
// Layer 2: streamed files

/// The raw streamer's "no entry" (`RawStreamer::GetEntryIndex`).
pub const NO_RAW: u16 = 0xFFFF;
/// The title's unknown type (`GetFileTypeId`).
pub const NO_TYPE: u32 = 0xFF;
/// A streaming module's local slot mask and "no slot" (`FindSlot`, as
/// title+0x258E220 tests it: `(~idx & 0x3fffff) == 0`).
pub const SLOT_MASK: u32 = 0x3F_FFFF;
/// The title's "no streaming index" (title+0x258E220 writes it; its
/// readers mask with it).
pub const NO_STR_INDEX: u32 = 0x0FFF_FFFF;

pub fn is_no_slot(local: u32) -> bool {
    local & SLOT_MASK == SLOT_MASK
}

pub fn is_no_str_index(i: u32) -> bool {
    i & NO_STR_INDEX == NO_STR_INDEX
}

/// What the title knows a streamed asset by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Asset {
    pub type_id: u32,
    pub hash32: u32,
    pub hash64: u64,
}

/// Where an entry stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Not yet given to the raw streamer.
    Pending,
    /// The raw streamer has it; the title has no slot of ours yet.
    Bound,
    /// The raw streamer refused it, or the title would not register it.
    Failed,
    /// The title registered it in place of an archive's asset of that name.
    Intercepted,
    /// Registered by us: a new asset (or one whose archive was not mounted yet).
    Added,
    /// An existing slot, not loaded, pointed at ours.
    ReplacedLate,
    /// An existing slot already loaded: left alone.
    SkippedLoaded,
}

impl State {
    /// Whether the title's slot of this name is ours.
    pub fn owns_slot(self) -> bool {
        matches!(self, State::Intercepted | State::Added | State::ReplacedLate)
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub found: Found,
    pub raw: u16,
    pub asset: Asset,
    pub is_resource: bool,
    pub state: State,
}

impl Entry {
    /// The title path without its NUL, for the log.
    pub fn shown(&self) -> String {
        let p = &self.found.title_path;
        String::from_utf8_lossy(p.strip_suffix(&[0]).unwrap_or(p)).into_owned()
    }
}

/// The streamed files and their lookup by (type, hash).
#[derive(Debug, Default)]
pub struct Table {
    pub entries: Vec<Entry>,
    by64: HashMap<(u32, u64), usize>,
    by32: HashMap<(u32, u32), usize>,
}

impl Table {
    pub fn new(found: Vec<Found>) -> Self {
        let entries = found
            .into_iter()
            .map(|found| Entry { found, raw: NO_RAW, asset: Asset::default(), is_resource: false, state: State::Pending })
            .collect();
        Table { entries, ..Default::default() }
    }

    /// Records what the raw streamer said of entry `i`. Refused (the entry
    /// failed) without a hash, with an unknown type, or when another entry
    /// already has its name (the first in path order wins).
    pub fn bind(&mut self, i: usize, raw: u16, asset: Asset, is_resource: bool) -> Result<(), &'static str> {
        let result = if raw == NO_RAW {
            Err("the raw streamer has no entry for it")
        } else if asset.type_id >= NO_TYPE {
            Err("not a streamed file type the title knows (by its extension)")
        } else if asset.hash32 == 0 && asset.hash64 == 0 {
            Err("no name hash")
        } else if (asset.hash64 != 0 && self.by64.contains_key(&(asset.type_id, asset.hash64)))
            || (asset.hash64 == 0 && self.by32.contains_key(&(asset.type_id, asset.hash32)))
        {
            Err("another file of the stream folder has the same name and type")
        } else {
            Ok(())
        };
        let e = &mut self.entries[i];
        if result.is_err() {
            e.state = State::Failed;
            return result;
        }
        e.raw = raw;
        e.asset = asset;
        e.is_resource = is_resource;
        e.state = State::Bound;
        if asset.hash64 != 0 {
            self.by64.insert((asset.type_id, asset.hash64), i);
        }
        if asset.hash32 != 0 {
            self.by32.entry((asset.type_id, asset.hash32)).or_insert(i);
        }
        Ok(())
    }

    /// The entry for the title's asset: by its 64-bit hash first, else its
    /// 32-bit one.
    pub fn lookup(&self, a: Asset) -> Option<usize> {
        if a.type_id >= NO_TYPE {
            return None;
        }
        let i = (a.hash64 != 0)
            .then(|| self.by64.get(&(a.type_id, a.hash64)))
            .flatten()
            .or_else(|| (a.hash32 != 0).then(|| self.by32.get(&(a.type_id, a.hash32))).flatten())?;
        (self.entries[*i].raw != NO_RAW).then_some(*i)
    }

    pub fn any_bound(&self) -> bool {
        self.entries.iter().any(|e| e.raw != NO_RAW)
    }
}

/// A streaming slot the title has for a name: its module-local index and
/// its streaming index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub local: u32,
    pub str_index: u32,
}

/// The title's side, as the router needs it (the live one calls the title;
/// tests use a stand-in).
pub trait Game {
    /// The type and hashes of the asset behind an archive's `handle`.
    fn asset(&mut self, handle: u32) -> Option<Asset>;
    /// The slot the asset's module has for it (`local` is no slot when it
    /// has none); `None` while the module does not exist yet.
    fn find_slot(&mut self, asset: Asset) -> Option<Slot>;
    fn is_loaded(&mut self, str_index: u32) -> bool;
    /// The title's registration of `handle` (title+0x258E220, the original);
    /// the streaming index it gives.
    fn register(&mut self, handle: u32) -> u32;
    /// Points an existing slot at `handle` and sets its resource flag.
    fn replace(&mut self, str_index: u32, handle: u32, is_resource: bool);
}

/// What to do with the title's registration of an archive's asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Not ours: as the title asked.
    Pass,
    /// Register our file (this raw handle) in its place.
    Swap { entry: usize, raw: u32 },
    /// The title's slot of that name is already ours: return its index and
    /// leave it (the title would only look it up, or stop on a loaded one).
    Keep { entry: usize, str_index: u32 },
}

/// What happened, for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Added { entry: usize, str_index: u32 },
    ReplacedLate { entry: usize, str_index: u32 },
    SkippedLoaded { entry: usize, str_index: u32 },
    NotRegistered { entry: usize },
}

pub struct Router;

impl Router {
    /// The title is about to register `handle` (collection `handle >> 16`).
    pub fn on_register(table: &Table, game: &mut dyn Game, handle: u32) -> Decision {
        // Collection 0 is the raw streamer: our own registrations among them.
        if handle >> 16 == 0 {
            return Decision::Pass;
        }
        let Some(asset) = game.asset(handle) else { return Decision::Pass };
        let Some(i) = table.lookup(asset) else { return Decision::Pass };
        let e = &table.entries[i];
        if e.state.owns_slot()
            && let Some(slot) = game.find_slot(e.asset)
            && !is_no_slot(slot.local)
            && !is_no_str_index(slot.str_index)
        {
            return Decision::Keep { entry: i, str_index: slot.str_index };
        }
        if e.state == State::SkippedLoaded || e.state == State::Failed {
            return Decision::Pass;
        }
        Decision::Swap { entry: i, raw: u32::from(e.raw) }
    }

    /// After the title registered a swapped handle: the entry's new state.
    pub fn after_swap(table: &mut Table, entry: usize, str_index: u32) {
        table.entries[entry].state = if is_no_str_index(str_index) { State::Failed } else { State::Intercepted };
    }

    /// Gives the title every bound entry it has no slot of ours for: a new
    /// one is registered, an existing one not loaded is pointed at ours, a
    /// loaded one is left. Entries whose module does not exist yet stay
    /// bound for a later pass; whether any do is returned.
    pub fn sync(table: &mut Table, game: &mut dyn Game, events: &mut Vec<Event>) -> bool {
        let mut later = false;
        for i in 0..table.entries.len() {
            let e = &table.entries[i];
            if e.state != State::Bound {
                continue;
            }
            let (asset, raw, rsc) = (e.asset, u32::from(e.raw), e.is_resource);
            let Some(slot) = game.find_slot(asset) else {
                later = true;
                continue;
            };
            if is_no_slot(slot.local) {
                let str_index = game.register(raw);
                if is_no_str_index(str_index) {
                    table.entries[i].state = State::Failed;
                    events.push(Event::NotRegistered { entry: i });
                } else {
                    table.entries[i].state = State::Added;
                    events.push(Event::Added { entry: i, str_index });
                }
            } else if game.is_loaded(slot.str_index) {
                table.entries[i].state = State::SkippedLoaded;
                events.push(Event::SkippedLoaded { entry: i, str_index: slot.str_index });
            } else {
                game.replace(slot.str_index, raw, rsc);
                table.entries[i].state = State::ReplacedLate;
                events.push(Event::ReplacedLate { entry: i, str_index: slot.str_index });
            }
        }
        later
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(raw: &[u8]) -> Option<String> {
        let mut k = Key::default();
        normalize(raw, &mut k).then(|| String::from_utf8(k.as_bytes().to_vec()).unwrap())
    }

    #[test]
    fn virtual_paths_normalize_as_vise_does() {
        assert_eq!(key(b"common:/data/handling.meta").as_deref(), Some("common:/data/handling.meta"));
        assert_eq!(key(b"COMMON:\\DATA\\Levels\\Americas\\dlclist.xml").as_deref(), Some("common:/data/levels/americas/dlclist.xml"));
        assert_eq!(key(b"platform:///data//ui/./loose/map.xml").as_deref(), Some("platform:/data/ui/loose/map.xml"));
        assert_eq!(key(b"g:\\common.rpf").as_deref(), Some("g:/common.rpf"));
        assert_eq!(key(b"dlc_custom_01:/x64/vehicles.rpf").as_deref(), Some("dlc_custom_01:/x64/vehicles.rpf"));
        assert_eq!(key("COMMON:/Data/caf\u{e9}/MOD.xml".as_bytes()).as_deref(), Some("common:/data/caf\u{e9}/mod.xml"));
        for bad in [
            &b"common:/data/../secret.xml"[..],
            b"common:/..",
            b"common:/",
            b"no_colon/path.xml",
            b":/leading_colon.xml",
            b"bad mount:/file.xml",
            b"common:/data/bad:colon.xml",
            b"common:/data/a\0b.xml",
            b"..:/secret.xml",
            b".:/file.xml",
        ] {
            assert_eq!(key(bad), None, "{}", String::from_utf8_lossy(bad));
        }
        assert_eq!(key(&vec![b'a'; 2000]), None);
    }

    #[test]
    fn a_file_in_the_folder_is_its_first_folders_mount() {
        let k = |rel: &[&str]| key_of_relative(rel).map(|k| String::from_utf8(k).unwrap());
        assert_eq!(k(&["common", "data", "handling.meta"]).as_deref(), Some("common:/data/handling.meta"));
        assert_eq!(k(&["Platform", "Data", "Events.ymt"]).as_deref(), Some("platform:/data/events.ymt"));
        assert_eq!(k(&["g", "common.rpf"]).as_deref(), Some("g:/common.rpf"));
        assert_eq!(k(&["README.txt"]), None);
        assert_eq!(k(&["common", "..", "x"]), None);
        assert_eq!(title_path("Z:", &["common", "data", "handling.meta"]), b"Z:\\common\\data\\handling.meta\0");
    }

    #[test]
    fn lookups_find_only_served_files_whatever_the_case_and_slashes() {
        let mut ix = Index::default();
        assert!(ix.insert(b"common:/data/handling.meta".to_vec(), b"Z:\\common\\data\\handling.meta\0".to_vec()));
        assert!(!ix.insert(b"common:/data/a.meta".to_vec(), b"Z:\\common\\..\\escape.meta\0".to_vec()));
        assert!(!ix.insert(b"common:/data/b.meta".to_vec(), b"Z:\\bad\npath.meta\0".to_vec()));
        assert!(!ix.insert(b"common:/data/c.meta".to_vec(), [b"Z:\\".to_vec(), vec![b'a'; 300], vec![0]].concat()));
        let hit = &b"Z:\\common\\data\\handling.meta\0"[..];
        assert_eq!(ix.lookup(b"common:/data/handling.meta"), Some(hit));
        assert_eq!(ix.lookup(b"COMMON:\\Data\\HANDLING.meta"), Some(hit));
        assert_eq!(ix.lookup(b"common:/data/other.meta"), None);
        assert_eq!(ix.lookup(b"platform:/data/handling.meta"), None);
        assert_eq!(ix.lookup(b"Z:\\common\\data\\handling.meta"), None);
        assert_eq!(ix.lookup(b"no mount at all"), None);
        assert_eq!(ix.len(), 1);
    }

    #[test]
    fn notes_and_names_in_the_stream_folder() {
        assert_eq!(stem_and_ext("Banshee.ZFT"), Some(("banshee".into(), "zft".into())));
        assert_eq!(stem_and_ext("props.hi.ZDR"), Some(("props.hi".into(), "zdr".into())));
        assert_eq!(stem_and_ext(".hidden"), None);
        assert_eq!(stem_and_ext("README"), None);
        assert_eq!(stem_and_ext("trailing."), None);
        assert!(is_note("README", "txt"));
        assert!(is_note("notes", ".MD"));
        assert!(is_note("settings", "ini"));
        assert!(is_note("README", ""));
        assert!(!is_note("banshee", "zft"));
    }

    /// A folder of the test's own under the system's temporary folder.
    fn folder(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("larp-loosefiles-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_scan_splits_loose_files_from_streamed_ones() {
        let root = folder("scan");
        let file = |rel: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, b"x").unwrap();
        };
        file("README.txt");
        file("common/data/handling.meta");
        file("common/data/levels/americas/dlclist.xml");
        file("platform/data/events.ymt");
        file("g/common.rpf");
        file("stream/README.txt");
        file("stream/README");
        file("stream/vehicles/notes.md");
        file("stream/vehicles/overrides.ini");
        file("stream/vehicles/Banshee.ZFT");
        file("stream/vehicles/banshee.ztd");
        file("stream/weapons/rifles/w_ar_carbine.zdr");
        file("stream/noextension");
        let (ix, stream, stats) = scan(&root, "Z:", MAX_FILES);
        assert_eq!(stats.files, 4);
        assert_eq!(stats.mounts, ["common", "g", "platform"]);
        assert_eq!(stats.stream_files, 3);
        assert_eq!(stats.skipped_notes, 4);
        assert_eq!(stats.skipped_invalid, 1);
        assert_eq!(ix.lookup(b"common:/data/levels/americas/dlclist.xml"), Some(&b"Z:\\common\\data\\levels\\americas\\dlclist.xml\0"[..]));
        assert_eq!(ix.lookup(b"g:/common.rpf"), Some(&b"Z:\\g\\common.rpf\0"[..]));
        // The stream folder is never a mount of loose files.
        assert_eq!(ix.lookup(b"stream:/vehicles/banshee.zft"), None);
        let names: Vec<_> = stream.iter().map(|f| (f.stem.as_str(), f.ext.as_str())).collect();
        assert_eq!(names, [("banshee", "zft"), ("banshee", "ztd"), ("w_ar_carbine", "zdr")]);
        assert_eq!(stream[0].title_path, b"Z:\\stream\\vehicles\\Banshee.ZFT\0");
        // The limit stops the scan.
        let (_, _, stats) = scan(&root, "Z:", 2);
        assert!(stats.hit_limit);
        let _ = std::fs::remove_dir_all(&root);
        // No folder: nothing.
        let (ix, stream, _) = scan(&root, "Z:", MAX_FILES);
        assert!(ix.is_empty() && stream.is_empty());
    }

    fn found(name: &str) -> Found {
        let (stem, ext) = stem_and_ext(name).unwrap();
        Found { title_path: format!("Z:\\stream\\{name}\0").into_bytes(), stem, ext }
    }

    #[test]
    fn bound_entries_are_found_by_type_and_hash() {
        let mut t = Table::new(vec![found("banshee.zft"), found("banshee.ztd"), found("w_ar_carbine.zdr"), found("bad.zft"), found("copy.zft")]);
        let a = |type_id, hash32, hash64| Asset { type_id, hash32, hash64 };
        t.bind(0, 10, a(7, 0x1122_3344, 0xAAAA_BBBB_CCCC_DDDD), true).unwrap();
        t.bind(1, 11, a(8, 0x5566_7788, 0), true).unwrap();
        t.bind(2, 12, a(9, 0, 0x1234_5678_9ABC_DEF0), false).unwrap();
        assert!(t.bind(3, 13, a(7, 0, 0), true).is_err(), "no hash");
        assert_eq!(t.entries[3].state, State::Failed);
        assert!(t.bind(4, 14, a(7, 0x1122_3344, 0xAAAA_BBBB_CCCC_DDDD), true).is_err(), "same name and type");
        assert!(t.bind(4, NO_RAW, a(7, 1, 1), true).is_err());
        assert!(t.bind(4, 15, a(NO_TYPE, 1, 1), true).is_err());
        assert_eq!(t.lookup(a(7, 0x1122_3344, 0)), Some(0));
        assert_eq!(t.lookup(a(8, 0x1122_3344, 0)), None, "another type");
        assert_eq!(t.lookup(a(7, 0, 0xAAAA_BBBB_CCCC_DDDD)), Some(0));
        assert_eq!(t.lookup(a(9, 0, 0x1234_5678_9ABC_DEF0)), Some(2));
        // The 64-bit hash misses: the 32-bit one.
        assert_eq!(t.lookup(a(8, 0x5566_7788, 0xDEAD_BEEF_CAFE_BABE)), Some(1));
        assert!(t.any_bound());
    }

    /// The title as the router sees it.
    #[derive(Default)]
    struct Mock {
        assets: HashMap<u32, Asset>,
        slots: HashMap<(u32, u64), Slot>,
        loaded: HashSet<u32>,
        no_module: HashSet<u32>,
        registered: Vec<u32>,
        replaced: Vec<(u32, u32, bool)>,
        next: u32,
        refuse: bool,
    }

    impl Game for Mock {
        fn asset(&mut self, handle: u32) -> Option<Asset> {
            self.assets.get(&handle).copied()
        }
        fn find_slot(&mut self, a: Asset) -> Option<Slot> {
            if self.no_module.contains(&a.type_id) {
                return None;
            }
            Some(self.slots.get(&(a.type_id, a.hash64)).copied().unwrap_or(Slot { local: SLOT_MASK, str_index: NO_STR_INDEX }))
        }
        fn is_loaded(&mut self, str_index: u32) -> bool {
            self.loaded.contains(&str_index)
        }
        fn register(&mut self, handle: u32) -> u32 {
            self.registered.push(handle);
            if self.refuse {
                return NO_STR_INDEX;
            }
            self.next += 1;
            self.next
        }
        fn replace(&mut self, str_index: u32, handle: u32, rsc: bool) {
            self.replaced.push((str_index, handle, rsc));
        }
    }

    #[test]
    fn the_router_swaps_adds_replaces_and_never_touches_a_loaded_slot() {
        let a = |type_id, hash64| Asset { type_id, hash32: 0, hash64 };
        let mut t = Table::new(vec![found("mount_car.zft"), found("addon_car.zft"), found("late_tex.ztd"), found("resident_ped.zdd"), found("later.zmap")]);
        t.bind(0, 101, a(7, 0xA001), true).unwrap();
        t.bind(1, 102, a(7, 0xA002), true).unwrap();
        t.bind(2, 103, a(8, 0xA003), true).unwrap();
        t.bind(3, 104, a(9, 0xA004), false).unwrap();
        t.bind(4, 105, a(10, 0xA005), false).unwrap();
        let mut g = Mock { next: 500, ..Default::default() };
        let archive = (4 << 16) | 7;
        g.assets.insert(archive, a(7, 0xA001));
        g.assets.insert((4 << 16) | 8, a(7, 0xFFFF));
        // An archive registers the first one's name: our file in its place.
        assert_eq!(Router::on_register(&t, &mut g, archive), Decision::Swap { entry: 0, raw: 101 });
        Router::after_swap(&mut t, 0, 42);
        assert_eq!(t.entries[0].state, State::Intercepted);
        g.slots.insert((7, 0xA001), Slot { local: 3, str_index: 42 });
        // Not ours, and our own raw handles: as asked.
        assert_eq!(Router::on_register(&t, &mut g, (4 << 16) | 8), Decision::Pass);
        assert_eq!(Router::on_register(&t, &mut g, 101), Decision::Pass);
        // The other cases.
        g.slots.insert((8, 0xA003), Slot { local: 5, str_index: 77 });
        g.slots.insert((9, 0xA004), Slot { local: 6, str_index: 88 });
        g.loaded.insert(88);
        g.no_module.insert(10);
        let mut events = Vec::new();
        assert!(Router::sync(&mut t, &mut g, &mut events), "the zmap's module comes later");
        assert_eq!(
            events,
            [
                Event::Added { entry: 1, str_index: 501 },
                Event::ReplacedLate { entry: 2, str_index: 77 },
                Event::SkippedLoaded { entry: 3, str_index: 88 },
            ]
        );
        assert_eq!(g.registered, [102]);
        assert_eq!(g.replaced, [(77, 103, true)]);
        assert_eq!(t.entries[4].state, State::Bound);
        g.slots.insert((7, 0xA002), Slot { local: 9, str_index: 501 });
        // An archive mounted after we added the name: the title keeps ours
        // (and never reaches its stop on a loaded slot).
        g.assets.insert((5 << 16) | 1, a(7, 0xA002));
        g.loaded.insert(501);
        assert_eq!(Router::on_register(&t, &mut g, (5 << 16) | 1), Decision::Keep { entry: 1, str_index: 501 });
        // The same for the one swapped at its archive's mount.
        assert_eq!(Router::on_register(&t, &mut g, archive), Decision::Keep { entry: 0, str_index: 42 });
        // A loaded slot we left: as asked.
        g.assets.insert((5 << 16) | 2, a(9, 0xA004));
        assert_eq!(Router::on_register(&t, &mut g, (5 << 16) | 2), Decision::Pass);
        // The module now exists; the title refuses the file (its resource version, say).
        g.no_module.clear();
        g.refuse = true;
        events.clear();
        assert!(!Router::sync(&mut t, &mut g, &mut events));
        assert_eq!(events, [Event::NotRegistered { entry: 4 }]);
        assert_eq!(t.entries[4].state, State::Failed);
        // A refused swap fails the entry.
        Router::after_swap(&mut t, 2, NO_STR_INDEX);
        assert_eq!(t.entries[2].state, State::Failed);
    }

    #[test]
    fn the_titles_sentinels() {
        assert!(is_no_slot(0x3F_FFFF));
        assert!(is_no_slot(0xFFFF_FFFF));
        assert!(!is_no_slot(5));
        assert!(is_no_str_index(0x0FFF_FFFF));
        assert!(is_no_str_index(0xFFFF_FFFF));
        assert!(!is_no_str_index(42));
    }
}
