//! FUSE filesystem: POSIX operations translated to OBS objects.
//!
//! Backup-first semantics (the user's stated use case: drop backup files
//! into the mounted folder):
//! * `create`/`write` never PUT on every write. Writes go to a local
//!   staging file and are uploaded once, on `flush`/`fsync`/`release`
//!   (close). Small files use a single PUT, files at/above the multipart
//!   threshold use multipart upload.
//! * `read` is a Range GET, so a backup can be verified with `cat`/`sha256sum`
//!   without downloading the whole object first (except write-mode opens,
//!   which stage the full object for read-modify-write).
//! * OBS objects are immutable: there is no in-place append. `rename` is
//!   Copy+Delete and is not atomic. Unix attributes live in object metadata.
//!
//! fuser calls the Filesystem trait through `&self`, so all mutable
//! namespace and writable state are protected by one Mutex. Namespace
//! transactions remain serialized. Reads, statfs, readdir, readlink, open
//! metadata/staging downloads, and writebacks (flush/fsync/release/truncate)
//! release the mutex during network requests; same-inode writers wait for
//! in-flight staging or writeback to finish.
//! Upload workers stream independent file ranges with bounded memory.

use crate::obs::{ObsClient, ObsError, UnixMeta};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use bytes::Bytes;
use fuser::{
    AccessFlags, BsdFileFlags, Errno, FileAttr, FileType, Filesystem, FopenFlags, Generation,
    INodeNo, LockOwner, OpenAccMode, OpenFlags, Owner, RenameFlags, ReplyAttr, ReplyCreate,
    ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite,
    ReplyXattr, Request, TimeOrNow, WriteFlags,
};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

const TTL: Duration = Duration::from_secs(1);
/// Extra bytes fetched beyond what a read asked for, so the kernel's next few
/// 128 KiB reads hit the local window instead of the network. 1 MiB is eight
/// kernel read chunks: enough to matter, small enough not to waste bandwidth
/// on a seek-heavy workload.
const READ_AHEAD_BYTES: u64 = 1024 * 1024;
/// How long a statfs answer is reused before asking OBS again. `df` is often
/// polled by monitoring every few seconds and each miss costs two requests.
const USAGE_TTL: Duration = Duration::from_secs(60);
/// How long a cached object attribute survives before a HEAD refresh is
/// required. Short on purpose: external clients can change objects at any
/// time, and a longer window makes their writes invisible to this mount.
const META_TTL: Duration = Duration::from_secs(5);
/// Capacity reported when the bucket has no quota configured. It is not a
/// real limit -- it only keeps tools that precheck free space from treating
/// the mount as full.
///
/// Matches Huawei's own obsfs, which fills `f_blocks`/`f_bfree`/`f_bavail`
/// with `0xFFFFFFFF` blocks of 4096 bytes and comments "S3 doesn't have a real
/// concept of filesystem size/limits" (src/s3fs_operations.cpp:3109).
/// Aligning with the vendor keeps `df` output recognizable to anyone who has
/// used obsfs, and 16 TiB is the ceiling they settled on.
const OBSFS_SYNTHETIC_BLOCKS: u64 = 0xFFFF_FFFF;
const STATFS_BLOCK_SIZE: u32 = 4096;
const SYNTHETIC_TOTAL: u64 = OBSFS_SYNTHETIC_BLOCKS * STATFS_BLOCK_SIZE as u64;
/// OBS object keys are limited to 1023 bytes; obsfs uses NAME_MAX (255)
/// because it also serves generic S3 endpoints. Reporting the real key limit
/// keeps `getconf NAME_MAX` honest for tools that check it.
const STATFS_NAME_MAX: u32 = 1023;
const ROOT_INO: u64 = 1;

#[derive(Clone)]
struct CachedMeta {
    size: u64,
    is_dir: bool,
    mtime: SystemTime,
    expires: Instant,
    /// Attributes read from object metadata. External objects without Unix
    /// attributes are shown with defaults.
    unix: Option<UnixAttrs>,
    /// All non-Unix object metadata, including xattrs and symlink targets.
    extra_meta: Vec<(String, String)>,
    system_meta: Vec<(String, String)>,
}

/// Cached ownership and mode; CachedMeta::mtime is the only timestamp copy.
#[derive(Clone, Copy)]
struct UnixAttrs {
    mode: u32,
    uid: u32,
    gid: u32,
}

impl From<UnixMeta> for UnixAttrs {
    fn from(value: UnixMeta) -> Self {
        Self {
            mode: value.mode,
            uid: value.uid,
            gid: value.gid,
        }
    }
}

impl CachedMeta {
    fn created(mode: u32, owner: Owner) -> Self {
        let is_dir = mode & libc::S_IFMT == libc::S_IFDIR;
        Self {
            unix: Some(UnixAttrs {
                mode,
                uid: owner.uid,
                gid: owner.gid,
            }),
            ..synthetic_meta(if is_dir { 4096 } else { 0 }, is_dir, SystemTime::now())
        }
    }

    fn apply_unix(
        &mut self,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        mtime: Option<TimeOrNow>,
        fallback_uid: u32,
        fallback_gid: u32,
    ) {
        let base = self.unix.unwrap_or(UnixAttrs {
            mode: if self.is_dir {
                libc::S_IFDIR | 0o755
            } else {
                libc::S_IFREG | 0o644
            },
            uid: fallback_uid,
            gid: fallback_gid,
        });
        self.unix = Some(UnixAttrs {
            mode: mode
                .map(|m| (base.mode & libc::S_IFMT) | (m & 0o7777))
                .unwrap_or(base.mode),
            uid: uid.unwrap_or(base.uid),
            gid: gid.unwrap_or(base.gid),
        });
        if let Some(time) = mtime {
            self.mtime = match time {
                TimeOrNow::Now => SystemTime::now(),
                TimeOrNow::SpecificTime(t) => t,
            };
        }
        self.expires = Instant::now() + META_TTL;
    }

    fn headers(&self) -> Result<Vec<(String, String)>, ObsError> {
        let mut headers: Vec<_> = self
            .extra_meta
            .iter()
            .map(|(k, v)| (xattr_header_key(k), v.clone()))
            .collect();
        if let Some(unix) = self.unix {
            headers.extend(crate::obs::unix_meta_headers(UnixMeta {
                mode: unix.mode,
                uid: unix.uid,
                gid: unix.gid,
                mtime: unix_seconds(self.mtime),
            }));
        }
        headers.extend(self.system_meta.clone());
        crate::obs::validate_metadata(&headers)?;
        Ok(headers)
    }
}

/// A span of an object fetched ahead of demand.
struct ReadWindow {
    start: u64,
    // Retain the HTTP response buffer without copying its contents.
    data: Bytes,
}

impl ReadWindow {
    /// Serve only a complete request. A short FUSE reply before EOF can make
    /// the kernel fill the remainder with zeros and corrupt cached file data.
    fn slice(&self, offset: u64, size: usize) -> Option<&[u8]> {
        let from = usize::try_from(offset.checked_sub(self.start)?).ok()?;
        self.data.get(from..from.checked_add(size)?)
    }
}

#[derive(Default)]
struct OpenFile {
    ino: u64,
    etag: Option<String>,
    /// Read-ahead window: the last Range GET result, kept so the following
    /// reads of the same region are served locally.
    ///
    /// The kernel reads FUSE in 128 KiB chunks, so reading a 20 MiB object
    /// meant 160 sequential HTTP round-trips through a global mutex. Fetching
    /// a larger window per request cuts that by an order of magnitude at the
    /// cost of transferring at most one window of extra data.
    window: Option<ReadWindow>,
    /// Size of the remote object, resolved once when the handle is opened.
    ///
    /// Without this, every `read` did a HEAD before its Range GET: the kernel
    /// issues 128 KiB reads, so reading a 20 MiB file cost 160 GETs plus 160
    /// extra HEADs and ran at a fraction of the achievable throughput.
    size: Option<u64>,
}

#[derive(Default)]
struct FileState {
    path: Option<String>,
    detached: Option<CachedMeta>,
    staged: bool,
    pending: bool,
    reported_failure: bool,
    busy: bool,
    /// Cached write handle on the staging file. FUSE writes arrive in 128 KiB
    /// chunks, and reopening the file for every chunk costs two syscalls plus
    /// a metadata read per write. The handle is positioned per write via
    /// `write_all_at`, so no seek state is shared, and it is dropped whenever
    /// the staging file must disappear (release, detach, reclaim).
    writer: Option<File>,
}

struct Inner {
    client: ObsClient,
    staging_dir: PathBuf,
    upload: crate::obs::UploadTuning,
    next_ino: u64,
    files: HashMap<u64, FileState>,
    path_to_ino: HashMap<String, u64>,
    meta_cache: HashMap<String, CachedMeta>,
    open_files: HashMap<u64, OpenFile>,
    next_fh: u64,
    lookups: HashMap<u64, u64>,
    directories: HashMap<u64, Directory>,
    min_free_space: u64,
    cache_limit: usize,
    last_reclaim: Instant,
    /// Cached answer for statfs; `df` is cheap to call and usually polled by
    /// monitoring, so the bucket is queried at most once per TTL instead of
    /// once per request.
    usage_cache: Option<(Instant, UsageSnapshot)>,
}

struct Directory {
    ino: u64,
    entries: Option<Vec<(String, FileType)>>,
}

/// Pick what to report from what OBS can tell us. Split out from the query
/// path so the decision (and the 0-means-unlimited rule) is unit-testable.
fn decide_usage(used: u64, quota: Option<u64>) -> UsageSnapshot {
    match quota.filter(|q| *q > 0) {
        Some(quota) => UsageSnapshot {
            // A bucket can exceed its quota (writes start failing rather than
            // stored data shrinking), so never report used > total.
            total: quota.max(used),
            used,
            quota: Some(quota),
        },
        None => UsageSnapshot {
            total: SYNTHETIC_TOTAL,
            used,
            quota: None,
        },
    }
}

/// What `statfs` reports, in bytes, plus the real configured quota (if any)
/// so transient quota query failures can retain it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UsageSnapshot {
    total: u64,
    used: u64,
    /// Configured bucket quota (> 0); `None` means `total` is synthetic.
    quota: Option<u64>,
}

pub struct ObsFs {
    inner: Mutex<Inner>,
    io_done: Condvar,
    /// Clone of the client for paths that must not hold the global lock
    /// across a network round-trip (see `read`).
    client: ObsClient,
}

/// Read a complete range, or stop at EOF, without a separate seek syscall.
fn read_staging(staging: &Path, offset: u64, size: u32) -> std::io::Result<Vec<u8>> {
    let file = File::open(staging)?;
    let mut buf = vec![0u8; size as usize];
    let mut read = 0;
    while read < buf.len() {
        match file.read_at(&mut buf[read..], offset + read as u64) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    buf.truncate(read);
    Ok(buf)
}

fn not_found(path: &str) -> ObsError {
    ObsError::Http {
        status: 404,
        method: "HEAD".into(),
        path: path.into(),
        body: String::new(),
    }
}

fn reply_xattr(reply: ReplyXattr, size: u32, data: &[u8]) {
    if size == 0 {
        reply.size(data.len() as u32);
    } else if (size as usize) < data.len() {
        reply.error(Errno::ERANGE);
    } else {
        reply.data(data);
    }
}

fn obs_err(e: ObsError) -> Errno {
    errno_for_obs(&e)
}

/// Map an OBS error to an errno without needing `&Inner`.
fn errno_for_obs(e: &ObsError) -> Errno {
    match e {
        ObsError::Http { status: 403, .. } => Errno::EACCES,
        ObsError::Http { status: 404, .. } => Errno::ENOENT,
        ObsError::Http { status: 412, .. } => Errno::ESTALE,
        ObsError::Io(e) => Errno::from_i32(e.raw_os_error().unwrap_or(libc::EIO)),
        _ => Errno::EIO,
    }
}

fn xattr_key(name: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let prefix = crate::obs::meta_keys::XATTR_PREFIX;
    let mut key = String::with_capacity(prefix.len() + name.len() * 2);
    key.push_str(prefix);
    for &byte in name {
        key.push(HEX[(byte >> 4) as usize] as char);
        key.push(HEX[(byte & 15) as usize] as char);
    }
    key
}

fn xattr_name_from_key(key: &str) -> Option<Vec<u8>> {
    let encoded = key.strip_prefix(crate::obs::meta_keys::XATTR_PREFIX)?;
    let (pairs, remainder) = encoded.as_bytes().as_chunks::<2>();
    if pairs.is_empty() || !remainder.is_empty() {
        return None;
    }
    let digit = |b| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    pairs
        .iter()
        .map(|&[hi, lo]| {
            let byte = digit(hi)? << 4 | digit(lo)?;
            (byte != 0).then_some(byte)
        })
        .collect()
}

/// Cache stores xattr keys without the header prefix (that is how HEAD returns
/// them, minus `x-obs-meta-`); outgoing metadata needs the full header name.
fn xattr_header_key(key: &str) -> String {
    format!("x-obs-meta-{key}")
}

fn parent_path(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn file_name(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

fn dir_prefix(path: &str) -> String {
    if path.is_empty() {
        String::new()
    } else {
        format!("{path}/")
    }
}

/// Build the cache entry for an object we just HEADed.
fn cached_from_meta(meta: &crate::obs::ObjectMeta, is_dir: bool) -> CachedMeta {
    CachedMeta {
        size: meta.size,
        is_dir,
        mtime: meta
            .unix
            .map(|u| unix_time(u.mtime))
            .or_else(|| {
                meta.last_modified
                    .as_deref()
                    .and_then(|v| httpdate::parse_http_date(v).ok())
            })
            .unwrap_or(SystemTime::UNIX_EPOCH),
        expires: Instant::now() + META_TTL,
        unix: meta.unix.map(Into::into),
        system_meta: meta.system_meta.clone(),
        extra_meta: meta
            .x_obs_meta
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "mode" | "uid" | "gid" | "mtime"))
            .cloned()
            .collect(),
    }
}

/// Cache entry for something we know exists but have no object metadata for:
/// a directory (real or implied by a key prefix) or a freshly staged file.
fn synthetic_meta(size: u64, is_dir: bool, mtime: SystemTime) -> CachedMeta {
    CachedMeta {
        size,
        is_dir,
        mtime,
        expires: Instant::now() + META_TTL,
        unix: None,
        extra_meta: Vec::new(),
        system_meta: Vec::new(),
    }
}

fn unix_time(seconds: i64) -> SystemTime {
    if seconds >= 0 {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds as u64)
    } else {
        SystemTime::UNIX_EPOCH - Duration::from_secs(seconds.unsigned_abs())
    }
}

fn unix_seconds(time: SystemTime) -> i64 {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

impl ObsFs {
    pub fn new(client: ObsClient, staging_dir: PathBuf, upload: crate::obs::UploadTuning) -> Self {
        Self {
            client: client.clone(),
            io_done: Condvar::new(),
            inner: Mutex::new(Inner {
                client,
                staging_dir,
                upload,
                next_ino: 2,
                files: HashMap::new(),
                path_to_ino: HashMap::new(),
                meta_cache: HashMap::new(),
                open_files: HashMap::new(),
                next_fh: 1,
                lookups: HashMap::new(),
                directories: HashMap::new(),
                min_free_space: 64 * 1024 * 1024,
                cache_limit: 10_000,
                last_reclaim: Instant::now(),
                usage_cache: None,
            }),
        }
    }
    pub fn with_limits(self, min_free_space: u64, cache_limit: usize) -> Self {
        {
            let mut inner = self.inner.lock().unwrap();
            inner.min_free_space = min_free_space;
            inner.cache_limit = cache_limit;
        }
        self
    }
}

impl Drop for ObsFs {
    fn drop(&mut self) {
        if let Ok(inner) = self.inner.get_mut() {
            // Only remove an empty session directory. Pending recovery data
            // and files left by interrupted operations must survive exit.
            let _ = fs::remove_dir(&inner.staging_dir);
        }
    }
}

impl Inner {
    fn ensure_space(&self, growth: u64) -> Result<(), ObsError> {
        if growth == 0 {
            return Ok(());
        }
        let path = std::ffi::CString::new(self.staging_dir.as_os_str().as_bytes())
            .map_err(|e| ObsError::Other(e.to_string()))?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let stat = unsafe { stat.assume_init() };
        let free = stat.f_bavail.saturating_mul(stat.f_frsize);
        if free < growth.saturating_add(self.min_free_space) {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSPC).into());
        }
        Ok(())
    }

    fn maybe_reclaim(&mut self) {
        // Avoid scanning the entire inode table on every lookup in a large tree.
        if self.last_reclaim.elapsed() >= Duration::from_secs(1) {
            self.reclaim();
        }
    }

    fn is_staged(&self, ino: u64) -> bool {
        self.files.get(&ino).is_some_and(|f| f.staged)
    }

    fn is_path_staged(&self, path: &str) -> bool {
        self.path_to_ino
            .get(path)
            .is_some_and(|ino| self.is_staged(*ino))
    }

    fn alloc_fh(&mut self) -> u64 {
        let fh = self.next_fh;
        self.next_fh += 1;
        fh
    }

    fn open_handle(&mut self, open: OpenFile) -> fuser::FileHandle {
        let fh = self.alloc_fh();
        self.open_files.insert(fh, open);
        fuser::FileHandle(fh)
    }

    fn reclaim(&mut self) {
        self.last_reclaim = Instant::now();
        let pinned: HashSet<u64> = self
            .open_files
            .values()
            .map(|f| f.ino)
            .chain(self.directories.values().map(|d| d.ino))
            // Every entry left in `lookups` is positive: `forget` removes it
            // as soon as the kernel's count reaches zero.
            .chain(self.lookups.keys().copied())
            .collect();
        let removable: Vec<_> = self
            .files
            .iter()
            .filter(|(ino, file)| {
                !pinned.contains(ino) && !file.busy && !file.pending && !file.staged
            })
            .map(|(ino, file)| (*ino, file.path.clone()))
            .collect();
        for (ino, path) in removable {
            self.files.remove(&ino);
            if let Some(path) = path
                && self.path_to_ino.get(&path) == Some(&ino)
            {
                self.path_to_ino.remove(&path);
            }
        }
        if self.meta_cache.len() > self.cache_limit {
            let mut candidates: Vec<_> = self
                .meta_cache
                .iter()
                .filter(|(p, _)| !self.is_path_staged(p))
                .map(|(p, m)| (m.expires, p.clone()))
                .collect();
            candidates.sort_unstable_by_key(|(at, _)| *at);
            let remove = self.meta_cache.len().saturating_sub(self.cache_limit);
            for (_, path) in candidates.into_iter().take(remove) {
                self.meta_cache.remove(&path);
            }
        }
    }

    /// Preserve bytes for open handles before unlink or replacement. Only
    /// detach after the remote operation succeeds; failure leaves the name live.
    fn prepare_detach(&mut self, path: &str) -> Result<(), ObsError> {
        let Some(ino) = self.path_to_ino.get(path).copied() else {
            return Ok(());
        };
        if self.is_open(ino) {
            self.stage_existing(ino, path, false)?;
        }
        Ok(())
    }

    fn path(&self, ino: &u64) -> Option<&String> {
        self.files.get(ino)?.path.as_ref()
    }

    /// Path of a directory inode; the root maps to the empty key prefix.
    fn directory_path(&self, ino: INodeNo) -> Option<&str> {
        if ino == INodeNo::ROOT {
            Some("")
        } else {
            self.path(&ino.0).map(String::as_str)
        }
    }

    fn child_path(&self, parent: INodeNo, name: &OsStr) -> Result<String, Errno> {
        let parent_path = self.directory_path(parent).ok_or(Errno::ENOENT)?;
        let name = name.to_str().ok_or(Errno::EINVAL)?;
        Ok(join_path(parent_path, name))
    }

    fn detached_attr(&self, req: &Request, ino: u64, meta: &CachedMeta) -> Result<FileAttr, Errno> {
        let mut attr = self.attr_with_meta(
            req,
            ino,
            FileType::RegularFile,
            meta.size,
            meta.mtime,
            Some(meta),
        )?;
        attr.nlink = 0;
        Ok(attr)
    }

    fn resolve_attr(&mut self, req: &Request, path: &str) -> Result<FileAttr, Errno> {
        let (ino, is_dir, size, mtime) = self
            .resolve(path)
            .map_err(|e| errno_for_obs(&e))?
            .ok_or(Errno::ENOENT)?;
        let kind = if is_dir {
            FileType::Directory
        } else {
            FileType::RegularFile
        };
        self.attr_with_meta(req, ino, kind, size, mtime, self.meta_cache.get(path))
    }

    fn detach_path(&mut self, path: &str) {
        let meta = self.meta_cache.remove(path);
        if let Some(ino) = self.path_to_ino.remove(path) {
            if let Some(file) = self.files.get_mut(&ino) {
                file.path = None;
                file.detached = meta;
                file.pending = false;
                file.reported_failure = false;
                file.writer = None;
            }
            // The name is gone, so there is nothing left to upload to: drop
            // the recovery record too. The staged bytes stay while handles
            // are open, and release_staging removes them after the last one.
            let _ = fs::remove_file(self.staging_path(ino).with_extension("yaml"));
            self.release_staging(ino);
        }
    }

    fn rename_path(&mut self, old: &str, new: &str, flags: u32) -> Result<(), ObsError> {
        let error = |code| ObsError::Io(std::io::Error::from_raw_os_error(code));
        if flags & !libc::RENAME_NOREPLACE != 0 {
            return Err(error(libc::EOPNOTSUPP));
        }
        if old == new {
            return Ok(());
        }
        if new.starts_with(&dir_prefix(old)) {
            return Err(error(libc::EINVAL));
        }
        let (_, is_dir, _, _) = self.resolve(old)?.ok_or_else(|| error(libc::ENOENT))?;
        let destination = self.resolve(new)?;
        if destination.is_some() && flags & libc::RENAME_NOREPLACE != 0 {
            return Err(error(libc::EEXIST));
        }
        if let Some((_, dest_dir, _, _)) = destination {
            if is_dir != dest_dir {
                return Err(error(if is_dir { libc::ENOTDIR } else { libc::EISDIR }));
            }
            if dest_dir {
                let prefix = dir_prefix(new);
                let page = self.client.list_dir(&prefix)?;
                if page.keys.iter().any(|key| *key != prefix)
                    || !page.prefixes.is_empty()
                    || self
                        .path_to_ino
                        .keys()
                        .any(|p| p.starts_with(&prefix) && self.is_path_staged(p))
                {
                    return Err(error(libc::ENOTEMPTY));
                }
            }
        }
        // Publish any local source data first, including files still open.
        let prefix = dir_prefix(old);
        let staged: Vec<_> = self
            .path_to_ino
            .iter()
            .filter(|(p, _)| p.as_str() == old || (is_dir && p.starts_with(&prefix)))
            .filter(|(_, ino)| self.files.get(ino).is_some_and(|f| f.pending))
            .map(|(p, _)| p.clone())
            .collect();
        for key in staged {
            self.upload_staged_path(&key)?;
        }
        if !is_dir {
            self.prepare_detach(new)?;
        }
        let keys = if is_dir {
            self.client.list_all_keys(&prefix)?
        } else {
            vec![old.to_string()]
        };
        // Keep every source until all copies have succeeded.
        for key in &keys {
            let target = if is_dir {
                format!("{new}{}", &key[old.len()..])
            } else {
                new.to_string()
            };
            self.client.copy_object(key, &target)?;
        }
        for key in &keys {
            if let Err(e) = self.client.delete_object(key) {
                tracing::error!(old, new, stranded_key=%key, error=%e, "rename copied but could not delete source; both exist");
            }
        }
        if destination.is_some() {
            self.detach_path(new);
        }
        self.remap_subtree(old, new);
        Ok(())
    }

    fn alloc_ino(&mut self, path: &str) -> u64 {
        if let Some(&ino) = self.path_to_ino.get(path) {
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.files.insert(
            ino,
            FileState {
                path: Some(path.to_string()),
                ..FileState::default()
            },
        );
        self.path_to_ino.insert(path.to_string(), ino);
        ino
    }

    fn forget_subtree(&mut self, path: &str) {
        let prefix = format!("{path}/");
        let doomed: Vec<String> = self
            .path_to_ino
            .keys()
            .filter(|p| *p == path || p.starts_with(&prefix))
            .cloned()
            .collect();
        for p in doomed {
            if let Some(ino) = self.path_to_ino.remove(&p) {
                self.files.remove(&ino);
            }
            self.meta_cache.remove(&p);
        }
    }

    fn is_open(&self, ino: u64) -> bool {
        self.open_files.values().any(|f| f.ino == ino)
    }

    /// Reuse the open file for positional writes.
    fn staging_writer(&mut self, ino: u64) -> std::io::Result<&File> {
        let staging = self.staging_path(ino);
        let state = self
            .files
            .get_mut(&ino)
            .ok_or_else(|| std::io::Error::other("missing file state for staging writer"))?;
        match state.writer {
            Some(ref writer) => Ok(writer),
            None => Ok(state
                .writer
                .insert(OpenOptions::new().write(true).open(staging)?)),
        }
    }

    fn truncate_staging(&self, ino: u64, size: u64) -> std::io::Result<()> {
        if let Some(writer) = self.files.get(&ino).and_then(|state| state.writer.as_ref()) {
            return writer.set_len(size);
        }
        // A path-based truncate may never have an open handle to release.
        OpenOptions::new()
            .write(true)
            .open(self.staging_path(ino))?
            .set_len(size)
    }

    fn release_staging(&mut self, ino: u64) {
        if self.is_open(ino) {
            return;
        }
        if let Some(state) = self.files.get_mut(&ino) {
            state.writer = None;
            if state.pending || state.busy || !state.staged {
                return;
            }
            state.staged = false;
        } else {
            return;
        }
        let staging = self.staging_path(ino);
        let _ = fs::remove_file(&staging);
        let _ = fs::remove_file(staging.with_extension("yaml"));
    }

    /// Move every inode/meta entry under `old` to `new`, keeping the inode
    /// numbers stable.
    ///
    /// A successful rename must NOT drop the inode mapping for the new path:
    /// the kernel keeps using the inode numbers it already handed out, and a
    /// forgotten inode makes the next `open`/`getattr` fail with ENOENT
    /// without a single request reaching the backend (the classic
    /// `mv a b && cat b` breakage). The inode follows the object instead.
    fn remap_subtree(&mut self, old: &str, new: &str) {
        let old_prefix = format!("{old}/");
        let successors: Vec<String> = self
            .path_to_ino
            .keys()
            .filter(|p| *p == old || p.starts_with(&old_prefix))
            .cloned()
            .collect();
        for old_path in successors {
            let Some(ino) = self.path_to_ino.remove(&old_path) else {
                continue;
            };
            let new_path = if old_path == old {
                new.to_string()
            } else {
                format!("{new}{}", &old_path[old.len()..])
            };
            if let Some(file) = self.files.get_mut(&ino) {
                file.path = Some(new_path.clone());
            }
            self.path_to_ino.insert(new_path.clone(), ino);
            if let Some(c) = self.meta_cache.remove(&old_path) {
                self.meta_cache.insert(new_path.clone(), c);
            }
            if self.is_staged(ino)
                && let Err(e) = self.save_recovery(ino, &new_path)
            {
                let staging = self.staging_path(ino);
                tracing::error!(error = %e, path = %staging.display(), key = %new_path, "could not update recovery mapping after rename");
            }
        }
        self.meta_cache.remove(old);
    }

    fn staging_path(&self, ino: u64) -> PathBuf {
        self.staging_dir.join(format!("ino-{ino}"))
    }

    /// External objects without Unix attributes use 0755/0644 and the
    /// requesting user as their owner.
    fn attr_with_meta(
        &self,
        req: &Request,
        ino: u64,
        kind: FileType,
        size: u64,
        mtime: SystemTime,
        cached: Option<&CachedMeta>,
    ) -> Result<FileAttr, Errno> {
        let unix = cached.and_then(|c| c.unix);
        // A persisted mtime wins over the caller-supplied one: `resolve`
        // reports "now" for anything it synthesized (staging files,
        // directories), which would otherwise mask `touch -d`.
        let mtime = cached.map_or(mtime, |c| c.mtime);
        let kind = match unix.map(|u| u.mode & libc::S_IFMT) {
            Some(m) if m == libc::S_IFLNK => FileType::Symlink,
            _ => kind,
        };
        let default_perm = if kind == FileType::Directory {
            0o755
        } else if kind == FileType::Symlink {
            0o777
        } else {
            0o644
        };
        Ok(FileAttr {
            ino: INodeNo(ino),
            size,
            blocks: size.div_ceil(512),
            atime: mtime,
            mtime,
            ctime: mtime,
            crtime: mtime,
            kind,
            perm: unix
                .map(|u| (u.mode & 0o7777) as u16)
                .unwrap_or(default_perm),
            nlink: if kind == FileType::Directory { 2 } else { 1 },
            uid: unix.map(|u| u.uid).or(req.uid()).ok_or(Errno::EIO)?,
            gid: unix.map(|u| u.gid).or(req.gid()).ok_or(Errno::EIO)?,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }

    fn staging_size(&self, path: &str) -> Option<u64> {
        let ino = *self.path_to_ino.get(path)?;
        if !self.is_staged(ino) {
            return None;
        }
        fs::metadata(self.staging_path(ino)).ok().map(|m| m.len())
    }

    fn object_key(&self, path: &str) -> String {
        if self.meta_cache.get(path).is_some_and(|m| m.is_dir) {
            dir_prefix(path)
        } else {
            path.to_string()
        }
    }

    fn inode_meta(&mut self, ino: u64) -> Result<(String, &CachedMeta), Errno> {
        let path = self.path(&ino).cloned().ok_or(Errno::ENOENT)?;
        self.ensure_meta(&path).map_err(obs_err)?;
        let meta = self.meta_cache.get(&path).ok_or(Errno::EIO)?;
        Ok((path, meta))
    }

    fn ensure_meta(&mut self, path: &str) -> Result<&CachedMeta, ObsError> {
        let has_local_meta = self.is_path_staged(path) && self.meta_cache.contains_key(path);
        let fresh = self
            .meta_cache
            .get(path)
            .is_some_and(|m| m.expires > Instant::now());
        if !has_local_meta && !fresh && self.resolve(path)?.is_none() {
            return Err(not_found(path));
        }
        self.meta_cache
            .get(path)
            .ok_or_else(|| ObsError::Other(format!("missing metadata for {path}")))
    }

    fn check_stage_meta(
        &mut self,
        ino: u64,
        meta: &crate::obs::ObjectMeta,
        truncate: bool,
    ) -> Result<(), ObsError> {
        if !truncate
            && self
                .open_files
                .values()
                .filter(|f| f.ino == ino)
                .any(|f| f.etag.is_some() && f.etag != meta.etag)
        {
            return Err(std::io::Error::from_raw_os_error(libc::ESTALE).into());
        }
        self.ensure_space(if truncate { 0 } else { meta.size })?;
        // The staging file is about to be created or replaced; a cached
        // writer from a previous generation must not survive that.
        if let Some(state) = self.files.get_mut(&ino) {
            state.writer = None;
        }
        Ok(())
    }

    fn finish_stage(&mut self, ino: u64, path: &str, meta: &crate::obs::ObjectMeta) {
        if let Some(state) = self.files.get_mut(&ino) {
            state.staged = true;
        }
        self.meta_cache
            .insert(path.into(), cached_from_meta(meta, false));
        // Readers opened before the writer must follow the shared copy too.
        for open in self.open_files.values_mut().filter(|f| f.ino == ino) {
            open.window = None;
        }
    }

    /// Fetch before publishing staging. Any HEAD/GET failure leaves no file
    /// that could later be mistaken for a complete writable copy.
    fn stage_existing(
        &mut self,
        ino: u64,
        path: &str,
        truncate: bool,
    ) -> Result<PathBuf, ObsError> {
        let staging = self.staging_path(ino);
        if self.is_staged(ino) {
            return Ok(staging);
        }
        let meta = self
            .client
            .head_object(path)?
            .ok_or_else(|| not_found(path))?;
        self.check_stage_meta(ino, &meta, truncate)?;
        if truncate {
            File::create(&staging)?;
        } else {
            self.client.download_to(path, &staging, &meta)?;
        }
        self.finish_stage(ino, path, &meta);
        Ok(staging)
    }

    fn metadata_headers(&self, path: &str) -> Result<Vec<(String, String)>, ObsError> {
        self.meta_cache
            .get(path)
            .ok_or_else(|| ObsError::Other(format!("missing metadata for {path}")))?
            .headers()
    }

    /// A durable sidecar makes retained data identifiable after a restart.
    /// It contains no credentials and is inside the private session directory.
    fn save_recovery(&self, ino: u64, path: &str) -> Result<Vec<(String, String)>, ObsError> {
        #[derive(serde::Serialize)]
        struct Recovery<'a> {
            endpoint: &'a str,
            bucket: &'a str,
            key: &'a str,
            metadata: &'a [(String, String)],
        }
        let metadata = self.metadata_headers(path)?;
        let record = Recovery {
            endpoint: self.client.endpoint(),
            bucket: self.client.bucket(),
            key: path,
            metadata: &metadata,
        };
        crate::persist::write_yaml(&self.staging_path(ino).with_extension("yaml"), &record)?;
        Ok(metadata)
    }

    /// Mark a staged file as needing upload, writing its recovery record.
    fn mark_pending(&mut self, ino: u64, path: &str) -> Result<(), ObsError> {
        if self.files.get(&ino).is_some_and(|f| f.pending) {
            return Ok(());
        }
        self.save_recovery(ino, path)?;
        self.files
            .get_mut(&ino)
            .ok_or_else(|| ObsError::Other("missing file state".into()))?
            .pending = true;
        Ok(())
    }

    fn create_staged(
        &mut self,
        path: &str,
        mode: u32,
        umask: u32,
        owner: Owner,
    ) -> Result<u64, ObsError> {
        let existed = self.path_to_ino.contains_key(path);
        let ino = self.alloc_ino(path);
        let staging = self.staging_path(ino);
        let previous_meta = self.meta_cache.insert(
            path.to_string(),
            CachedMeta::created(libc::S_IFREG | (mode & !umask & 0o7777), owner),
        );
        let result = (|| -> Result<(), ObsError> {
            fs::write(&staging, [])?;
            if let Some(file) = self.files.get_mut(&ino) {
                file.staged = true;
            }
            self.mark_pending(ino, path)
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&staging);
            let _ = fs::remove_file(staging.with_extension("yaml"));
            if let Some(previous) = previous_meta {
                self.meta_cache.insert(path.to_string(), previous);
            } else {
                self.meta_cache.remove(path);
            }
            if existed {
                if let Some(file) = self.files.get_mut(&ino) {
                    file.staged = false;
                    file.pending = false;
                }
            } else {
                self.path_to_ino.remove(path);
                self.files.remove(&ino);
            }
            return Err(e);
        }
        Ok(ino)
    }

    fn content_changed(&mut self, path: &str, size: u64) {
        if let Some(meta) = self.meta_cache.get_mut(path) {
            meta.size = size;
            meta.mtime = SystemTime::now();
            meta.expires = Instant::now() + META_TTL;
        }
    }

    /// Resolve a path to (ino, is_dir, size). Uses the cache, then HEAD,
    /// then a one-entry directory probe. Returns None when absent.
    fn resolve(&mut self, path: &str) -> Result<Option<(u64, bool, u64, SystemTime)>, ObsError> {
        if path.is_empty() {
            return Ok(Some((ROOT_INO, true, 4096, SystemTime::now())));
        }
        if let Some(size) = self.staging_size(path) {
            let ino = self.alloc_ino(path);
            let mtime = self
                .meta_cache
                .get(path)
                .map(|m| m.mtime)
                .unwrap_or(SystemTime::UNIX_EPOCH);
            return Ok(Some((ino, false, size, mtime)));
        }
        if let Some(c) = self.meta_cache.get(path)
            && c.expires > Instant::now()
        {
            let (is_dir, size, mtime) = (c.is_dir, c.size, c.mtime);
            return Ok(Some((self.alloc_ino(path), is_dir, size, mtime)));
        }
        // File?
        if let Some(meta) = self.client.head_object(path)? {
            let cached = cached_from_meta(&meta, false);
            let mtime = cached.mtime;
            self.meta_cache.insert(path.to_string(), cached);
            let ino = self.alloc_ino(path);
            return Ok(Some((ino, false, meta.size, mtime)));
        }
        // Directory placeholder object?
        let placeholder = format!("{path}/");
        if let Some(meta) = self.client.head_object(&placeholder)? {
            let cached = cached_from_meta(&meta, true);
            let mtime = cached.mtime;
            self.meta_cache.insert(path.to_string(), cached);
            let ino = self.alloc_ino(path);
            return Ok(Some((ino, true, 4096, mtime)));
        }
        // Any key below this prefix?
        let page = self.client.list_objects(&dir_prefix(path), "/", None, 1)?;
        if !page.keys.is_empty() || !page.prefixes.is_empty() {
            let now = SystemTime::now();
            self.meta_cache
                .insert(path.to_string(), synthetic_meta(4096, true, now));
            let ino = self.alloc_ino(path);
            return Ok(Some((ino, true, 4096, now)));
        }
        Ok(None)
    }

    /// Merge attribute changes, preserving other metadata, and persist them
    /// through SetObjectMetadata or the staged file's recovery record.
    fn update_unix_meta(
        &mut self,
        path: &str,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        mtime: Option<TimeOrNow>,
    ) -> Result<(), ObsError> {
        let mut current = self.ensure_meta(path)?.clone();
        current.apply_unix(mode, uid, gid, mtime, 0, 0);
        self.persist_meta(path, current)
    }

    fn persist_meta(&mut self, path: &str, current: CachedMeta) -> Result<(), ObsError> {
        let previous = self.meta_cache.insert(path.into(), current);
        let result = (|| {
            if self.is_path_staged(path) {
                let ino = *self
                    .path_to_ino
                    .get(path)
                    .ok_or_else(|| ObsError::Other(format!("missing inode for {path}")))?;
                self.save_recovery(ino, path)?;
                if let Some(file) = self.files.get_mut(&ino) {
                    file.pending = true;
                }
                Ok(())
            } else {
                let headers = self.metadata_headers(path)?;
                self.client
                    .set_object_meta(&self.object_key(path), &headers)
            }
        })();
        if result.is_err() {
            if let Some(previous) = previous {
                self.meta_cache.insert(path.into(), previous);
            } else {
                self.meta_cache.remove(path);
            }
        }
        result
    }

    fn prepare_upload(&mut self, ino: u64) -> Result<Option<UploadTask>, ObsError> {
        let file = self
            .files
            .get(&ino)
            .ok_or_else(|| ObsError::Other("missing file state".into()))?;
        let staging = self.staging_path(ino);
        let Some(key) = file.path.clone() else {
            if file.staged {
                File::open(staging)?.sync_all()?;
            }
            return Ok(None);
        };
        if !file.pending {
            return Ok(None);
        }
        let metadata = self.save_recovery(ino, &key)?;
        if let Some(file) = self.files.get_mut(&ino) {
            file.busy = true;
        }
        Ok(Some(UploadTask {
            ino,
            key,
            staging,
            metadata,
            tuning: self.upload,
        }))
    }

    fn finish_upload(&mut self, task: &UploadTask, result: &Result<(), ObsError>) {
        if let Some(file) = self.files.get_mut(&task.ino) {
            file.busy = false;
            match result {
                Ok(()) => {
                    file.pending = false;
                    file.reported_failure = false;
                }
                Err(e) => {
                    if !file.reported_failure {
                        tracing::error!(key=%task.key, error=%e, path=%task.staging.display(), "upload failed; recovery data retained");
                        file.reported_failure = true;
                    } else {
                        tracing::debug!(key=%task.key, error=%e, "upload still failing");
                    }
                }
            }
        }
    }

    // Namespace transactions keep their lock through copy/delete. Ordinary
    // flush/fsync use ObsFs::flush_handle to release it during the transfer.
    fn upload_staged_path(&mut self, key: &str) -> Result<(), ObsError> {
        let ino = *self
            .path_to_ino
            .get(key)
            .ok_or_else(|| ObsError::Other("missing inode".into()))?;
        if let Some(task) = self.prepare_upload(ino)? {
            let result = task.run(&self.client);
            self.finish_upload(&task, &result);
            result?;
        }
        Ok(())
    }
}

struct UploadTask {
    ino: u64,
    key: String,
    staging: PathBuf,
    metadata: Vec<(String, String)>,
    tuning: crate::obs::UploadTuning,
}

impl UploadTask {
    fn run(&self, client: &ObsClient) -> Result<(), ObsError> {
        File::open(&self.staging)?.sync_all()?;
        client.upload_file_with_meta(&self.key, &self.staging, self.tuning, &self.metadata)
    }
}

impl ObsFs {
    /// Resolve what to report to `statfs`.
    ///
    /// OBS does not model a "disk": a bucket has a *used* figure
    /// (`GET /?storageinfo`) and, optionally, a byte *quota* (`GET /?quota`).
    /// So:
    /// * quota > 0: real total, real used, real free. This is the only case
    ///   where `df` means something.
    /// * quota == 0: no limit configured. Reporting 0 free would make
    ///   monitoring scream "disk full" and can make writers bail out on a
    ///   statvfs() precheck, so report a large synthetic ceiling instead and
    ///   flag it as synthetic.
    /// * query fails: keep the last good answer, or fall back to the
    ///   synthetic ceiling without usage numbers.
    fn usage_snapshot(&self) -> UsageSnapshot {
        let previous = self.inner.lock().unwrap().usage_cache;
        if let Some((at, cached)) = previous
            && at.elapsed() < USAGE_TTL
        {
            return cached;
        }
        let used = self
            .client
            .bucket_storage_size()
            .ok()
            .flatten()
            .or_else(|| previous.map(|(_, c)| c.used))
            .unwrap_or(0);
        let quota = match self.client.bucket_quota() {
            Ok(quota) => quota,
            Err(_) => previous.and_then(|(_, c)| c.quota),
        };
        let snapshot = decide_usage(used, quota);
        if snapshot.quota.is_none() {
            tracing::debug!(
                used,
                synthetic_total = SYNTHETIC_TOTAL,
                "no bucket quota configured; statfs reports a synthetic capacity"
            );
        }
        self.inner.lock().unwrap().usage_cache = Some((Instant::now(), snapshot));
        snapshot
    }

    fn wait_inode<'a>(&'a self, inner: MutexGuard<'a, Inner>, ino: u64) -> MutexGuard<'a, Inner> {
        self.io_done
            .wait_while(inner, |inner| inner.files.get(&ino).is_some_and(|f| f.busy))
            .unwrap()
    }

    // Same-inode writes wait for in-flight staging/upload; other files keep working.
    fn lock_inode(&self, ino: u64) -> MutexGuard<'_, Inner> {
        self.wait_inode(self.inner.lock().unwrap(), ino)
    }

    fn lock_namespace(&self) -> MutexGuard<'_, Inner> {
        self.io_done
            .wait_while(self.inner.lock().unwrap(), |inner| {
                inner.files.values().any(|f| f.busy)
            })
            .unwrap()
    }

    fn guard_busy(&self, ino: u64) -> std::mem::DropGuard<u64, impl FnOnce(u64) + '_> {
        std::mem::DropGuard::new(ino, move |ino| {
            if let Ok(mut inner) = self.inner.lock()
                && let Some(file) = inner.files.get_mut(&ino)
            {
                file.busy = false;
            }
            self.io_done.notify_all();
        })
    }

    /// Stage an existing remote object while releasing the global lock across
    /// network I/O. Same-inode and namespace operations wait on `file.busy`.
    fn stage_existing<'a>(
        &'a self,
        mut inner: MutexGuard<'a, Inner>,
        ino: u64,
        path: &str,
        truncate: bool,
    ) -> Result<(MutexGuard<'a, Inner>, PathBuf), ObsError> {
        let staging = inner.staging_path(ino);
        if inner.is_staged(ino) {
            return Ok((inner, staging));
        }
        if let Some(file) = inner.files.get_mut(&ino) {
            file.busy = true;
        }
        let busy = self.guard_busy(ino);
        drop(inner);
        let meta = self
            .client
            .head_object(path)?
            .ok_or_else(|| not_found(path))?;
        if !truncate {
            self.inner
                .lock()
                .unwrap()
                .check_stage_meta(ino, &meta, false)?;
            self.client.download_to(path, &staging, &meta)?;
        }
        let mut inner = self.inner.lock().unwrap();
        if truncate
            && let Err(e) = inner
                .check_stage_meta(ino, &meta, true)
                .and_then(|()| Ok(File::create(&staging)?))
        {
            drop(inner);
            return Err(e);
        }
        inner.finish_stage(ino, path, &meta);
        if let Some(file) = inner.files.get_mut(&ino) {
            file.busy = false;
        }
        std::mem::DropGuard::dismiss(busy);
        self.io_done.notify_all();
        Ok((inner, staging))
    }

    fn stage_and_truncate<'a>(
        &'a self,
        inner: MutexGuard<'a, Inner>,
        ino: u64,
        path: &str,
        size: u64,
    ) -> Result<MutexGuard<'a, Inner>, Errno> {
        let was_staged = inner.is_staged(ino);
        let (mut inner, _) = self
            .stage_existing(inner, ino, path, size == 0)
            .map_err(obs_err)?;
        if let Err(e) = inner
            .mark_pending(ino, path)
            .and_then(|()| Ok(inner.truncate_staging(ino, size)?))
        {
            if !was_staged {
                inner.release_staging(ino);
            }
            return Err(obs_err(e));
        }
        inner.content_changed(path, size);
        Ok(inner)
    }

    fn upload_locked<'a>(
        &'a self,
        mut inner: MutexGuard<'a, Inner>,
        ino: u64,
    ) -> (MutexGuard<'a, Inner>, Result<(), Errno>) {
        let task = match inner.prepare_upload(ino) {
            Ok(Some(task)) => task,
            Ok(None) => return (inner, Ok(())),
            Err(e) => return (inner, Err(errno_for_obs(&e))),
        };
        let busy = self.guard_busy(ino);
        drop(inner);
        let result = task.run(&self.client);
        let mut inner = self.inner.lock().unwrap();
        inner.finish_upload(&task, &result);
        std::mem::DropGuard::dismiss(busy);
        self.io_done.notify_all();
        (inner, result.map_err(|e| errno_for_obs(&e)))
    }

    fn flush_handle(&self, fh: u64) -> Result<(), Errno> {
        let inner = self.inner.lock().unwrap();
        let ino = inner
            .open_files
            .get(&fh)
            .map(|f| f.ino)
            .ok_or(Errno::EBADF)?;
        let inner = self.wait_inode(inner, ino);
        self.upload_locked(inner, ino).1
    }
}

// The default FUSE capabilities leave privilege clearing to the kernel.
// The kill_suid_gid callback arguments are consequently always false.
impl Filesystem for ObsFs {
    fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(count) = inner.lookups.get_mut(&ino.0) {
            *count = count.saturating_sub(nlookup);
            if *count == 0 {
                inner.lookups.remove(&ino.0);
            }
        }
        inner.maybe_reclaim();
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let mut inner = self.inner.lock().unwrap();
        let fh = inner.alloc_fh();
        inner.directories.insert(
            fh,
            Directory {
                ino: ino.0,
                entries: None,
            },
        );
        reply.opened(fuser::FileHandle(fh), FopenFlags::empty());
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: fuser::FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        let mut inner = self.inner.lock().unwrap();
        inner.directories.remove(&fh.0);
        inner.maybe_reclaim();
        reply.ok();
    }

    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let mut inner = self.inner.lock().unwrap();
        inner.maybe_reclaim();
        let result = (|| -> Result<FileAttr, Errno> {
            let path = inner.child_path(parent, name)?;
            let attr = inner.resolve_attr(req, &path)?;
            *inner.lookups.entry(attr.ino.0).or_default() += 1;
            Ok(attr)
        })();
        match result {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(e) => reply.error(e),
        }
    }

    fn getattr(
        &self,
        req: &Request,
        ino: INodeNo,
        _fh: Option<fuser::FileHandle>,
        reply: ReplyAttr,
    ) {
        let mut inner = self.inner.lock().unwrap();
        let result = if ino == INodeNo::ROOT {
            inner.attr_with_meta(
                req,
                ROOT_INO,
                FileType::Directory,
                4096,
                SystemTime::now(),
                None,
            )
        } else if let Some(meta) = inner.files.get(&ino.0).and_then(|f| f.detached.as_ref()) {
            inner.detached_attr(req, ino.0, meta)
        } else if let Some(path) = inner.path(&ino.0).cloned() {
            inner.resolve_attr(req, &path)
        } else {
            Err(Errno::ENOENT)
        };
        match result {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(e) => reply.error(e),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: fuser::FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let mut inner = self.inner.lock().unwrap();
        let Some(path) = inner.directory_path(ino).map(str::to_owned) else {
            reply.error(Errno::ENOENT);
            return;
        };
        let Some(dir) = inner.directories.get(&fh.0) else {
            reply.error(Errno::EBADF);
            return;
        };
        if dir.entries.is_none() {
            let prefix = dir_prefix(&path);
            drop(inner);
            let page = match self.client.list_dir(&prefix) {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(path, error = %e, "list_dir failed");
                    reply.error(errno_for_obs(&e));
                    return;
                }
            };
            inner = self.inner.lock().unwrap();
            if !inner.directories.contains_key(&fh.0) {
                reply.error(Errno::EBADF);
                return;
            }
            if inner.directories[&fh.0].entries.is_none() {
                // (name, kind), deduplicated; known-but-not-yet-listed children
                // (e.g. a file created and still open) are merged in.
                let mut entries: Vec<(String, FileType)> = Vec::new();
                let mut seen: HashSet<String> = HashSet::new();
                for p in &page.prefixes {
                    if let Some(rest) = p.strip_prefix(&prefix) {
                        let name = rest.trim_end_matches('/').to_string();
                        if !name.is_empty() && !name.contains('/') && seen.insert(name.clone()) {
                            entries.push((name, FileType::Directory));
                        }
                    }
                }
                for key in &page.keys {
                    if let Some(rest) = key.strip_prefix(&prefix) {
                        if rest.is_empty() {
                            continue; // the directory's own placeholder
                        }
                        if rest.ends_with('/') {
                            let name = rest.trim_end_matches('/').to_string();
                            if !name.contains('/') && seen.insert(name.clone()) {
                                entries.push((name, FileType::Directory));
                            }
                        } else if !rest.contains('/') && seen.insert(rest.to_string()) {
                            entries.push((rest.to_string(), FileType::RegularFile));
                        }
                    }
                }
                for known in inner.path_to_ino.keys() {
                    if parent_path(known) == path && inner.is_path_staged(known) {
                        let name = file_name(known).to_string();
                        if !name.is_empty() && seen.insert(name.clone()) {
                            entries.push((name, FileType::RegularFile));
                        }
                    }
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                inner.directories.get_mut(&fh.0).unwrap().entries = Some(entries);
            }
        }
        let parent_ino = if path.is_empty() {
            ROOT_INO
        } else {
            inner
                .path_to_ino
                .get(parent_path(&path))
                .copied()
                .unwrap_or(ROOT_INO)
        };
        let entries = inner
            .directories
            .get_mut(&fh.0)
            .and_then(|d| d.entries.take())
            .unwrap_or_default();
        for i in offset as usize..entries.len() + 2 {
            let (child_ino, kind, name) = match i {
                0 => (ino.0, FileType::Directory, "."),
                1 => (parent_ino, FileType::Directory, ".."),
                _ => {
                    let (ref name, kind) = entries[i - 2];
                    let child = join_path(&path, name);
                    (inner.alloc_ino(&child), kind, name.as_str())
                }
            };
            if reply.add(INodeNo(child_ino), (i + 1) as u64, kind, name) {
                break;
            }
        }
        if let Some(dir) = inner.directories.get_mut(&fh.0) {
            dir.entries = Some(entries);
        }
        reply.ok();
    }

    /// Accept root and inodes with a known path; otherwise return ENOENT.
    /// This shared mount does not enforce stored Unix modes. Lookup/getattr
    /// refresh remote existence; access itself does not issue network requests.
    fn access(&self, _req: &Request, ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        let inner = self.inner.lock().unwrap();
        if ino.0 == ROOT_INO || inner.path(&ino.0).is_some() {
            reply.ok();
        } else {
            reply.error(Errno::ENOENT);
        }
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let write_mode = matches!(
            flags.acc_mode(),
            OpenAccMode::O_WRONLY | OpenAccMode::O_RDWR
        );
        let mut inner = self.lock_inode(ino.0);
        // A file that still has a staging file (created or being written in
        // this session) is not on OBS yet, or is stale there. Both read and
        // write handles must look at it, otherwise a second `open` returns
        // ENOENT for a file the first handle just created.
        if !write_mode {
            loop {
                let Some(path) = inner.path(&ino.0).cloned() else {
                    reply.error(Errno::ENOENT);
                    return;
                };
                if inner.is_staged(ino.0) {
                    let size = fs::metadata(inner.staging_path(ino.0))
                        .ok()
                        .map(|m| m.len());
                    let fh = inner.open_handle(OpenFile {
                        ino: ino.0,
                        size,
                        ..Default::default()
                    });
                    reply.opened(fh, FopenFlags::empty());
                    return;
                }
                // Bind each open handle to a fresh remote object generation.
                drop(inner);
                let meta = match self.client.head_object(&path) {
                    Ok(Some(meta)) if meta.etag.as_ref().is_some_and(|s| !s.is_empty()) => meta,
                    Ok(Some(_)) => {
                        reply.error(Errno::EIO);
                        return;
                    }
                    Ok(None) => {
                        reply.error(Errno::ENOENT);
                        return;
                    }
                    Err(e) => {
                        reply.error(errno_for_obs(&e));
                        return;
                    }
                };
                inner = self.lock_inode(ino.0);
                if inner.is_staged(ino.0) {
                    continue;
                }
                match inner.path(&ino.0) {
                    Some(current) if *current == path => {
                        let size = Some(meta.size);
                        let etag = meta.etag.clone();
                        inner
                            .meta_cache
                            .insert(path, cached_from_meta(&meta, false));
                        let fh = inner.open_handle(OpenFile {
                            ino: ino.0,
                            etag,
                            size,
                            window: None,
                        });
                        // Kernel pages are shared by inode, not by object generation.
                        // Keep remote caching per handle so a later open cannot feed new
                        // object bytes to an older handle without an If-Match check.
                        reply.opened(fh, FopenFlags::FOPEN_DIRECT_IO);
                        return;
                    }
                    Some(_) => continue,
                    None => {
                        reply.error(Errno::ENOENT);
                        return;
                    }
                }
            }
        }
        let Some(path) = inner.path(&ino.0).cloned() else {
            reply.error(Errno::ENOENT);
            return;
        };
        let mut inner = if flags.0 & libc::O_TRUNC != 0 {
            match self.stage_and_truncate(inner, ino.0, &path, 0) {
                Ok(inner) => inner,
                Err(e) => {
                    reply.error(e);
                    return;
                }
            }
        } else {
            match self.stage_existing(inner, ino.0, &path, false) {
                Ok((inner, _)) => inner,
                Err(e) => {
                    reply.error(errno_for_obs(&e));
                    return;
                }
            }
        };
        let fh = inner.open_handle(OpenFile {
            ino: ino.0,
            ..Default::default()
        });
        reply.opened(fh, FopenFlags::empty());
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: fuser::FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        tracing::debug!(offset, size, "read");
        enum Source {
            Staged(PathBuf),
            Cached(Bytes),
            Eof,
            Remote {
                key: String,
                etag: String,
                file_size: u64,
                want: usize,
            },
        }
        // Resolve state and serve window hits under one lock, then drop it
        // before any disk or network I/O.
        let source = {
            let inner = self.inner.lock().unwrap();
            let Some(open) = inner.open_files.get(&fh.0) else {
                reply.error(Errno::EBADF);
                return;
            };
            let Some(file) = inner.files.get(&open.ino) else {
                reply.error(Errno::EBADF);
                return;
            };
            if file.staged {
                Source::Staged(inner.staging_path(open.ino))
            } else {
                let Some(key) = file.path.as_ref().filter(|k| !k.is_empty()) else {
                    reply.error(Errno::EBADF);
                    return;
                };
                let file_size = open.size.unwrap_or(0);
                if offset >= file_size {
                    Source::Eof
                } else {
                    let want = (size as u64).min(file_size - offset) as usize;
                    if let Some(w) = &open.window
                        && let Some(bytes) = w.slice(offset, want)
                    {
                        Source::Cached(w.data.slice_ref(bytes))
                    } else {
                        let Some(etag) = open.etag.clone() else {
                            reply.error(Errno::EIO);
                            return;
                        };
                        Source::Remote {
                            key: key.clone(),
                            etag,
                            file_size,
                            want,
                        }
                    }
                }
            }
        };
        match source {
            Source::Staged(staging) => match read_staging(&staging, offset, size) {
                Ok(data) => reply.data(&data),
                Err(e) => reply.error(e.into()),
            },
            Source::Cached(bytes) => reply.data(&bytes),
            Source::Eof => reply.data(&[]),
            Source::Remote {
                key,
                etag,
                file_size,
                want,
            } => {
                // Fetch this range plus a look-ahead tail so the next few 128 KiB
                // kernel reads are free. Never read past EOF.
                let fetch_len = (want as u64 + READ_AHEAD_BYTES).min(file_size - offset) as usize;
                match self
                    .client
                    .get_range_checked(&key, offset, fetch_len, &etag, file_size)
                {
                    Ok(data) => {
                        reply.data(&data[..want]);
                        if let Some(open) = self.inner.lock().unwrap().open_files.get_mut(&fh.0) {
                            open.window = Some(ReadWindow {
                                start: offset,
                                data,
                            });
                        }
                    }
                    Err(e) => {
                        if let Some(open) = self.inner.lock().unwrap().open_files.get_mut(&fh.0) {
                            open.window = None;
                        }
                        reply.error(errno_for_obs(&e));
                    }
                }
            }
        }
    }

    fn write(
        &self,
        _req: &Request,
        ino: INodeNo,
        fh: fuser::FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let mut inner = self.lock_inode(ino.0);
        let result = (|| -> Result<u32, Errno> {
            let ino = inner.open_files.get(&fh.0).ok_or(Errno::EBADF)?.ino;
            let file = inner.files.get(&ino).ok_or(Errno::EBADF)?;
            if !file.staged {
                return Err(Errno::EBADF);
            }
            let key = file.path.clone();
            let current_size = fs::metadata(inner.staging_path(ino))?.len();
            // The inode lock keeps the append offset stable through the write.
            let offset = if flags.0 & libc::O_APPEND != 0 {
                current_size
            } else {
                offset
            };
            let end = offset
                .checked_add(data.len() as u64)
                .filter(|end| *end <= crate::obs::MAX_OBJECT_SIZE)
                .ok_or(Errno::EFBIG)?;
            inner
                .ensure_space(end.saturating_sub(current_size))
                .map_err(obs_err)?;
            if let Some(key) = key.as_deref() {
                inner.mark_pending(ino, key).map_err(obs_err)?;
            }
            inner.staging_writer(ino)?.write_all_at(data, offset)?;
            let size = current_size.max(end);
            if let Some(key) = key.as_deref() {
                inner.content_changed(key, size);
            } else if let Some(meta) = inner.files.get_mut(&ino).and_then(|f| f.detached.as_mut()) {
                meta.size = size;
                meta.mtime = SystemTime::now();
            }
            Ok(data.len() as u32)
        })();
        match result {
            Ok(written) => reply.written(written),
            Err(e) => reply.error(e),
        }
    }

    fn create(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        _kill_suid_gid: bool,
        owner: Owner,
        reply: ReplyCreate,
    ) {
        let mut inner = self.lock_namespace();
        let result = (|| -> Result<(FileAttr, fuser::FileHandle), Errno> {
            let path = inner.child_path(parent, name)?;
            if inner.resolve(&path).map_err(obs_err)?.is_some() {
                return Err(if flags & libc::O_EXCL != 0 {
                    Errno::EEXIST
                } else {
                    Errno::EAGAIN
                });
            }
            // Pending even when empty, so closing a created file still uploads a
            // zero-byte object (a backup tool's `touch` must be visible in OBS).
            let ino = inner
                .create_staged(&path, mode, umask, owner)
                .map_err(obs_err)?;
            let attr = inner.attr_with_meta(
                req,
                ino,
                FileType::RegularFile,
                0,
                SystemTime::now(),
                inner.meta_cache.get(&path),
            )?;
            let fh = inner.open_handle(OpenFile {
                ino,
                size: Some(0),
                ..Default::default()
            });
            *inner.lookups.entry(ino).or_default() += 1;
            Ok((attr, fh))
        })();
        match result {
            Ok((attr, fh)) => reply.created(&TTL, &attr, Generation(0), fh, FopenFlags::empty()),
            Err(e) => reply.error(e),
        }
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: fuser::FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        match self.flush_handle(fh.0) {
            Err(err) => reply.error(err),
            Ok(()) => reply.ok(),
        }
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: fuser::FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        // Same as flush: OBS objects are immutable, so an fsync is a full
        // re-upload of the staged file. Apps that fsync often (databases,
        // VM images) must not run on this mount.
        match self.flush_handle(fh.0) {
            Err(err) => reply.error(err),
            Ok(()) => reply.ok(),
        }
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: fuser::FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let mut inner = self.inner.lock().unwrap();
        let result = match inner.open_files.get(&fh.0).map(|f| f.ino) {
            Some(ino) => {
                inner = self.wait_inode(inner, ino);
                let (guard, res) = self.upload_locked(inner, ino);
                inner = guard;
                res
            }
            None => Err(Errno::EBADF),
        };
        if let Some(open) = inner.open_files.remove(&fh.0) {
            inner.release_staging(open.ino);
        }
        inner.maybe_reclaim();
        match result {
            Err(e) => reply.error(e),
            Ok(()) => reply.ok(),
        }
    }

    fn mkdir(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        owner: Owner,
        reply: ReplyEntry,
    ) {
        let mut inner = self.lock_namespace();
        let result = (|| -> Result<FileAttr, Errno> {
            let path = inner.child_path(parent, name)?;
            let cached = CachedMeta::created(libc::S_IFDIR | (mode & !umask & 0o7777), owner);
            cached
                .headers()
                .and_then(|headers| {
                    inner
                        .client
                        .put_object_with_meta(&dir_prefix(&path), &[], &headers)
                })
                .map_err(|e| {
                    tracing::error!(error = %e, "mkdir placeholder upload failed");
                    obs_err(e)
                })?;
            let ino = inner.alloc_ino(&path);
            let attr = inner.attr_with_meta(
                req,
                ino,
                FileType::Directory,
                4096,
                cached.mtime,
                Some(&cached),
            )?;
            inner.meta_cache.insert(path, cached);
            *inner.lookups.entry(ino).or_default() += 1;
            Ok(attr)
        })();
        match result {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let mut inner = self.lock_namespace();
        let result = (|| -> Result<(), Errno> {
            let path = inner.child_path(parent, name)?;
            let prefix = dir_prefix(&path);
            if inner
                .path_to_ino
                .keys()
                .any(|p| p.starts_with(&prefix) && inner.is_path_staged(p))
            {
                return Err(Errno::ENOTEMPTY);
            }
            let page = inner.client.list_dir(&prefix).map_err(obs_err)?;
            // The directory's own placeholder object does not count.
            if page.keys.iter().any(|key| *key != prefix) || !page.prefixes.is_empty() {
                return Err(Errno::ENOTEMPTY);
            }
            inner.client.delete_object(&prefix).map_err(obs_err)?;
            inner.forget_subtree(&path);
            Ok(())
        })();
        match result {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let mut inner = self.lock_namespace();
        let result = (|| -> Result<(), Errno> {
            let path = inner.child_path(parent, name)?;
            inner.prepare_detach(&path).map_err(obs_err)?;
            inner.client.delete_object(&path).map_err(obs_err)?;
            inner.detach_path(&path);
            Ok(())
        })();
        match result {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _whiteout_owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        let mut inner = self.lock_namespace();
        let result = (|| -> Result<(), Errno> {
            let old_path = inner.child_path(parent, name)?;
            let new_path = inner.child_path(newparent, newname)?;
            inner
                .rename_path(&old_path, &new_path, flags.bits())
                .map_err(obs_err)
        })();
        match result {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let usage = self.usage_snapshot();
        let bs = STATFS_BLOCK_SIZE as u64;
        let total_blocks = usage.total / bs;
        let used_blocks = (usage.used / bs).min(total_blocks);
        let free_blocks = total_blocks - used_blocks;
        // obsfs reports 0xFFFFFFFF inodes as well; mirror it so `df -i` shows
        // a number instead of "-", which some dashboards treat as an error.
        let files = OBSFS_SYNTHETIC_BLOCKS;
        reply.statfs(
            total_blocks,
            free_blocks,
            free_blocks,
            files,
            files,
            STATFS_BLOCK_SIZE,
            STATFS_NAME_MAX,
            STATFS_BLOCK_SIZE,
        );
    }

    /// Xattr names use lowercase hex in header names; values use base64.
    fn setxattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        name: &OsStr,
        value: &[u8],
        flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        let mut inner = self.lock_inode(ino.0);
        let result = (|| -> Result<(), Errno> {
            let (path, current) = inner.inode_meta(ino.0)?;
            let mut current = current.clone();
            let key = xattr_key(name.as_bytes());
            let exists = current.extra_meta.iter().any(|(k, _)| k == &key);
            if flags & libc::XATTR_CREATE != 0 && exists {
                return Err(Errno::EEXIST);
            }
            if flags & libc::XATTR_REPLACE != 0 && !exists {
                return Err(Errno::ENODATA);
            }
            current.extra_meta.retain(|(k, _)| k != &key);
            current.extra_meta.push((key, B64.encode(value)));
            inner.persist_meta(&path, current).map_err(obs_err)
        })();
        match result {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn getxattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let mut inner = self.inner.lock().unwrap();
        let result = (|| -> Result<Vec<u8>, Errno> {
            let (_, current) = inner.inode_meta(ino.0)?;
            let key = xattr_key(name.as_bytes());
            let (_, encoded) = current
                .extra_meta
                .iter()
                .find(|(k, _)| k == &key)
                .ok_or(Errno::ENODATA)?;
            B64.decode(encoded).map_err(|_| Errno::EIO)
        })();
        match result {
            Ok(value) => reply_xattr(reply, size, &value),
            Err(e) => reply.error(e),
        }
    }

    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let mut inner = self.inner.lock().unwrap();
        let result = (|| -> Result<Vec<u8>, Errno> {
            let (_, current) = inner.inode_meta(ino.0)?;
            // NUL-separated names, per the listxattr(2) convention.
            let mut names = Vec::new();
            for (k, _) in &current.extra_meta {
                if let Some(raw) = xattr_name_from_key(k) {
                    names.extend_from_slice(&raw);
                    names.push(0);
                }
            }
            Ok(names)
        })();
        match result {
            Ok(names) => reply_xattr(reply, size, &names),
            Err(e) => reply.error(e),
        }
    }

    fn removexattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let mut inner = self.lock_inode(ino.0);
        let result = (|| -> Result<(), Errno> {
            let (path, current) = inner.inode_meta(ino.0)?;
            let mut current = current.clone();
            let key = xattr_key(name.as_bytes());
            if !current.extra_meta.iter().any(|(k, _)| k == &key) {
                return Err(Errno::ENODATA);
            }
            current.extra_meta.retain(|(k, _)| k != &key);
            inner.persist_meta(&path, current).map_err(obs_err)
        })();
        match result {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    /// Create a symlink as a zero-byte object carrying `x-obs-meta-symlink-target`
    /// plus a mode of `S_IFLNK | 0777`, which is how obsfs does it.
    fn symlink(
        &self,
        req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        owner: Owner,
        reply: ReplyEntry,
    ) {
        let mut inner = self.lock_namespace();
        let result = (|| -> Result<FileAttr, Errno> {
            let path = inner.child_path(parent, link_name)?;
            let target = target.to_str().ok_or(Errno::EINVAL)?;
            let mut cached = CachedMeta::created(libc::S_IFLNK | 0o777, owner);
            cached.extra_meta.push((
                crate::obs::meta_keys::SYMLINK_TARGET.into(),
                target.to_owned(),
            ));
            cached
                .headers()
                .and_then(|headers| inner.client.put_object_with_meta(&path, &[], &headers))
                .map_err(|e| {
                    tracing::error!(path = %path, error = %e, "symlink creation failed");
                    obs_err(e)
                })?;
            let ino = inner.alloc_ino(&path);
            let attr = inner.attr_with_meta(
                req,
                ino,
                FileType::Symlink,
                0,
                cached.mtime,
                Some(&cached),
            )?;
            inner.meta_cache.insert(path, cached);
            *inner.lookups.entry(ino).or_default() += 1;
            Ok(attr)
        })();
        match result {
            Ok(attr) => reply.entry(&TTL, &attr, Generation(0)),
            Err(e) => reply.error(e),
        }
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        let path = {
            let inner = self.inner.lock().unwrap();
            let Some(path) = inner.path(&ino.0).cloned() else {
                reply.error(Errno::ENOENT);
                return;
            };
            if let Some(target) = inner
                .meta_cache
                .get(&path)
                .and_then(|c| crate::obs::symlink_target(&c.extra_meta))
            {
                reply.data(target.as_bytes());
                return;
            }
            path
        };
        // Not cached: ask the object itself without holding the global lock.
        match self.client.head_object(&path) {
            Ok(Some(meta)) => match crate::obs::symlink_target(&meta.x_obs_meta) {
                Some(t) => reply.data(t.as_bytes()),
                None => reply.error(Errno::EINVAL),
            },
            Ok(None) => reply.error(Errno::ENOENT),
            Err(e) => reply.error(errno_for_obs(&e)),
        }
    }

    fn setattr(
        &self,
        req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<fuser::FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        // OBS has no native permissions, but they can be persisted in object
        // metadata, so chmod/chown/utimes use SetObjectMetadata.
        // Truncation uses the data path: download -> truncate -> re-upload.
        let result = (|| -> Result<FileAttr, Errno> {
            let mut inner = self.lock_inode(ino.0);
            if let Some(mut meta) = inner
                .files
                .get(&ino.0)
                .and_then(|f| f.detached.as_ref())
                .cloned()
            {
                let (fallback_uid, fallback_gid) = match meta.unix {
                    Some(unix) => (unix.uid, unix.gid),
                    None => req.uid().zip(req.gid()).ok_or(Errno::EIO)?,
                };
                if let Some(size) = size {
                    if size > crate::obs::MAX_OBJECT_SIZE {
                        return Err(Errno::EFBIG);
                    }
                    inner
                        .ensure_space(size.saturating_sub(meta.size))
                        .map_err(obs_err)?;
                    inner.truncate_staging(ino.0, size)?;
                    meta.size = size;
                    meta.mtime = SystemTime::now();
                }
                meta.apply_unix(mode, uid, gid, mtime, fallback_uid, fallback_gid);
                let attr = inner.detached_attr(req, ino.0, &meta)?;
                if let Some(file) = inner.files.get_mut(&ino.0) {
                    file.detached = Some(meta);
                }
                return Ok(attr);
            }
            let path = inner.path(&ino.0).cloned().ok_or(Errno::ENOENT)?;
            if mode.is_some() || uid.is_some() || gid.is_some() || mtime.is_some() {
                inner
                    .update_unix_meta(&path, mode, uid, gid, mtime)
                    .map_err(obs_err)?;
            }
            if let Some(size) = size {
                if size > crate::obs::MAX_OBJECT_SIZE {
                    return Err(Errno::EFBIG);
                }
                let old_size = inner.ensure_meta(&path).map(|m| m.size).unwrap_or(0);
                inner
                    .ensure_space(size.saturating_sub(old_size))
                    .map_err(obs_err)?;
                inner = self.stage_and_truncate(inner, ino.0, &path, size)?;
                let (locked, result) = self.upload_locked(inner, ino.0);
                inner = locked;
                result?;
                inner.release_staging(ino.0);
            }
            inner.resolve_attr(req, &path)
        })();
        match result {
            Ok(attr) => reply.attr(&TTL, &attr),
            Err(e) => reply.error(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detaching_open_remote_file_fetches_metadata_once() {
        let mock = crate::test_support::MockObs::new("[]");
        let mut inner = mock_inner(&mock);
        inner
            .client
            .put_object_with_meta("data", b"original", &[])
            .unwrap();
        let ino = inner.alloc_ino("data");
        let etag = inner.client.head_object("data").unwrap().unwrap().etag;
        inner.open_files.insert(
            1,
            OpenFile {
                ino,
                etag,
                size: Some(8),
                window: None,
            },
        );
        let before = mock.stats().requests["HEAD data"];
        inner.prepare_detach("data").unwrap();
        assert_eq!(mock.stats().requests["HEAD data"] - before, 1);
        assert_eq!(fs::read(inner.staging_path(ino)).unwrap(), b"original");
        inner.detach_path("data");
        assert!(inner.path(&ino).is_none());
        assert!(inner.staging_path(ino).exists());
    }
    #[test]
    fn external_mtime_and_epoch_are_preserved() {
        let mut meta = crate::obs::ObjectMeta {
            last_modified: Some("Thu, 01 Jan 1970 00:00:01 GMT".into()),
            ..Default::default()
        };
        assert_eq!(cached_from_meta(&meta, false).mtime, unix_time(1));
        meta.unix = Some(UnixMeta {
            mode: libc::S_IFREG | 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
        });
        assert_eq!(cached_from_meta(&meta, false).mtime, unix_time(0));
        assert_eq!(unix_seconds(unix_time(-100)), -100);
    }

    #[test]
    fn failed_directory_copy_keeps_every_source() {
        let mock = crate::test_support::MockObs::new(
            r#"[{"method":"PUT","key":"new/b","status":200,"body":"<Error><Code>InternalError</Code></Error>"}]"#,
        );
        let mut inner = mock_inner(&mock);
        inner
            .client
            .put_object_with_meta("old/a", b"a", &[])
            .unwrap();
        inner
            .client
            .put_object_with_meta("old/b", b"b", &[])
            .unwrap();
        assert!(inner.rename_path("old", "new", 0).is_err());
        assert_eq!(
            inner.client.get_range("old/a", 0, 1).unwrap().as_ref(),
            b"a"
        );
        assert_eq!(
            inner.client.get_range("old/b", 0, 1).unwrap().as_ref(),
            b"b"
        );
    }

    #[test]
    fn rename_flags_do_not_silently_overwrite_and_metadata_limit_rolls_back() {
        let mock = crate::test_support::MockObs::new("[]");
        let mut inner = mock_inner(&mock);
        inner
            .client
            .put_object_with_meta("a", b"source", &[])
            .unwrap();
        inner
            .client
            .put_object_with_meta("b", b"target", &[])
            .unwrap();
        assert_eq!(
            errno_for_obs(
                &inner
                    .rename_path("a", "b", libc::RENAME_NOREPLACE)
                    .unwrap_err()
            ),
            Errno::EEXIST
        );
        assert_eq!(
            errno_for_obs(
                &inner
                    .rename_path("a", "b", libc::RENAME_EXCHANGE)
                    .unwrap_err()
            ),
            Errno::EOPNOTSUPP
        );
        assert_eq!(
            inner.client.get_range("b", 0, 6).unwrap().as_ref(),
            b"target"
        );
        let before = inner.ensure_meta("a").unwrap().clone();
        let mut oversized = before.clone();
        oversized
            .extra_meta
            .push((xattr_key(b"user.large"), "a".repeat(8192)));
        assert!(inner.persist_meta("a", oversized).is_err());
        assert_eq!(inner.meta_cache["a"].extra_meta, before.extra_meta);
        assert_eq!(
            inner.client.get_range("a", 0, 6).unwrap().as_ref(),
            b"source"
        );
    }

    #[test]
    fn reclaim_keeps_live_inodes_and_staged_metadata_but_bounds_idle_cache() {
        let mock = crate::test_support::MockObs::new("[]");
        let mut inner = mock_inner(&mock);
        inner.cache_limit = 2;
        let pinned = inner.alloc_ino("pinned");
        inner.lookups.insert(pinned, 1);
        let staged = inner.alloc_ino("staged");
        stage_for_test(&mut inner, staged, b"data");
        for path in ["pinned", "staged", "idle1", "idle2", "idle3"] {
            inner.alloc_ino(path);
            inner
                .meta_cache
                .insert(path.into(), synthetic_meta(0, false, unix_time(1)));
        }
        inner.reclaim();
        assert_eq!(inner.path_to_ino.get("pinned"), Some(&pinned));
        assert!(inner.meta_cache.contains_key("staged"));
        assert!(inner.meta_cache.len() <= 2);
        assert!(!inner.path_to_ino.contains_key("idle1"));
        inner.min_free_space = u64::MAX;
        assert_eq!(
            errno_for_obs(&inner.ensure_space(1).unwrap_err()),
            Errno::ENOSPC
        );
    }

    fn inner_for_test() -> Inner {
        Inner {
            client: ObsClient::new(
                "ak".into(),
                "sk".into(),
                "bucket".into(),
                "http://127.0.0.1:1".into(),
            ),
            staging_dir: std::env::temp_dir().join("obs-mount-test-staging"),
            upload: crate::obs::UploadTuning::default(),
            next_ino: 2,
            files: HashMap::new(),
            path_to_ino: HashMap::new(),
            meta_cache: HashMap::new(),
            open_files: HashMap::new(),
            next_fh: 1,
            lookups: HashMap::new(),
            directories: HashMap::new(),
            min_free_space: 0,
            cache_limit: 10_000,
            last_reclaim: Instant::now(),
            usage_cache: None,
        }
    }

    #[test]
    fn path_helpers() {
        assert_eq!(parent_path("a/b/c"), "a/b");
        assert_eq!(parent_path("a"), "");
        assert_eq!(file_name("a/b/c"), "c");
        assert_eq!(file_name("c"), "c");
        assert_eq!(join_path("", "x"), "x");
        assert_eq!(join_path("d", "x"), "d/x");
        assert_eq!(dir_prefix(""), "");
        assert_eq!(dir_prefix("d/e"), "d/e/");
    }

    #[test]
    fn read_window_never_returns_partial_data_across_its_boundary() {
        let window = ReadWindow {
            start: 100,
            data: Bytes::from_static(b"abcdefgh"),
        };
        assert_eq!(window.slice(100, 8), Some(&b"abcdefgh"[..]));
        assert_eq!(window.slice(104, 4), Some(&b"efgh"[..]));
        // This used to return "efgh", silently dropping the rest of the read.
        assert_eq!(window.slice(104, 8), None);
        assert_eq!(window.slice(99, 1), None);
        assert_eq!(window.slice(108, 1), None);
        assert_eq!(window.slice(u64::MAX, 8), None);
        assert_eq!(window.slice(101, usize::MAX), None);
    }

    #[test]
    fn staging_reads_respect_offsets_and_eof() {
        let dir = crate::staging_dir_for(&std::env::temp_dir(), crate::current_uid()).unwrap();
        let path = dir.join("data");
        fs::write(&path, b"0123456789").unwrap();
        assert_eq!(read_staging(&path, 3, 4).unwrap(), b"3456");
        assert_eq!(read_staging(&path, 8, 8).unwrap(), b"89");
        assert!(read_staging(&path, 10, 4).unwrap().is_empty());
        assert!(read_staging(&path, 20, 4).unwrap().is_empty());
        assert!(read_staging(&path, 3, 0).unwrap().is_empty());
        fs::remove_file(&path).unwrap();
        assert_eq!(
            read_staging(&path, 0, 4).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        fs::remove_dir_all(dir).unwrap();
    }

    /// Regression for `mv a b && cat b` returning ENOENT: a rename must keep
    /// the inode number and move it to the new path, not forget it.
    #[test]
    fn rename_keeps_inode_number() {
        let mut inner = inner_for_test();
        let ino = inner.alloc_ino("old.txt");
        inner.meta_cache.insert(
            "old.txt".into(),
            synthetic_meta(3, false, SystemTime::now()),
        );

        inner.remap_subtree("old.txt", "new.txt");

        assert_eq!(inner.path(&ino), Some(&"new.txt".to_string()));
        assert_eq!(inner.path_to_ino.get("new.txt"), Some(&ino));
        assert!(!inner.path_to_ino.contains_key("old.txt"));
        assert_eq!(
            inner.meta_cache.get("new.txt").map(|c| c.size),
            Some(3),
            "cached metadata must follow the object"
        );
        assert!(!inner.meta_cache.contains_key("old.txt"));
    }

    #[test]
    fn rename_remaps_whole_directory_subtree() {
        let mut inner = inner_for_test();
        let dir_ino = inner.alloc_ino("d");
        let file_ino = inner.alloc_ino("d/f");
        let nested_ino = inner.alloc_ino("d/s/g");

        inner.remap_subtree("d", "e");

        assert_eq!(inner.path(&dir_ino), Some(&"e".to_string()));
        assert_eq!(inner.path(&file_ino), Some(&"e/f".to_string()));
        assert_eq!(inner.path(&nested_ino), Some(&"e/s/g".to_string()));
        assert!(!inner.path_to_ino.contains_key("d/f"));
    }

    /// An open handle must upload to the new key after its file is renamed.
    #[test]
    fn rename_retargets_open_handles() {
        let mut inner = inner_for_test();
        let ino = inner.alloc_ino("a.txt");
        inner.open_files.insert(
            7,
            OpenFile {
                ino,
                size: None,
                window: None,
                ..Default::default()
            },
        );

        inner.remap_subtree("a.txt", "b.txt");

        assert_eq!(
            inner
                .open_files
                .get(&7)
                .and_then(|f| inner.path(&f.ino))
                .map(String::as_str),
            Some("b.txt")
        );
    }

    #[test]
    fn only_the_last_handle_unlinks_staging() {
        let dir = crate::staging_dir_for(&std::env::temp_dir(), crate::current_uid()).unwrap();
        let mut inner = inner_for_test();
        inner.staging_dir = dir.clone();
        let ino = inner.alloc_ino("shared");
        let staging = stage_for_test(&mut inner, ino, b"data");
        for fh in 1..=2 {
            inner.open_files.insert(
                fh,
                OpenFile {
                    ino,
                    size: None,
                    window: None,
                    ..Default::default()
                },
            );
        }

        // First handle leaving must keep the file for the second one.
        inner.open_files.remove(&1);
        inner.release_staging(ino);
        assert!(staging.exists(), "staging removed while still referenced");

        inner.open_files.remove(&2);
        inner.release_staging(ino);
        assert!(
            !staging.exists(),
            "staging should be removed with the last handle"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    /// OBS reports a quota of 0 when none is configured, i.e. "unlimited".
    /// Treating that as a real limit would show `df` a full disk.
    #[test]
    fn zero_quota_means_unlimited_not_full() {
        let s = decide_usage(1234, Some(0));
        assert!(s.quota.is_none());
        assert_eq!(s.total, SYNTHETIC_TOTAL);
        assert_eq!(s.used, 1234);
    }

    #[test]
    fn no_quota_report_is_also_unlimited() {
        assert!(decide_usage(0, None).quota.is_none());
    }

    #[test]
    fn real_quota_is_reported_as_a_real_limit() {
        let s = decide_usage(10, Some(1000));
        assert_eq!(s.quota, Some(1000));
        assert_eq!(s.total, 1000);
        assert_eq!(s.used, 10);
    }

    /// Buckets can be over quota; `df` must not show negative free space.
    #[test]
    fn used_never_exceeds_total() {
        let s = decide_usage(5000, Some(1000));
        assert_eq!(s.total, 5000);
        assert_eq!(s.used, 5000);

        let bs = STATFS_BLOCK_SIZE as u64;
        let total_blocks = s.total / bs;
        let used_blocks = (s.used / bs).min(total_blocks);
        assert_eq!(total_blocks - used_blocks, 0);
    }

    #[test]
    fn xattr_round_trips_through_http_header_names() {
        for name in [
            b"user.colour".as_slice(),
            b"user.Colour",
            b"security.selinux",
            "user.中文".as_bytes(),
            b"user.\xff",
        ] {
            let key = xattr_key(name);
            let header =
                reqwest::header::HeaderName::from_bytes(xattr_header_key(&key).as_bytes()).unwrap();
            let received = header.as_str().strip_prefix("x-obs-meta-").unwrap();
            assert_eq!(received, key);
            assert_eq!(xattr_name_from_key(received).as_deref(), Some(name));
        }
        assert_ne!(xattr_key(b"user.colour"), xattr_key(b"user.Colour"));
        assert_eq!(xattr_key(b"user.colour"), "xdg.757365722e636f6c6f7572");
        for key in [
            "xdg.",
            "xdg.f",
            "xdg.zz",
            "xdg.+1",
            "xdg.AA",
            "xdg.610062",
            "xdg.dxnlci5jb2xvdxi",
            "xdg2.75736572",
        ] {
            assert_eq!(xattr_name_from_key(key), None, "{key}");
        }
    }

    #[test]
    fn staged_file_without_metadata_returns_error_and_preserves_data() {
        let dir = crate::staging_dir_for(&std::env::temp_dir(), crate::current_uid()).unwrap();
        let mut inner = inner_for_test();
        inner.staging_dir = dir.clone();
        let ino = inner.alloc_ino("backup");
        let staging = stage_for_test(&mut inner, ino, b"unsent backup");
        // resolve can find staging even when no metadata was cached.
        let error = inner
            .update_unix_meta("backup", Some(0o600), None, None, None)
            .expect_err("missing metadata must be reported rather than panicking");
        assert_eq!(errno_for_obs(&error), Errno::EIO);
        assert!(matches!(
            inner.ensure_meta("backup"),
            Err(ObsError::Other(_))
        ));
        assert_eq!(fs::read(&staging).unwrap(), b"unsent backup");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dropping_mount_removes_only_its_empty_session_directory() {
        let empty = crate::staging_dir_for(&std::env::temp_dir(), crate::current_uid()).unwrap();
        let pending = crate::staging_dir_for(&std::env::temp_dir(), crate::current_uid()).unwrap();
        fs::write(pending.join("ino-2"), b"unsent backup").unwrap();
        let client = inner_for_test().client;
        drop(ObsFs::new(
            client.clone(),
            empty.clone(),
            crate::obs::UploadTuning::default(),
        ));
        drop(ObsFs::new(
            client,
            pending.clone(),
            crate::obs::UploadTuning::default(),
        ));
        assert!(!empty.exists());
        assert_eq!(fs::read(pending.join("ino-2")).unwrap(), b"unsent backup");
        fs::remove_dir_all(pending).unwrap();
    }

    fn stage_for_test(inner: &mut Inner, ino: u64, data: &[u8]) -> PathBuf {
        let staging = inner.staging_path(ino);
        fs::write(&staging, data).unwrap();
        inner.files.get_mut(&ino).unwrap().staged = true;
        staging
    }

    fn mock_inner(mock: &crate::test_support::MockObs) -> Inner {
        let mut inner = inner_for_test();
        inner.client = mock.client();
        inner.staging_dir = mock.staging.clone();
        inner
    }

    #[test]
    fn completed_upload_can_be_renamed_and_rewritten_after_journal_cleanup_failure() {
        let mock = crate::test_support::MockObs::new("[]");
        let mut inner = mock_inner(&mock);
        inner.upload.threshold = 1;
        inner.client.remove_upload_journal =
            |_| Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        let ino = inner.alloc_ino("before");
        let staging = stage_for_test(&mut inner, ino, b"original");
        let journal = staging.with_extension("upload.yaml");
        inner
            .meta_cache
            .insert("before".into(), synthetic_meta(8, false, SystemTime::now()));
        inner.open_files.insert(
            1,
            OpenFile {
                ino,
                ..Default::default()
            },
        );
        inner.mark_pending(ino, "before").unwrap();
        inner.upload_staged_path("before").unwrap();
        assert!(!inner.files[&ino].pending);
        assert!(journal.exists());
        assert_eq!(mock.stats().uploads, 0);

        inner.rename_path("before", "after", 0).unwrap();
        assert_eq!(inner.path(&ino).map(String::as_str), Some("after"));
        assert!(inner.client.head_object("before").unwrap().is_none());
        assert_eq!(
            inner.client.get_range("after", 0, 8).unwrap().as_ref(),
            b"original"
        );

        inner.client.remove_upload_journal = |path| fs::remove_file(path);
        inner.mark_pending(ino, "after").unwrap();
        fs::write(&staging, b"rewritten").unwrap();
        inner.content_changed("after", 9);
        inner.upload_staged_path("after").unwrap();
        assert!(!journal.exists());
        assert!(!inner.files[&ino].pending);
        assert_eq!(
            inner.client.get_range("after", 0, 9).unwrap().as_ref(),
            b"rewritten"
        );
        assert_eq!(mock.stats().uploads, 0);
        assert_eq!(mock.stats().requests.get("DELETE after"), None);
        inner.open_files.remove(&1);
        inner.release_staging(ino);
        assert!(!staging.exists());
        assert!(!staging.with_extension("yaml").exists());
    }

    #[test]
    fn failed_completion_record_keeps_staging_pending_until_retry() {
        let mock = crate::test_support::MockObs::new("[]");
        let mut inner = mock_inner(&mock);
        inner.upload.threshold = 1;
        inner.client.remove_upload_journal = |path| {
            // Block the atomic journal replacement as well as its removal.
            let mut temp = path.as_os_str().to_owned();
            temp.push(".tmp");
            fs::create_dir(temp)?;
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        };
        let ino = inner.alloc_ino("before");
        let staging = stage_for_test(&mut inner, ino, b"recover me");
        let journal = staging.with_extension("upload.yaml");
        inner.meta_cache.insert(
            "before".into(),
            synthetic_meta(10, false, SystemTime::now()),
        );
        inner.mark_pending(ino, "before").unwrap();
        assert!(inner.upload_staged_path("before").is_err());
        assert!(inner.files[&ino].pending);
        assert!(!inner.files[&ino].busy);
        inner.release_staging(ino);
        assert_eq!(fs::read(&staging).unwrap(), b"recover me");
        assert!(staging.with_extension("yaml").exists());
        assert!(journal.exists());
        assert!(inner.rename_path("before", "after", 0).is_err());
        assert_eq!(inner.path(&ino).map(String::as_str), Some("before"));

        fs::remove_dir(staging.with_extension("upload.yaml.tmp")).unwrap();
        inner.client.remove_upload_journal = |path| fs::remove_file(path);
        inner.rename_path("before", "after", 0).unwrap();
        assert!(!inner.files[&ino].pending);
        assert!(!journal.exists());
        assert_eq!(
            inner.client.get_range("after", 0, 10).unwrap().as_ref(),
            b"recover me"
        );
        assert!(inner.client.head_object("before").unwrap().is_none());
        assert_eq!(mock.stats().uploads, 0);
        inner.release_staging(ino);
        assert!(!staging.exists());
    }

    #[test]
    fn failed_head_or_get_never_publishes_writable_staging() {
        for method in ["HEAD", "GET"] {
            let mock = crate::test_support::MockObs::new(&format!(
                r#"[{{"method":"{method}","key":"backup","status":403,"count":2}}]"#
            ));
            let mut inner = mock_inner(&mock);
            inner
                .client
                .put_object_with_meta("backup", b"original", &[])
                .unwrap();
            let ino = inner.alloc_ino("backup");
            assert!(inner.stage_existing(ino, "backup", false).is_err());
            assert!(!inner.staging_path(ino).exists());
            assert!(!inner.staging_path(ino).with_extension("download").exists());
            if method == "HEAD" {
                assert!(inner.stage_existing(ino, "backup", true).is_err());
                assert!(!inner.staging_path(ino).exists());
            }
            assert_eq!(inner.client.head_object("backup").unwrap().unwrap().size, 8);
        }
    }

    #[test]
    fn failed_upload_survives_last_reader_and_can_be_retried() {
        let mock =
            crate::test_support::MockObs::new(r#"[{"method":"PUT","key":"backup","status":403}]"#);
        let mut inner = mock_inner(&mock);
        let ino = inner.alloc_ino("backup");
        let staging = stage_for_test(&mut inner, ino, b"");
        inner
            .staging_writer(ino)
            .unwrap()
            .write_all_at(b"only copy", 0)
            .unwrap();
        inner
            .meta_cache
            .insert("backup".into(), synthetic_meta(9, false, SystemTime::now()));
        inner.mark_pending(ino, "backup").unwrap();
        for fh in [1, 2] {
            inner.open_files.insert(
                fh,
                OpenFile {
                    ino,
                    window: None,
                    size: None,
                    ..Default::default()
                },
            );
        }
        assert_eq!(
            errno_for_obs(&inner.upload_staged_path("backup").unwrap_err()),
            Errno::EACCES
        );
        inner.open_files.remove(&1);
        inner.release_staging(ino);
        assert!(inner.files[&ino].writer.is_some());
        inner.open_files.remove(&2);
        inner.release_staging(ino);
        assert!(
            inner.files[&ino].writer.is_none(),
            "failed uploads must release idle descriptors"
        );
        assert_eq!(fs::read(&staging).unwrap(), b"only copy");
        assert!(
            fs::read_to_string(staging.with_extension("yaml"))
                .unwrap()
                .contains("key: backup")
        );
        assert_eq!(inner.resolve("backup").unwrap().unwrap().2, 9);
        let _second_mount = ObsFs::new(
            mock.client(),
            mock.staging.clone(),
            crate::obs::UploadTuning::default(),
        );
        assert!(
            staging.exists(),
            "constructing another filesystem must not clean old staging"
        );
        inner.upload_staged_path("backup").unwrap();
        inner.release_staging(ino);
        assert!(!staging.exists());
        assert!(!staging.with_extension("yaml").exists());
        assert_eq!(
            inner.client.get_range("backup", 0, 9).unwrap().as_ref(),
            b"only copy"
        );
    }

    #[test]
    fn rewrite_truncate_and_chown_keep_all_metadata_after_fresh_head() {
        let mock = crate::test_support::MockObs::new("[]");
        let mut inner = mock_inner(&mock);
        let unix = UnixMeta {
            mode: libc::S_IFREG | 0o640,
            uid: 1234,
            gid: 5678,
            mtime: 1234567890,
        };
        let mut headers = crate::obs::unix_meta_headers(unix);
        headers.push((
            xattr_header_key(&xattr_key(b"user.colour")),
            B64.encode(b"blue"),
        ));
        headers.push(("x-obs-meta-backup-id".into(), "job-42".into()));
        inner
            .client
            .put_object_with_meta("backup", b"original", &headers)
            .unwrap();
        let ino = inner.alloc_ino("backup");
        let staged = inner.stage_existing(ino, "backup", false).unwrap();
        inner.mark_pending(ino, "backup").unwrap();
        fs::write(&staged, b"replacement").unwrap();
        inner.content_changed("backup", 11);
        inner
            .update_unix_meta("backup", None, Some(4321), None, None)
            .unwrap();
        inner.upload_staged_path("backup").unwrap();
        inner.release_staging(ino);
        // A new HEAD, with an empty cache, must recover attributes from OBS.
        inner.meta_cache.clear();
        inner.resolve("backup").unwrap();
        let meta = inner.meta_cache.get("backup").unwrap();
        assert_eq!(meta.unix.unwrap().mode, unix.mode);
        assert_eq!(meta.unix.unwrap().uid, 4321);
        assert_eq!(meta.unix.unwrap().gid, unix.gid);
        assert!(
            meta.extra_meta
                .contains(&(xattr_key(b"user.colour"), B64.encode(b"blue")))
        );
        assert!(
            meta.extra_meta
                .contains(&("backup-id".into(), "job-42".into()))
        );
        let _staged = inner.stage_existing(ino, "backup", false).unwrap();
        inner.mark_pending(ino, "backup").unwrap();
        inner.truncate_staging(ino, 4).unwrap();
        assert!(inner.files[&ino].writer.is_none());
        inner.content_changed("backup", 4);
        inner.upload_staged_path("backup").unwrap();
        let meta = inner.client.head_object("backup").unwrap().unwrap();
        assert_eq!(meta.unix.unwrap().mode, unix.mode);
        assert!(
            meta.x_obs_meta
                .contains(&(xattr_key(b"user.colour"), B64.encode(b"blue")))
        );
        assert_eq!(
            inner.client.get_range("backup", 0, 4).unwrap().as_ref(),
            b"repl"
        );
        assert_eq!(mock.stats().signature_failures, 0);
    }

    #[test]
    fn metadata_api_preserves_symlink_and_directory_metadata() {
        let mock = crate::test_support::MockObs::new("[]");
        let mut inner = mock_inner(&mock);
        let unix = UnixMeta {
            mode: libc::S_IFLNK | 0o777,
            uid: 12,
            gid: 34,
            mtime: 1234,
        };
        let mut headers = crate::obs::unix_meta_headers(unix);
        headers.push((
            xattr_header_key(crate::obs::meta_keys::SYMLINK_TARGET),
            "target".into(),
        ));
        inner
            .client
            .put_object_with_meta("link", b"", &headers)
            .unwrap();
        inner
            .update_unix_meta("link", None, Some(56), None, None)
            .unwrap();
        let meta = inner.client.head_object("link").unwrap().unwrap();
        assert_eq!(
            crate::obs::symlink_target(&meta.x_obs_meta).as_deref(),
            Some("target")
        );
        assert_eq!(meta.unix.unwrap().uid, 56);
        inner
            .client
            .put_object_with_meta(
                "dir/",
                b"",
                &crate::obs::unix_meta_headers(UnixMeta {
                    mode: libc::S_IFDIR | 0o750,
                    ..unix
                }),
            )
            .unwrap();
        inner
            .update_unix_meta("dir", Some(0o700), None, None, None)
            .unwrap();
        assert_eq!(
            inner
                .client
                .head_object("dir/")
                .unwrap()
                .unwrap()
                .unix
                .unwrap()
                .mode,
            libc::S_IFDIR | 0o700
        );
    }

    #[test]
    fn create_rolls_back_staging_and_inode_when_recovery_record_fails() {
        let mock = crate::test_support::MockObs::new("[]");
        let mut inner = mock_inner(&mock);
        let expected_ino = inner.next_ino;
        let blocked = inner.staging_path(expected_ino).with_extension("yaml.tmp");
        fs::create_dir(&blocked).unwrap();

        let owner = Owner {
            uid: 1000,
            gid: 1000,
        };
        assert!(inner.create_staged("new.txt", 0o644, 0o022, owner).is_err());
        assert!(!inner.staging_path(expected_ino).exists());
        assert!(!inner.path_to_ino.contains_key("new.txt"));
        assert!(!inner.meta_cache.contains_key("new.txt"));
        assert!(!inner.files.contains_key(&expected_ino));
        assert!(inner.resolve("new.txt").unwrap().is_none());
    }

    #[test]
    fn child_path_rejects_non_utf8_names() {
        use std::os::unix::ffi::OsStrExt;
        let mut inner = inner_for_test();
        let dir = inner.alloc_ino("dir");
        assert_eq!(
            inner.child_path(INodeNo::ROOT, OsStr::new("ok.txt")),
            Ok("ok.txt".into())
        );
        assert_eq!(
            inner.child_path(INodeNo(dir), OsStr::new("sub")),
            Ok("dir/sub".into())
        );
        assert_eq!(
            inner.child_path(INodeNo::ROOT, OsStr::from_bytes(b"bad\xffname")),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            inner.child_path(INodeNo(999), OsStr::new("x")),
            Err(Errno::ENOENT)
        );
    }

    #[test]
    fn usage_snapshot_retains_cached_quota_when_quota_request_fails() {
        let mock = crate::test_support::MockObs::with_config(crate::test_support::Config {
            quota: 4096,
            ..Default::default()
        });
        let fs = ObsFs::new(
            mock.client(),
            mock.staging.clone(),
            crate::obs::UploadTuning::default(),
        );
        let initial = fs.usage_snapshot();
        assert_eq!(initial.total, 4096);
        assert_eq!(initial.quota, Some(4096));

        // Simulate an expired cache followed by a quota API failure (403).
        let failing = crate::test_support::MockObs::with_config(crate::test_support::Config {
            quota: 4096,
            faults: serde_json::from_str(
                r#"[{"method":"GET","key":"","query":"quota","status":403}]"#,
            )
            .unwrap(),
            ..Default::default()
        });
        let fs = ObsFs::new(
            failing.client(),
            failing.staging.clone(),
            crate::obs::UploadTuning::default(),
        );
        fs.inner.lock().unwrap().usage_cache = Some((Instant::now() - USAGE_TTL, initial));
        let retained = fs.usage_snapshot();
        assert_eq!(retained.total, 4096);
        assert_eq!(retained.quota, Some(4096));

        // Succeeding with quota == 0 switches back to synthetic capacity.
        let unlimited = crate::test_support::MockObs::new("[]");
        let fs = ObsFs::new(
            unlimited.client(),
            unlimited.staging.clone(),
            crate::obs::UploadTuning::default(),
        );
        fs.inner.lock().unwrap().usage_cache = Some((Instant::now() - USAGE_TTL, initial));
        let cleared = fs.usage_snapshot();
        assert_eq!(cleared.total, SYNTHETIC_TOTAL);
        assert!(cleared.quota.is_none());
    }

    #[test]
    fn staging_download_releases_global_lock_for_unrelated_files() {
        use std::sync::mpsc;
        let mock = crate::test_support::MockObs::new(
            r#"[{"method":"GET","key":"slow","status":200,"body":"payload","delay_ms":500}]"#,
        );
        mock.client()
            .put_object_with_meta("slow", b"payload", &[])
            .unwrap();
        let fs = ObsFs::new(
            mock.client(),
            mock.staging.clone(),
            crate::obs::UploadTuning::default(),
        );
        let ino = fs.inner.lock().unwrap().alloc_ino("slow");
        let fs = &fs;
        std::thread::scope(|scope| {
            let (started_tx, started_rx) = mpsc::channel();
            let downloader = scope.spawn(move || {
                let inner = fs.lock_inode(ino);
                started_tx.send(()).unwrap();
                let (inner, staging) = fs.stage_existing(inner, ino, "slow", false).unwrap();
                assert!(inner.is_staged(ino));
                assert_eq!(fs::read(staging).unwrap(), b"payload");
            });
            started_rx.recv().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while !fs.inner.lock().unwrap().files[&ino].busy {
                assert!(Instant::now() < deadline, "download did not start");
                std::thread::sleep(Duration::from_millis(5));
            }
            // Unrelated operations can lock Inner immediately while download runs.
            let start = Instant::now();
            let other = fs.inner.lock().unwrap().alloc_ino("other");
            assert_ne!(other, ino);
            assert!(start.elapsed() < Duration::from_millis(200));

            // Same-inode lock waits until the download completes.
            let (same_tx, same_rx) = mpsc::channel();
            let waiter = scope.spawn(move || {
                let guard = fs.lock_inode(ino);
                assert!(guard.is_staged(ino));
                same_tx.send(()).unwrap();
            });
            assert!(same_rx.recv_timeout(Duration::from_millis(100)).is_err());
            downloader.join().unwrap();
            waiter.join().unwrap();
        });
    }
    mod mounted {
        use super::*;
        use crate::test_support::{MockObs, MountProcess};
        use std::ffi::{CStr, CString};
        use std::io::{Read, Seek, SeekFrom, Write};
        use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        fn positional_staging_io(mock: &MockObs, root: &Path) {
            let client = mock.client();
            client
                .put_object_with_meta("positional.bin", b"0123456789", &[])
                .unwrap();
            let path = root.join("positional.bin");
            // Open the direct-I/O reader before staging exists. Its subsequent
            // reads reach FUSE even when the writer has populated kernel pages.
            let reader = File::open(&path).unwrap();
            let writer = OpenOptions::new().write(true).open(&path).unwrap();
            let mut middle = [0; 4];
            reader.read_exact_at(&mut middle, 3).unwrap();
            assert_eq!(&middle, b"3456");

            writer.write_all_at(b"XY", 3).unwrap();
            writer.write_all_at(b"tail", 8197).unwrap();
            let mut first = OpenOptions::new().append(true).open(&path).unwrap();
            let mut second = OpenOptions::new().append(true).open(&path).unwrap();
            // Each append must use the current EOF, regardless of its cursor
            // or of another descriptor having extended the file.
            first.seek(SeekFrom::Start(0)).unwrap();
            first.write_all(b"-one").unwrap();
            second.seek(SeekFrom::Start(0)).unwrap();
            second.write_all(b"-two").unwrap();
            first.write_all(b"-three").unwrap();
            writer.write_all_at(b"Z", 1).unwrap();

            let mut expected = b"0Z2XY56789".to_vec();
            expected.resize(8197, 0);
            expected.extend_from_slice(b"tail-one-two-three");
            let mut actual = vec![0xff; expected.len()];
            reader.read_exact_at(&mut actual, 0).unwrap();
            assert_eq!(actual, expected);
            let mut tail = [0xff; 8];
            assert_eq!(
                reader
                    .read_at(&mut tail, expected.len() as u64 - 3)
                    .unwrap(),
                3
            );
            assert_eq!(&tail[..3], b"ree");
            assert_eq!(reader.read_at(&mut tail, expected.len() as u64).unwrap(), 0);

            writer.sync_all().unwrap();
            drop((first, second, writer, reader));
            assert_eq!(
                client
                    .get_range("positional.bin", 0, expected.len())
                    .unwrap(),
                expected
            );
        }

        fn concurrent_writeback(mock: &MockObs, root: &Path) {
            use std::sync::mpsc;
            use std::thread;
            mock.client()
                .put_object_with_meta("parallel-read", b"readable", &[])
                .unwrap();
            let mut reader = File::open(root.join("parallel-read")).unwrap();
            let mut other = File::create(root.join("parallel-other")).unwrap();
            let mut writer = File::create(root.join("parallel-upload")).unwrap();
            writer.write_all(b"first").unwrap();
            let syncing = writer.try_clone().unwrap();
            thread::scope(|scope| {
                let upload = scope.spawn(move || syncing.sync_all().unwrap());
                let deadline = Instant::now() + Duration::from_secs(5);
                while mock
                    .stats()
                    .requests
                    .get("PUT parallel-upload")
                    .copied()
                    .unwrap_or(0)
                    == 0
                {
                    assert!(Instant::now() < deadline, "upload did not reach OBS");
                    thread::sleep(Duration::from_millis(10));
                }
                let (same_tx, same_rx) = mpsc::channel();
                let same = scope.spawn(move || {
                    writer.write_all(b"-later").unwrap();
                    same_tx.send(()).unwrap();
                    writer.sync_all().unwrap();
                });
                let (other_tx, other_rx) = mpsc::channel();
                let independent = scope.spawn(move || {
                    let mut bytes = Vec::new();
                    reader.read_to_end(&mut bytes).unwrap();
                    assert_eq!(bytes, b"readable");
                    other.write_all(b"independent").unwrap();
                    other.sync_all().unwrap();
                    other_tx.send(()).unwrap();
                });
                let unrelated = other_rx.recv_timeout(Duration::from_secs(1));
                let same_blocked = same_rx.try_recv().is_err();
                upload.join().unwrap();
                same.join().unwrap();
                independent.join().unwrap();
                assert!(unrelated.is_ok(), "unrelated read/write blocked by upload");
                assert!(
                    same_blocked,
                    "same-inode write changed in-flight upload bytes"
                );
            });
            assert_eq!(
                fs::read(root.join("parallel-upload")).unwrap(),
                b"first-later"
            );
            assert_eq!(
                fs::read(root.join("parallel-other")).unwrap(),
                b"independent"
            );
        }

        fn lifecycle_regressions(mock: &MockObs, root: &Path) {
            // Publish a still-open temporary file under its final name.
            let old = root.join("open.tmp");
            let new = root.join("open.final");
            let mut file = File::create(&old).unwrap();
            file.write_all(b"first").unwrap();
            fs::rename(&old, &new).unwrap();
            file.write_all(b"second").unwrap();
            file.sync_all().unwrap();
            drop(file);
            assert_eq!(fs::read(&new).unwrap(), b"firstsecond");
            assert!(mock.client().head_object("open.tmp").unwrap().is_none());

            // Unlinked descriptors remain usable and cannot overwrite a new file.
            let path = root.join("unlinked");
            let mut old = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            old.write_all(b"old data").unwrap();
            fs::remove_file(&path).unwrap();
            assert_eq!(old.metadata().unwrap().nlink(), 0);
            write_file(&path, b"new data");
            old.set_len(3).unwrap();
            old.seek(SeekFrom::Start(0)).unwrap();
            old.write_all(b"OLD").unwrap();
            old.sync_all().unwrap();
            old.seek(SeekFrom::Start(0)).unwrap();
            let mut data = Vec::new();
            old.read_to_end(&mut data).unwrap();
            assert_eq!(data, b"OLD");
            drop(old);
            assert_eq!(fs::read(&path).unwrap(), b"new data");

            // Overwriting an open destination detaches its old writer too.
            let dst = root.join("replace-target");
            write_file(&dst, b"old target");
            let mut target = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&dst)
                .unwrap();
            write_file(&root.join("replace-source"), b"source");
            fs::rename(root.join("replace-source"), &dst).unwrap();
            let mut replacement = OpenOptions::new().append(true).open(&dst).unwrap();
            replacement.write_all(b" appended").unwrap();
            target.seek(SeekFrom::Start(0)).unwrap();
            target.write_all(b"changed").unwrap();
            target.sync_all().unwrap();
            drop(target);
            replacement.sync_all().unwrap();
            drop(replacement);
            assert_eq!(fs::read(&dst).unwrap(), b"source appended");

            // A remote deletion must disappear from newly opened directories.
            write_file(&root.join("external-deletion"), b"gone");
            let _ = fs::read_dir(root).unwrap().collect::<Vec<_>>();
            mock.client().delete_object("external-deletion").unwrap();
            assert!(
                !fs::read_dir(root)
                    .unwrap()
                    .any(|e| e.unwrap().file_name() == "external-deletion")
            );

            // The same remote read handle must never mix object generations.
            let client = mock.client();
            client
                .put_object_with_meta("snapshot", &vec![b'A'; 16 * 1024 * 1024], &[])
                .unwrap();
            let mut reader = File::open(root.join("snapshot")).unwrap();
            let mut buf = [0; 4096];
            reader.read_exact(&mut buf).unwrap();
            assert!(buf.iter().all(|b| *b == b'A'));
            client
                .put_object_with_meta("snapshot", &vec![b'B'; 16 * 1024 * 1024], &[])
                .unwrap();
            let mut fresh = File::open(root.join("snapshot")).unwrap();
            fresh.seek(SeekFrom::Start(8 * 1024 * 1024)).unwrap();
            fresh.read_exact(&mut buf).unwrap();
            assert!(buf.iter().all(|b| *b == b'B'));
            drop(fresh);
            reader.seek(SeekFrom::Start(8 * 1024 * 1024)).unwrap();
            if reader.read_exact(&mut buf).is_ok() {
                assert!(buf.iter().all(|b| *b == b'A'));
            }
            drop(reader);
        }
        fn c_path(path: &Path) -> CString {
            CString::new(path.as_os_str().as_bytes()).unwrap()
        }

        fn volume(path: &Path) -> libc::statvfs {
            let mut info = std::mem::MaybeUninit::uninit();
            assert_eq!(
                unsafe { libc::statvfs(c_path(path).as_ptr(), info.as_mut_ptr()) },
                0
            );
            unsafe { info.assume_init() }
        }

        fn set_xattr(path: &Path, name: &CStr, value: &[u8]) {
            let result = unsafe {
                libc::setxattr(
                    c_path(path).as_ptr(),
                    name.as_ptr(),
                    value.as_ptr().cast(),
                    value.len(),
                    0,
                )
            };
            assert_eq!(result, 0, "setxattr: {}", std::io::Error::last_os_error());
        }

        fn get_xattr(path: &Path, name: &CStr) -> std::io::Result<Vec<u8>> {
            let mut value = vec![0; 4096];
            let length = unsafe {
                libc::getxattr(
                    c_path(path).as_ptr(),
                    name.as_ptr(),
                    value.as_mut_ptr().cast(),
                    value.len(),
                )
            };
            if length < 0 {
                return Err(std::io::Error::last_os_error());
            }
            value.truncate(length as usize);
            Ok(value)
        }

        fn list_xattrs(path: &Path) -> Vec<String> {
            let mut value = vec![0u8; 4096];
            let length = unsafe {
                libc::listxattr(
                    c_path(path).as_ptr(),
                    value.as_mut_ptr().cast(),
                    value.len(),
                )
            };
            assert!(
                length >= 0,
                "listxattr: {}",
                std::io::Error::last_os_error()
            );
            value[..length as usize]
                .split(|b| *b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8(s.to_vec()).unwrap())
                .collect()
        }

        fn write_file(path: &Path, data: &[u8]) {
            let mut file = File::create(path).unwrap();
            file.write_all(data).unwrap();
            file.sync_all().unwrap();
        }

        fn read_as_other_user(path: &Path) -> Vec<u8> {
            let output = Command::new("cat")
                .arg(path)
                .uid(65534)
                .gid(65534)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            output.stdout
        }

        fn write_as_other_user(path: &Path, data: &[u8]) {
            let mut child = Command::new("tee")
                .arg(path)
                .uid(65534)
                .gid(65534)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(data).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        fn ownership_survives_remote_reload(mock: &MockObs, root: &Path) {
            let output = Command::new("sh")
                .args([
                    "-c",
                    "mkdir owned && printf data > owned/file && ln -s file owned/link",
                ])
                .current_dir(root)
                .uid(65534)
                .gid(65533)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let client = mock.client();
            for key in ["owned/", "owned/file", "owned/link"] {
                let local = fs::symlink_metadata(root.join(key)).unwrap();
                assert_eq!((local.uid(), local.gid()), (65534, 65533), "{key}");
                let remote = client.head_object(key).unwrap().unwrap().unix.unwrap();
                assert_eq!((remote.uid, remote.gid), (65534, 65533), "{key}");
            }
            let mut remount = MountProcess::spawn(mock, "ownership", None);
            assert!(remount.wait_mounted(), "{}", remount.log());
            for key in ["owned", "owned/file", "owned/link"] {
                let meta = fs::symlink_metadata(remount.mountpoint.join(key)).unwrap();
                assert_eq!((meta.uid(), meta.gid()), (65534, 65533), "{key}");
            }
            remount.terminate();
        }

        #[test]
        #[ignore = "requires /dev/fuse, fusermount3 and a built obs-mount binary"]
        fn round_trip() {
            OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/fuse")
                .expect("this test requires an accessible /dev/fuse");
            let mock = MockObs::new(
                r#"[{"method":"PUT","key":"parallel-upload","status":503,"delay_ms":3000}]"#,
            );
            // All test data stays inside this fresh directory. Use a numeric
            // unprivileged UID for cross-user checks; never create OS accounts.
            fs::set_permissions(&mock.staging, fs::Permissions::from_mode(0o755)).unwrap();
            let mut mount = MountProcess::spawn(&mock, "mnt", None);
            assert!(mount.wait_mounted(), "mount failed: {}", mount.log());
            let root = &mount.mountpoint;
            lifecycle_regressions(&mock, root);
            concurrent_writeback(&mock, root);
            positional_staging_io(&mock, root);

            write_file(&root.join("small.txt"), b"hello\n");
            assert_eq!(fs::read(root.join("small.txt")).unwrap(), b"hello\n");
            assert_eq!(fs::metadata(root.join("small.txt")).unwrap().len(), 6);
            for i in 1..=5 {
                write_file(&root.join("over.txt"), format!("v{i}").as_bytes());
            }
            assert_eq!(fs::read(root.join("over.txt")).unwrap(), b"v5");
            write_file(&root.join("append.txt"), b"a\n");
            {
                let mut file = OpenOptions::new()
                    .append(true)
                    .open(root.join("append.txt"))
                    .unwrap();
                file.write_all(b"b\n").unwrap();
                file.sync_all().unwrap();
            }
            assert_eq!(fs::read(root.join("append.txt")).unwrap(), b"a\nb\n");

            fs::create_dir_all(root.join("dir/sub/deep")).unwrap();
            write_file(&root.join("dir/sub/deep/file"), b"nested");
            assert_eq!(fs::read_dir(root.join("dir/sub/deep")).unwrap().count(), 1);
            fs::rename(root.join("small.txt"), root.join("renamed.txt")).unwrap();
            assert_eq!(fs::read(root.join("renamed.txt")).unwrap(), b"hello\n");
            fs::rename(root.join("dir"), root.join("moved")).unwrap();
            assert_eq!(
                fs::read(root.join("moved/sub/deep/file")).unwrap(),
                b"nested"
            );

            write_file(&root.join("truncate.txt"), b"0123456789");
            OpenOptions::new()
                .write(true)
                .open(root.join("truncate.txt"))
                .unwrap()
                .set_len(4)
                .unwrap();
            assert_eq!(fs::read(root.join("truncate.txt")).unwrap(), b"0123");
            write_file(&root.join("range.txt"), b"ABCDEFGHIJ");
            {
                let mut file = File::open(root.join("range.txt")).unwrap();
                file.seek(SeekFrom::Start(3)).unwrap();
                let mut range = [0; 4];
                file.read_exact(&mut range).unwrap();
                assert_eq!(&range, b"DEFG");
            }

            // Compare uploads with independent source files, including the
            // exact multipart threshold. A fresh mount below also rereads OBS.
            for (name, size) in [
                ("big.bin", 30 * 1024 * 1024),
                ("exact.bin", 25 * 1024 * 1024),
            ] {
                let data: Vec<_> = (0..size)
                    .map(|i| ((i * 31 + i / 257) % 251) as u8)
                    .collect();
                let source = mock.staging.join(name);
                fs::write(&source, data).unwrap();
                fs::copy(&source, root.join(name)).unwrap();
                assert_eq!(
                    crate::obs::md5_base64(&fs::read(root.join(name)).unwrap()),
                    crate::obs::md5_base64(&fs::read(source).unwrap())
                );
            }
            fs::remove_file(root.join("renamed.txt")).unwrap();
            assert!(!root.join("renamed.txt").exists());
            fs::create_dir(root.join("empty")).unwrap();
            fs::remove_dir(root.join("empty")).unwrap();
            assert!(!root.join("empty").exists());
            assert_eq!(
                fs::remove_dir(root.join("moved"))
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOTEMPTY)
            );
            for name in ["a b.txt", "中文.txt"] {
                write_file(&root.join(name), b"special");
                assert_eq!(fs::read(root.join(name)).unwrap(), b"special");
            }

            let usage = volume(root);
            assert_eq!(usage.f_frsize, 4096);
            assert_eq!(usage.f_blocks * usage.f_frsize, SYNTHETIC_TOTAL);
            assert!(usage.f_bavail > 0);

            let meta = root.join("meta.txt");
            write_file(&meta, b"metadata");
            fs::set_permissions(&meta, fs::Permissions::from_mode(0o640)).unwrap();
            assert_eq!(fs::metadata(&meta).unwrap().mode() & 0o777, 0o640);
            if crate::current_uid() == 0 {
                chown(&meta, Some(1234), Some(5678)).unwrap();
                assert_eq!(
                    (
                        fs::metadata(&meta).unwrap().uid(),
                        fs::metadata(&meta).unwrap().gid()
                    ),
                    (1234, 5678)
                );
            }
            let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_577_934_245);
            File::open(&meta)
                .unwrap()
                .set_times(std::fs::FileTimes::new().set_modified(modified))
                .unwrap();
            assert_eq!(fs::metadata(&meta).unwrap().modified().unwrap(), modified);
            write_file(&root.join("real.txt"), b"target");
            symlink("real.txt", root.join("link.txt")).unwrap();
            assert_eq!(
                fs::read_link(root.join("link.txt")).unwrap(),
                PathBuf::from("real.txt")
            );
            assert_eq!(fs::read(root.join("link.txt")).unwrap(), b"target");

            // Direct syscalls keep xattr coverage independent of external tools.
            mock.client()
                .put_object_with_meta(
                    "xattr-format",
                    b"",
                    &[
                        (
                            xattr_header_key(&xattr_key(b"user.note")),
                            "plain text".into(),
                        ),
                        ("x-obs-meta-xdg.dxnlci5jb2xvdxi".into(), B64.encode(b"blue")),
                    ],
                )
                .unwrap();
            let format_path = root.join("xattr-format");
            assert_eq!(list_xattrs(&format_path), ["user.note"]);
            assert_eq!(
                get_xattr(&format_path, c"user.note")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EIO)
            );
            assert_eq!(
                get_xattr(&format_path, c"user.colour")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENODATA)
            );
            let raw_name = c"user.\xff";
            set_xattr(&format_path, raw_name, b"\0\xff");
            assert_eq!(get_xattr(&format_path, raw_name).unwrap(), b"\0\xff");
            assert_eq!(
                get_xattr(&format_path, c"user.�")
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENODATA)
            );
            set_xattr(&meta, c"user.colour", b"blue");
            assert_eq!(get_xattr(&meta, c"user.colour").unwrap(), b"blue");
            assert!(list_xattrs(&meta).contains(&"user.colour".to_string()));
            std::thread::sleep(Duration::from_secs(6));
            assert_eq!(get_xattr(&meta, c"user.colour").unwrap(), b"blue");
            let before = fs::metadata(&meta).unwrap();
            {
                let mut file = OpenOptions::new().append(true).open(&meta).unwrap();
                file.write_all(b"more").unwrap();
                file.sync_all().unwrap();
                file.set_len(3).unwrap();
            }
            std::thread::sleep(Duration::from_secs(6));
            let after = fs::metadata(&meta).unwrap();
            assert_eq!(after.mode() & 0o777, 0o640);
            assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
            assert_eq!(get_xattr(&meta, c"user.colour").unwrap(), b"blue");
            set_xattr(&meta, c"user.owner", b"alice");
            let names = list_xattrs(&meta);
            assert!(
                names.contains(&"user.colour".to_string())
                    && names.contains(&"user.owner".to_string())
            );
            assert!(names.iter().all(|name| !name.starts_with("xdg.")));
            assert_eq!(
                unsafe { libc::removexattr(c_path(&meta).as_ptr(), c"user.colour".as_ptr()) },
                0
            );
            assert!(!list_xattrs(&meta).contains(&"user.colour".to_string()));
            assert_eq!(
                get_xattr(&meta, c"user.nope").unwrap_err().raw_os_error(),
                Some(libc::ENODATA)
            );

            let mut fresh = MountProcess::spawn(&mock, "fresh", None);
            assert!(fresh.wait_mounted(), "fresh mount failed: {}", fresh.log());
            let usage = volume(&fresh.mountpoint);
            assert!(
                usage.f_blocks > usage.f_bfree,
                "fresh mount must report used space"
            );
            assert_eq!(
                crate::obs::md5_base64(&fs::read(fresh.mountpoint.join("big.bin")).unwrap()),
                crate::obs::md5_base64(&fs::read(mock.staging.join("big.bin")).unwrap())
            );
            write_file(&fresh.mountpoint.join("fresh.txt"), b"path-style");
            assert_eq!(
                fs::read(fresh.mountpoint.join("fresh.txt")).unwrap(),
                b"path-style"
            );
            fresh.terminate();

            let mut external = MountProcess::spawn(&mock, "external-unmount", None);
            assert!(external.wait_mounted(), "{}", external.log());
            let output = Command::new("fusermount3")
                .args(["-u", "--"])
                .arg(&external.mountpoint)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(external.wait_exit().success(), "{}", external.log());
            assert!(!crate::test_support::is_mounted(&external.mountpoint));

            if crate::current_uid() == 0 {
                ownership_survives_remote_reload(&mock, root);
                assert_eq!(read_as_other_user(&root.join("real.txt")), b"target");
                write_as_other_user(&root.join("shared.txt"), b"from-other");
                assert_eq!(fs::read(root.join("shared.txt")).unwrap(), b"from-other");
                let mut unprivileged =
                    MountProcess::spawn(&mock, "unprivileged", Some((65534, 65534)));
                if unprivileged.wait_mounted() {
                    write_as_other_user(&unprivileged.mountpoint.join("user.txt"), b"non-root");
                    assert_eq!(
                        read_as_other_user(&unprivileged.mountpoint.join("user.txt")),
                        b"non-root"
                    );
                    unprivileged.terminate();
                } else {
                    let allowed = fs::read_to_string("/etc/fuse.conf")
                        .unwrap_or_default()
                        .lines()
                        .any(|line| {
                            line.split('#').next().unwrap_or("").trim() == "user_allow_other"
                        });
                    assert!(
                        !allowed,
                        "unprivileged mount failed despite user_allow_other: {}",
                        unprivileged.log()
                    );
                    assert!(
                        unprivileged.log().contains("user_allow_other"),
                        "missing configuration hint: {}",
                        unprivileged.log()
                    );
                }
            } else {
                eprintln!("SKIP: cross-user checks require root");
            }
            // Stop with a live unsynced writer: detach promptly, retain bytes.
            let mut pending = File::create(root.join("shutdown-pending")).unwrap();
            pending.write_all(b"recover after shutdown").unwrap();
            mount.terminate();
            drop(pending);
            let mut recovered = false;
            for session in fs::read_dir(mock.staging.join("mnt-tmp"))
                .unwrap()
                .flatten()
            {
                if !session.path().is_dir() {
                    continue;
                }
                for entry in fs::read_dir(session.path()).unwrap().flatten() {
                    if entry.file_name().to_string_lossy().starts_with("ino-")
                        && entry.path().extension().is_none()
                        && fs::read(entry.path()).unwrap() == b"recover after shutdown"
                    {
                        recovered = true;
                    }
                }
            }
            assert!(recovered, "SIGTERM discarded unsynced staging");
            assert_eq!(mock.stats().signature_failures, 0);
        }
    }
}
