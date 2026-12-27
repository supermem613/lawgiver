use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::facts::{FactDatabase, FileFacts};
use crate::schema::{legacy_default_schema_version, validate_schema_version, CACHE_SCHEMA_VERSION};
use crate::CoreError;

pub const BACKLINK_FILE: &str = "repo.json";
pub const DEFAULT_MAX_AGE_DAYS: u64 = 30;
const CACHE_KEY_PREFIX: &[u8] = b"lawgiver-cache-v1\0";
const WORKSPACE_SNAPSHOT_MAGIC: &[u8; 8] = b"LGWS\x04\x00\x00\x00";
const _: () = assert!(CACHE_SCHEMA_VERSION == 1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFileStat {
    pub rel_path: String,
    pub exists: bool,
    pub len: u64,
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedGitStatus {
    pub includes_unified_diff: bool,
    pub git_meta_manifest: Vec<SnapshotFileStat>,
    pub tracked_extra_manifest: Vec<SnapshotFileStat>,
    pub skipped_dirs: Vec<String>,
    pub skipped_files: Vec<String>,
    pub ignored_symlinks: Vec<String>,
    pub unignored_extra_roots: Vec<String>,
    /// Gitignored subdirectories discovered beneath `unignored_extra_roots` (for example
    /// `resources/decisions-runtime` or `native/webview2-host/bin`), pruned on live re-walks.
    pub ignored_extra_dirs: Vec<String>,
    pub unignored_extra_files: Vec<SnapshotFileStat>,
    pub porcelain_nul: Vec<u8>,
    pub unified_diff: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct WorkspaceSnapshotHeader {
    pub written_at_secs: u64,
    pub written_at_nanos: u32,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub languages_seen: Vec<String>,
    pub file_manifest: Vec<SnapshotFileStat>,
    pub extra_manifest: Vec<SnapshotFileStat>,
    pub git_status: Option<CachedGitStatus>,
    pub interner_symbol_count: usize,
    pub interner_offset: usize,
    pub interner_len: usize,
    pub relation_spans: Vec<(String, usize, usize)>,
}

/// Captures `(exists, len, mtime_secs, mtime_nanos)` for a path on disk.
pub fn stat_snapshot_path(abs_path: &Path, rel_path: String) -> SnapshotFileStat {
    match fs::metadata(abs_path) {
        Ok(meta) if meta.is_file() => {
            let (mtime_secs, mtime_nanos) = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| (d.as_secs(), d.subsec_nanos()))
                .unwrap_or((0, 0));
            SnapshotFileStat {
                rel_path,
                exists: true,
                len: meta.len(),
                mtime_secs,
                mtime_nanos,
            }
        }
        _ => SnapshotFileStat {
            rel_path,
            exists: false,
            len: 0,
            mtime_secs: 0,
            mtime_nanos: 0,
        },
    }
}

/// Returns true when `actual` matches `expected` and is strictly older than
/// `safe_mtime_cutoff_secs` (defeating coarse filesystem timestamp races).
pub fn snapshot_stat_matches(
    actual: &SnapshotFileStat,
    expected: &SnapshotFileStat,
    safe_mtime_cutoff_secs: u64,
) -> bool {
    if actual.exists != expected.exists {
        return false;
    }
    if !actual.exists {
        return true;
    }
    actual.len == expected.len
        && actual.mtime_secs == expected.mtime_secs
        && actual.mtime_nanos == expected.mtime_nanos
        && actual.mtime_secs < safe_mtime_cutoff_secs
}

/// Encodes a pre-interned, pre-sorted workspace `FactDatabase` snapshot along with its
/// stat-validation manifest.
pub fn encode_workspace_snapshot(
    written_at: SystemTime,
    files_scanned: usize,
    files_skipped: usize,
    languages_seen: &[String],
    file_manifest: &[SnapshotFileStat],
    extra_manifest: &[SnapshotFileStat],
    db: &FactDatabase,
) -> Vec<u8> {
    encode_workspace_snapshot_with_git(
        WorkspaceSnapshotInput {
            written_at,
            files_scanned,
            files_skipped,
            languages_seen,
            file_manifest,
            extra_manifest,
            git_status: None,
        },
        db,
    )
}

pub struct WorkspaceSnapshotInput<'a> {
    pub written_at: SystemTime,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub languages_seen: &'a [String],
    pub file_manifest: &'a [SnapshotFileStat],
    pub extra_manifest: &'a [SnapshotFileStat],
    pub git_status: Option<&'a CachedGitStatus>,
}

/// Encodes a pre-interned, pre-sorted workspace `FactDatabase` snapshot along with its
/// stat-validation manifests and optional stat-validated `CachedGitStatus`.
pub fn encode_workspace_snapshot_with_git(
    input: WorkspaceSnapshotInput<'_>,
    db: &FactDatabase,
) -> Vec<u8> {
    use rayon::prelude::*;

    let (written_at_secs, written_at_nanos) = input
        .written_at
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));

    let rels: Vec<_> = db
        .relations()
        .iter()
        .map(|(name, rel)| (name.as_str(), rel))
        .collect();
    let rel_plans: Vec<_> = rels
        .par_iter()
        .map(|&(name, rel)| (name, rel.plan_binary_encode()))
        .collect();

    let interner_len = db.interner.encoded_binary_len();
    let payload_total: usize = interner_len
        + rel_plans
            .iter()
            .map(|(_, plan)| plan.encoded_len())
            .sum::<usize>();

    let mut header =
        Vec::with_capacity(256 + input.file_manifest.len() * 64 + input.extra_manifest.len() * 64);
    header.extend_from_slice(WORKSPACE_SNAPSHOT_MAGIC);
    header.extend_from_slice(&written_at_secs.to_le_bytes());
    header.extend_from_slice(&written_at_nanos.to_le_bytes());
    header.extend_from_slice(&(input.files_scanned as u64).to_le_bytes());
    header.extend_from_slice(&(input.files_skipped as u64).to_le_bytes());

    encode_str_slice(&mut header, input.languages_seen);
    encode_stat_slice(&mut header, input.file_manifest);
    encode_stat_slice(&mut header, input.extra_manifest);
    encode_cached_git_status(&mut header, input.git_status);

    // Record section lengths and symbol count so the reader can decode the interner and all
    // relations in parallel before assembling the FactDatabase.
    header.extend_from_slice(&(db.interner.len() as u64).to_le_bytes());
    header.extend_from_slice(&(interner_len as u64).to_le_bytes());
    header.extend_from_slice(&(rel_plans.len() as u32).to_le_bytes());
    for (name, plan) in &rel_plans {
        encode_str(&mut header, name);
        header.extend_from_slice(&(plan.encoded_len() as u64).to_le_bytes());
    }

    // Allocate one OS demand-zeroed buffer so every worker faults and writes its own disjoint
    // slice directly into the final snapshot without intermediate 11+ MB allocations or copies.
    let mut out = vec![0u8; header.len() + payload_total];
    let (header_dst, payload_dst) = out.split_at_mut(header.len());
    header_dst.copy_from_slice(&header);
    let (interner_dst, mut rels_dst) = payload_dst.split_at_mut(interner_len);
    let mut rel_work = Vec::with_capacity(rel_plans.len());
    for (_, plan) in rel_plans {
        let len = plan.encoded_len();
        let (slot, rest) = rels_dst.split_at_mut(len);
        rels_dst = rest;
        rel_work.push((plan, slot));
    }

    rayon::join(
        || db.interner.encode_binary_into(interner_dst),
        || {
            rel_work
                .into_par_iter()
                .for_each(|(plan, slot)| plan.write_into(slot));
        },
    );
    out
}

/// Parses only the header, file manifests, and payload byte offsets of a workspace snapshot so
/// callers can validate mtimes before spending time decoding the `FactDatabase`.
pub fn decode_workspace_snapshot_header(bytes: &[u8]) -> Option<WorkspaceSnapshotHeader> {
    if bytes.get(..8) != Some(WORKSPACE_SNAPSHOT_MAGIC.as_slice()) {
        return None;
    }
    let mut pos = 8usize;
    let written_at_secs = snap_read_u64(bytes, &mut pos)?;
    let written_at_nanos = snap_read_u32(bytes, &mut pos)?;
    let files_scanned = usize::try_from(snap_read_u64(bytes, &mut pos)?).ok()?;
    let files_skipped = usize::try_from(snap_read_u64(bytes, &mut pos)?).ok()?;
    let languages_seen = decode_str_vec(bytes, &mut pos)?;
    let file_manifest = decode_stat_vec(bytes, &mut pos)?;
    let extra_manifest = decode_stat_vec(bytes, &mut pos)?;
    let git_status = decode_cached_git_status(bytes, &mut pos)?;

    let interner_symbol_count = usize::try_from(snap_read_u64(bytes, &mut pos)?).ok()?;
    let interner_len = usize::try_from(snap_read_u64(bytes, &mut pos)?).ok()?;
    let rel_count = snap_read_u32(bytes, &mut pos)? as usize;
    let mut rel_sizes: Vec<(String, usize)> = Vec::with_capacity(rel_count);
    for _ in 0..rel_count {
        let name = decode_str(bytes, &mut pos)?;
        let len = usize::try_from(snap_read_u64(bytes, &mut pos)?).ok()?;
        rel_sizes.push((name, len));
    }

    let interner_offset = pos;
    pos = pos.checked_add(interner_len)?;
    let mut relation_spans = Vec::with_capacity(rel_count);
    for (name, len) in rel_sizes {
        let offset = pos;
        pos = pos.checked_add(len)?;
        relation_spans.push((name, offset, len));
    }
    if pos != bytes.len() {
        return None;
    }

    Some(WorkspaceSnapshotHeader {
        written_at_secs,
        written_at_nanos,
        files_scanned,
        files_skipped,
        languages_seen,
        file_manifest,
        extra_manifest,
        git_status,
        interner_symbol_count,
        interner_offset,
        interner_len,
        relation_spans,
    })
}

fn encode_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u64).to_le_bytes());
    out.extend_from_slice(b);
}

fn decode_bytes(data: &[u8], pos: &mut usize) -> Option<Vec<u8>> {
    let len = usize::try_from(snap_read_u64(data, pos)?).ok()?;
    Some(snap_read_slice(data, pos, len)?.to_vec())
}

fn encode_cached_git_status(out: &mut Vec<u8>, git_status: Option<&CachedGitStatus>) {
    match git_status {
        None => out.push(0),
        Some(gs) => {
            out.push(1);
            out.push(u8::from(gs.includes_unified_diff));
            encode_stat_slice(out, &gs.git_meta_manifest);
            encode_stat_slice(out, &gs.tracked_extra_manifest);
            encode_str_slice(out, &gs.skipped_dirs);
            encode_str_slice(out, &gs.skipped_files);
            encode_str_slice(out, &gs.ignored_symlinks);
            encode_str_slice(out, &gs.unignored_extra_roots);
            encode_str_slice(out, &gs.ignored_extra_dirs);
            encode_stat_slice(out, &gs.unignored_extra_files);
            encode_bytes(out, &gs.porcelain_nul);
            encode_bytes(out, &gs.unified_diff);
        }
    }
}

fn decode_cached_git_status(data: &[u8], pos: &mut usize) -> Option<Option<CachedGitStatus>> {
    let present = *snap_read_slice(data, pos, 1)?.first()?;
    match present {
        0 => Some(None),
        1 => {
            let inc_byte = *snap_read_slice(data, pos, 1)?.first()?;
            if inc_byte > 1 {
                return None;
            }
            let git_meta_manifest = decode_stat_vec(data, pos)?;
            let tracked_extra_manifest = decode_stat_vec(data, pos)?;
            let skipped_dirs = decode_str_vec(data, pos)?;
            let skipped_files = decode_str_vec(data, pos)?;
            let ignored_symlinks = decode_str_vec(data, pos)?;
            let unignored_extra_roots = decode_str_vec(data, pos)?;
            let ignored_extra_dirs = decode_str_vec(data, pos)?;
            let unignored_extra_files = decode_stat_vec(data, pos)?;
            let porcelain_nul = decode_bytes(data, pos)?;
            let unified_diff = decode_bytes(data, pos)?;
            Some(Some(CachedGitStatus {
                includes_unified_diff: inc_byte == 1,
                git_meta_manifest,
                tracked_extra_manifest,
                skipped_dirs,
                skipped_files,
                ignored_symlinks,
                unignored_extra_roots,
                ignored_extra_dirs,
                unignored_extra_files,
                porcelain_nul,
                unified_diff,
            }))
        }
        _ => None,
    }
}

fn encode_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

fn encode_str_slice(out: &mut Vec<u8>, items: &[String]) {
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        encode_str(out, item);
    }
}

fn encode_stat_slice(out: &mut Vec<u8>, items: &[SnapshotFileStat]) {
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        encode_str(out, &item.rel_path);
        out.push(u8::from(item.exists));
        out.extend_from_slice(&item.len.to_le_bytes());
        out.extend_from_slice(&item.mtime_secs.to_le_bytes());
        out.extend_from_slice(&item.mtime_nanos.to_le_bytes());
    }
}

fn snap_read_slice<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    let slice = data.get(*pos..end)?;
    *pos = end;
    Some(slice)
}

fn snap_read_u32(data: &[u8], pos: &mut usize) -> Option<u32> {
    let bytes: [u8; 4] = snap_read_slice(data, pos, 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn snap_read_u64(data: &[u8], pos: &mut usize) -> Option<u64> {
    let bytes: [u8; 8] = snap_read_slice(data, pos, 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn decode_str(data: &[u8], pos: &mut usize) -> Option<String> {
    let len = snap_read_u32(data, pos)? as usize;
    let slice = snap_read_slice(data, pos, len)?;
    std::str::from_utf8(slice).ok().map(str::to_owned)
}

fn decode_str_vec(data: &[u8], pos: &mut usize) -> Option<Vec<String>> {
    let count = snap_read_u32(data, pos)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(decode_str(data, pos)?);
    }
    Some(out)
}

fn decode_stat_vec(data: &[u8], pos: &mut usize) -> Option<Vec<SnapshotFileStat>> {
    let count = snap_read_u32(data, pos)? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let rel_path = decode_str(data, pos)?;
        let exists_byte = *snap_read_slice(data, pos, 1)?.first()?;
        if exists_byte > 1 {
            return None;
        }
        let len = snap_read_u64(data, pos)?;
        let mtime_secs = snap_read_u64(data, pos)?;
        let mtime_nanos = snap_read_u32(data, pos)?;
        out.push(SnapshotFileStat {
            rel_path,
            exists: exists_byte == 1,
            len,
            mtime_secs,
            mtime_nanos,
        });
    }
    Some(out)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStats {
    pub hits: usize,
    pub misses: usize,
    pub writes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheStatus {
    pub directory: String,
    pub entries: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoBacklink {
    #[serde(default = "legacy_default_schema_version", alias = "schema_version")]
    pub schema_version: u32,
    pub repo_root: String,
    pub repo_hash: String,
    pub last_accessed_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheBucketSummary {
    pub bucket_dir: String,
    pub repo_root: Option<String>,
    pub repo_exists: bool,
    pub last_accessed_unix: Option<u64>,
    pub entries: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheRootStatus {
    pub cache_root: String,
    pub exists: bool,
    pub buckets: usize,
    pub orphaned_buckets: usize,
    pub total_entries: usize,
    pub total_bytes: u64,
    pub details: Vec<CacheBucketSummary>,
}

#[derive(Debug, Clone, Copy)]
pub struct CleanOptions {
    pub max_age_days: u64,
    pub dry_run: bool,
    pub all: bool,
}

impl Default for CleanOptions {
    fn default() -> Self {
        Self {
            max_age_days: DEFAULT_MAX_AGE_DAYS,
            dry_run: false,
            all: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanReport {
    pub cache_root: String,
    pub dry_run: bool,
    pub max_age_days: u64,
    pub removed_buckets: usize,
    pub orphaned_repos: Vec<String>,
    pub expired_entries: usize,
    pub freed_bytes: u64,
    pub remaining_buckets: usize,
    pub remaining_entries: usize,
}

/// Content-addressed flat binary file cache backed by BLAKE3 keys and `postcard`.
///
/// Uses plain sharded files on disk with zero database engines and zero daemon processes.
#[derive(Debug, Clone)]
pub struct FlatCache {
    root: PathBuf,
    repo_root: Option<PathBuf>,
    repo_hash: Option<String>,
    incompatible_bucket: bool,
}

impl FlatCache {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            repo_root: None,
            repo_hash: None,
            incompatible_bucket: false,
        }
    }

    /// Creates a per-repo namespaced cache bucket `<cache_root>/<repo_hash>/`
    /// and records a `repo.json` backlink for `lawgiver clean`.
    pub fn for_repo(cache_root: impl AsRef<Path>, repo_root: impl AsRef<Path>) -> Self {
        let canonical = fs::canonicalize(repo_root.as_ref())
            .unwrap_or_else(|_| repo_root.as_ref().to_path_buf());
        let display = strip_verbatim_prefix(&canonical);
        let repo_hash = repo_bucket_hash(&display);
        let bucket = cache_root.as_ref().join(&repo_hash);
        let mut cache = Self {
            root: bucket,
            repo_root: Some(PathBuf::from(&display)),
            repo_hash: Some(repo_hash),
            incompatible_bucket: false,
        };
        if cache.touch_backlink().is_err() {
            cache.incompatible_bucket = true;
        }
        cache
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn touch_backlink(&self) -> Result<(), CoreError> {
        // `clean_root` ages buckets in whole days, so refreshing `repo.json` hourly avoids a
        // redundant disk write on every warm `enforce` run while keeping aging accurate.
        const BACKLINK_REFRESH_INTERVAL_SECS: u64 = 3600;

        let (Some(repo_root), Some(repo_hash)) = (&self.repo_root, &self.repo_hash) else {
            return Ok(());
        };
        let backlink_path = self.root.join(BACKLINK_FILE);
        let repo_root_str = repo_root.to_string_lossy();
        let now = unix_now();
        match validate_existing_backlink(&backlink_path) {
            Ok(existing) => {
                if existing.repo_root == repo_root_str.as_ref()
                    && existing.repo_hash == *repo_hash
                    && now.saturating_sub(existing.last_accessed_unix)
                        < BACKLINK_REFRESH_INTERVAL_SECS
                {
                    return Ok(());
                }
            }
            Err(CoreError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        fs::create_dir_all(&self.root)?;
        let meta = RepoBacklink {
            schema_version: CACHE_SCHEMA_VERSION,
            repo_root: repo_root_str.into_owned(),
            repo_hash: repo_hash.clone(),
            last_accessed_unix: now,
        };
        let json = serde_json::to_vec_pretty(&meta)
            .map_err(|err| CoreError::CacheCodec(err.to_string()))?;
        fs::write(backlink_path, json)?;
        Ok(())
    }

    pub fn cache_key(
        content_hash: &str,
        extractor_id: &str,
        extractor_version: &str,
        rel_path: &str,
    ) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CACHE_KEY_PREFIX);
        hasher.update(content_hash.as_bytes());
        hasher.update(b"\0");
        hasher.update(extractor_id.as_bytes());
        hasher.update(b"\0");
        hasher.update(extractor_version.as_bytes());
        hasher.update(b"\0");
        hasher.update(rel_path.as_bytes());
        hasher.finalize().to_hex().to_string()
    }

    fn entry_path(&self, key: &str) -> PathBuf {
        let shard = &key[..2];
        self.root.join(shard).join(format!("{key}.bin"))
    }

    pub fn get(
        &self,
        content_hash: &str,
        extractor_id: &str,
        extractor_version: &str,
        rel_path: &str,
    ) -> Option<FileFacts> {
        if self.incompatible_bucket {
            return None;
        }
        let key = Self::cache_key(content_hash, extractor_id, extractor_version, rel_path);
        let path = self.entry_path(&key);
        let bytes = fs::read(path).ok()?;
        let facts: FileFacts = postcard::from_bytes(&bytes).ok()?;
        if facts.content_hash == content_hash
            && facts.extractor_id == extractor_id
            && facts.extractor_version == extractor_version
            && facts.path == rel_path
        {
            Some(facts)
        } else {
            None
        }
    }

    pub fn put(&self, facts: &FileFacts) -> Result<(), CoreError> {
        if self.incompatible_bucket {
            return Err(CoreError::CacheCodec(
                "refusing to write into cache bucket with incompatible repo.json schema version"
                    .into(),
            ));
        }
        let key = Self::cache_key(
            &facts.content_hash,
            &facts.extractor_id,
            &facts.extractor_version,
            &facts.path,
        );
        let path = self.entry_path(&key);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let encoded =
            postcard::to_allocvec(facts).map_err(|err| CoreError::CacheCodec(err.to_string()))?;
        let tmp_name = format!(
            ".{key}.{}.{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        );
        let tmp_path = path
            .parent()
            .unwrap_or(&self.root)
            .join(tmp_name.replace(['(', ')'], "_"));
        fs::write(&tmp_path, encoded)?;
        // Windows rename fails if the destination exists; remove destination and retry once.
        if fs::rename(&tmp_path, &path).is_err() {
            let _ = fs::remove_file(&path);
            if let Err(err) = fs::rename(&tmp_path, &path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(CoreError::Io(err));
            }
        }
        Ok(())
    }

    /// Reads raw bytes of a sharded workspace snapshot stored under `<key[..2]>/<key>.bin`.
    pub fn read_snapshot_bytes(&self, key: &str) -> Option<Vec<u8>> {
        if self.incompatible_bucket || key.len() < 2 {
            return None;
        }
        let path = self.entry_path(key);
        fs::read(path).ok()
    }

    /// Atomically writes raw bytes of a sharded workspace snapshot under `<key[..2]>/<key>.bin`.
    /// Because it uses the same `<2-hex>/<64-hex>.bin` naming as per-file entries, `clear()`,
    /// `status()`, and `clean_root()` manage snapshot lifetime automatically.
    pub fn write_snapshot_bytes(&self, key: &str, bytes: &[u8]) -> Result<(), CoreError> {
        if self.incompatible_bucket {
            return Err(CoreError::CacheCodec(
                "refusing to write into cache bucket with incompatible repo.json schema version"
                    .into(),
            ));
        }
        let path = self.entry_path(key);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp_name = format!(
            ".{key}.{}.{:?}.tmp",
            std::process::id(),
            std::thread::current().id()
        );
        let tmp_path = path
            .parent()
            .unwrap_or(&self.root)
            .join(tmp_name.replace(['(', ')'], "_"));
        fs::write(&tmp_path, bytes)?;
        if fs::rename(&tmp_path, &path).is_err() {
            let _ = fs::remove_file(&path);
            if let Err(err) = fs::rename(&tmp_path, &path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(CoreError::Io(err));
            }
        }
        Ok(())
    }

    pub fn status(&self) -> Result<CacheStatus, CoreError> {
        let mut entries = 0usize;
        let mut bytes = 0u64;
        if self.root.exists() {
            for shard in fs::read_dir(&self.root)? {
                let shard = shard?;
                if shard.file_type()?.is_dir() {
                    for entry in fs::read_dir(shard.path())? {
                        let entry = entry?;
                        let meta = entry.metadata()?;
                        if meta.is_file() {
                            entries += 1;
                            bytes += meta.len();
                        }
                    }
                }
            }
        }
        Ok(CacheStatus {
            directory: self.root.to_string_lossy().to_string(),
            entries,
            bytes,
        })
    }

    pub fn clear(&self) -> Result<usize, CoreError> {
        if !self.root.exists() {
            return Ok(0);
        }
        if self.incompatible_bucket {
            return Err(CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "cannot clear cache bucket `{}` with incompatible schema version",
                    self.root.display()
                ),
            )));
        }
        let backlink_path = self.root.join(BACKLINK_FILE);
        if backlink_path.exists() {
            if let Err(err) = validate_existing_backlink(&backlink_path) {
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("cannot clear cache bucket `{}`: {err}", self.root.display()),
                )));
            }
        }
        let (removed, _, _) = remove_owned_bucket(&self.root, false)?;
        Ok(removed)
    }

    /// Inspects all repo buckets under a shared cache root (e.g. `~/.lawgiver/cache`).
    pub fn inspect_root(cache_root: &Path) -> Result<CacheRootStatus, CoreError> {
        if !cache_root.exists() {
            return Ok(CacheRootStatus {
                cache_root: cache_root.to_string_lossy().to_string(),
                exists: false,
                buckets: 0,
                orphaned_buckets: 0,
                total_entries: 0,
                total_bytes: 0,
                details: Vec::new(),
            });
        }

        let mut details = Vec::new();
        let mut total_entries = 0usize;
        let mut total_bytes = 0u64;
        let mut orphaned_buckets = 0usize;

        for entry in fs::read_dir(cache_root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let bucket_path = entry.path();
            let backlink = read_backlink(&bucket_path);
            let (entries, bytes) = count_bucket_files(&bucket_path)?;
            let repo_exists = backlink
                .as_ref()
                .map(|b| Path::new(&b.repo_root).exists())
                .unwrap_or(false);
            if backlink.is_some() && !repo_exists {
                orphaned_buckets += 1;
            }
            total_entries += entries;
            total_bytes += bytes;
            details.push(CacheBucketSummary {
                bucket_dir: entry.file_name().to_string_lossy().to_string(),
                repo_root: backlink.as_ref().map(|b| b.repo_root.clone()),
                repo_exists,
                last_accessed_unix: backlink.as_ref().map(|b| b.last_accessed_unix),
                entries,
                bytes,
            });
        }

        details.sort_by(|a, b| a.bucket_dir.cmp(&b.bucket_dir));

        Ok(CacheRootStatus {
            cache_root: cache_root.to_string_lossy().to_string(),
            exists: true,
            buckets: details.len(),
            orphaned_buckets,
            total_entries,
            total_bytes,
            details,
        })
    }

    /// Cleans orphaned repo buckets (deleted repo backlinks) and aged-out cache entries.
    pub fn clean_root(cache_root: &Path, opts: CleanOptions) -> Result<CleanReport, CoreError> {
        let mut report = CleanReport {
            cache_root: cache_root.to_string_lossy().to_string(),
            dry_run: opts.dry_run,
            max_age_days: opts.max_age_days,
            removed_buckets: 0,
            orphaned_repos: Vec::new(),
            expired_entries: 0,
            freed_bytes: 0,
            remaining_buckets: 0,
            remaining_entries: 0,
        };

        if !cache_root.exists() {
            return Ok(report);
        }

        let now = SystemTime::now();
        let max_age = Duration::from_secs(opts.max_age_days.saturating_mul(86_400));

        for entry in fs::read_dir(cache_root)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let bucket_path = entry.path();
            let bucket_name = entry.file_name().to_string_lossy().to_string();
            // Verify both that `repo.json` parses AND that its recorded hash matches the bucket directory name.
            let Some(backlink) = read_backlink(&bucket_path) else {
                continue;
            };
            if backlink.repo_hash != bucket_name
                || repo_bucket_hash(&backlink.repo_root) != backlink.repo_hash
            {
                continue;
            }

            // Full wipe mode (`-A`): remove only owned `.bin` files, empty 2-hex shards, and `repo.json`.
            if opts.all {
                let (removed_entries, freed, fully_removed) =
                    remove_owned_bucket(&bucket_path, opts.dry_run)?;
                if fully_removed {
                    report.removed_buckets += 1;
                } else {
                    report.remaining_buckets += 1;
                }
                report.expired_entries += removed_entries;
                report.freed_bytes += freed;
                if !Path::new(&backlink.repo_root).exists() {
                    report.orphaned_repos.push(backlink.repo_root.clone());
                }
                continue;
            }

            // Orphaned repo backlink check: prune owned cache files if target repository no longer exists.
            if !Path::new(&backlink.repo_root).exists() {
                let (removed_entries, freed, fully_removed) =
                    remove_owned_bucket(&bucket_path, opts.dry_run)?;
                if fully_removed {
                    report.removed_buckets += 1;
                } else {
                    report.remaining_buckets += 1;
                }
                report.orphaned_repos.push(backlink.repo_root.clone());
                report.expired_entries += removed_entries;
                report.freed_bytes += freed;
                continue;
            }

            // Age-out check on individual owned `<64-hex>.bin` entries inside valid 2-hex-char shards.
            let mut remaining_in_bucket = 0usize;
            for shard in fs::read_dir(&bucket_path)? {
                let shard = shard?;
                if !shard.file_type()?.is_dir() {
                    continue;
                }
                let shard_name = shard.file_name().to_string_lossy().to_string();
                if !is_valid_shard_name(&shard_name) {
                    continue;
                }
                let mut shard_remaining = 0usize;
                for file in fs::read_dir(shard.path())? {
                    let file = file?;
                    let meta = file.metadata()?;
                    if !meta.is_file() {
                        continue;
                    }
                    let fname = file.file_name().to_string_lossy().to_string();
                    if !is_owned_cache_entry_file(&shard_name, &fname) {
                        continue;
                    }
                    let age = meta
                        .modified()
                        .ok()
                        .and_then(|m| now.duration_since(m).ok())
                        .unwrap_or_default();
                    if age > max_age {
                        if !opts.dry_run {
                            fs::remove_file(file.path())?;
                        }
                        report.expired_entries += 1;
                        report.freed_bytes += meta.len();
                    } else {
                        shard_remaining += 1;
                        remaining_in_bucket += 1;
                    }
                }
                if shard_remaining == 0 && !opts.dry_run {
                    // Only removes empty shard dirs; preserves unknown files if any were placed there.
                    let _ = fs::remove_dir(shard.path());
                }
            }

            // If bucket has no remaining cache entries and its backlink is aged out, safely prune owned files.
            let bucket_aged = unix_now().saturating_sub(backlink.last_accessed_unix)
                > opts.max_age_days.saturating_mul(86_400);
            if remaining_in_bucket == 0 && bucket_aged {
                let (_, _, fully_removed) = remove_owned_bucket(&bucket_path, opts.dry_run)?;
                if fully_removed {
                    report.removed_buckets += 1;
                } else {
                    report.remaining_buckets += 1;
                }
            } else {
                report.remaining_buckets += 1;
                report.remaining_entries += remaining_in_bucket;
            }
        }

        report.orphaned_repos.sort();
        Ok(report)
    }
}

/// Removes ONLY lawgiver-owned `<64-hex>.bin` entries whose prefix matches their 2-hex shard,
/// empty shard dirs, and `repo.json`. Never removes unknown files (including unrelated `.bin`
/// files) or non-empty dirs containing user data.
fn remove_owned_bucket(bucket_path: &Path, dry_run: bool) -> Result<(usize, u64, bool), CoreError> {
    let mut removed_entries = 0usize;
    let mut freed_bytes = 0u64;
    let mut has_unknown = false;

    for entry in fs::read_dir(bucket_path)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        if entry.file_type()?.is_dir() && is_valid_shard_name(&name) {
            let mut shard_has_unknown = false;
            for child in fs::read_dir(&path)? {
                let child = child?;
                let cname = child.file_name().to_string_lossy().to_string();
                let meta = child.metadata()?;
                if meta.is_file() && is_owned_cache_entry_file(&name, &cname) {
                    if !dry_run {
                        fs::remove_file(child.path())?;
                    }
                    removed_entries += 1;
                    freed_bytes += meta.len();
                } else {
                    shard_has_unknown = true;
                }
            }
            if shard_has_unknown {
                has_unknown = true;
            } else if !dry_run {
                let _ = fs::remove_dir(&path);
            }
        } else if entry.file_type()?.is_file() && name == BACKLINK_FILE {
            if !dry_run {
                fs::remove_file(&path)?;
            }
        } else {
            has_unknown = true;
        }
    }

    if !has_unknown && !dry_run && fs::remove_dir(bucket_path).is_err() {
        has_unknown = true;
    }

    Ok((removed_entries, freed_bytes, !has_unknown))
}

fn is_valid_shard_name(name: &str) -> bool {
    name.len() == 2 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_owned_cache_entry_file(shard_name: &str, file_name: &str) -> bool {
    let Some(stem) = file_name.strip_suffix(".bin") else {
        return false;
    };
    is_valid_shard_name(shard_name)
        && stem.len() == 64
        && stem.starts_with(shard_name)
        && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn repo_bucket_hash(normalized_path: &str) -> String {
    let key = if cfg!(windows) {
        normalized_path.to_ascii_lowercase()
    } else {
        normalized_path.to_owned()
    };
    let hash = blake3::hash(key.as_bytes()).to_hex();
    hash[..16].to_owned()
}

fn strip_verbatim_prefix(path: &Path) -> String {
    let s = path.to_string_lossy().to_string();
    #[cfg(windows)]
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        return stripped.to_owned();
    }
    s
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn validate_existing_backlink(path: &Path) -> Result<RepoBacklink, CoreError> {
    let raw = fs::read_to_string(path)?;
    if !raw.trim_start().starts_with('{') {
        return Err(CoreError::CacheCodec(
            "invalid cache backlink JSON: expected JSON object".to_string(),
        ));
    }
    let backlink: RepoBacklink =
        serde_json::from_str(&raw).map_err(|err| CoreError::CacheCodec(err.to_string()))?;
    validate_schema_version(
        "cache backlink",
        backlink.schema_version,
        CACHE_SCHEMA_VERSION,
    )
    .map_err(CoreError::CacheCodec)?;
    Ok(backlink)
}

fn read_backlink(bucket_path: &Path) -> Option<RepoBacklink> {
    validate_existing_backlink(&bucket_path.join(BACKLINK_FILE)).ok()
}

fn count_bucket_files(bucket_path: &Path) -> Result<(usize, u64), CoreError> {
    let mut entries = 0usize;
    let mut bytes = 0u64;
    for item in fs::read_dir(bucket_path)? {
        let item = item?;
        let ft = item.file_type()?;
        if ft.is_dir() {
            for file in fs::read_dir(item.path())? {
                let file = file?;
                let meta = file.metadata()?;
                if meta.is_file() {
                    entries += 1;
                    bytes += meta.len();
                }
            }
        } else if ft.is_file() {
            bytes += item.metadata()?.len();
        }
    }
    Ok((entries, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::facts::{RawFact, RawValue};

    #[test]
    fn round_trip_and_version_invalidation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = FlatCache::new(dir.path().join("cache"));
        let entry = FileFacts {
            path: "src/lib.rs".into(),
            language: "rust".into(),
            extractor_id: "rust-syn".into(),
            extractor_version: "1".into(),
            content_hash: "abc123".into(),
            facts: vec![RawFact::new(
                "file",
                vec![RawValue::str("src/lib.rs"), RawValue::str("rust")],
            )],
        };

        assert!(cache.get("abc123", "rust-syn", "1", "src/lib.rs").is_none());
        cache.put(&entry).expect("put");
        let loaded = cache
            .get("abc123", "rust-syn", "1", "src/lib.rs")
            .expect("cache hit");
        assert_eq!(loaded, entry);
        // Changing extractor version must not return stale facts.
        assert!(cache.get("abc123", "rust-syn", "2", "src/lib.rs").is_none());

        let status = cache.status().expect("status");
        assert_eq!(status.entries, 1);
        assert!(status.bytes > 0);

        let cleared = cache.clear().expect("clear");
        assert_eq!(cleared, 1);
        assert_eq!(cache.status().expect("status after clear").entries, 0);
    }

    #[test]
    fn clean_removes_orphaned_repo_buckets_and_preserves_live_repos() {
        let root = tempfile::tempdir().expect("tempdir");
        let cache_root = root.path().join("cache");
        let live_repo = root.path().join("live-repo");
        let gone_repo = root.path().join("gone-repo");
        fs::create_dir_all(&live_repo).expect("mkdir live");
        fs::create_dir_all(&gone_repo).expect("mkdir gone");

        let live_cache = FlatCache::for_repo(&cache_root, &live_repo);
        let gone_cache = FlatCache::for_repo(&cache_root, &gone_repo);

        let sample = FileFacts {
            path: "src/main.rs".into(),
            language: "rust".into(),
            extractor_id: "rust-syn".into(),
            extractor_version: "1".into(),
            content_hash: "deadbeef".into(),
            facts: vec![],
        };
        live_cache.put(&sample).expect("put live");
        gone_cache.put(&sample).expect("put gone");

        // Delete the second repo to make its cache bucket orphaned.
        fs::remove_dir_all(&gone_repo).expect("remove gone repo");

        let dry = FlatCache::clean_root(
            &cache_root,
            CleanOptions {
                max_age_days: 30,
                dry_run: true,
                all: false,
            },
        )
        .expect("dry clean");
        assert_eq!(dry.removed_buckets, 1);
        assert_eq!(dry.orphaned_repos.len(), 1);
        assert_eq!(dry.remaining_buckets, 1);
        // Dry run must not delete anything yet.
        assert_eq!(
            FlatCache::inspect_root(&cache_root)
                .expect("inspect")
                .buckets,
            2
        );

        let cleaned = FlatCache::clean_root(
            &cache_root,
            CleanOptions {
                max_age_days: 30,
                dry_run: false,
                all: false,
            },
        )
        .expect("real clean");
        assert_eq!(cleaned.removed_buckets, 1);
        assert_eq!(cleaned.remaining_buckets, 1);
        assert_eq!(cleaned.remaining_entries, 1);
        assert_eq!(
            FlatCache::inspect_root(&cache_root)
                .expect("inspect after")
                .buckets,
            1
        );

        // Unrelated directories lacking repo.json, forged repo.json hashes, and unknown files
        // inside a real bucket must all survive even full wipe (-A).
        let unrelated = cache_root.join("not-a-lawgiver-bucket");
        fs::create_dir_all(&unrelated).expect("mkdir unrelated");
        let keep_file = unrelated.join("important.txt");
        fs::write(&keep_file, "do not delete").expect("write keep");

        let forged = cache_root.join("forged-dir");
        fs::create_dir_all(&forged).expect("mkdir forged");
        fs::write(
            forged.join(BACKLINK_FILE),
            r#"{"repoRoot":"C:\\nonexistent","repoHash":"deadbeef00000000","lastAccessedUnix":1}"#,
        )
        .expect("write forged");
        let forged_note = forged.join("keep.txt");
        fs::write(&forged_note, "keep").expect("write forged keep");

        let unknown_inside_live = live_cache.root().join("user-note.txt");
        fs::write(&unknown_inside_live, "do not delete me").expect("write unknown");

        // Unrelated `.bin` file inside a valid 2-hex shard (wrong hash length or wrong shard prefix)
        // must also survive cleanup.
        let shard_aa = live_cache.root().join("aa");
        fs::create_dir_all(&shard_aa).expect("mkdir shard aa");
        let unrelated_bin = shard_aa.join("unrelated-user-file.bin");
        fs::write(&unrelated_bin, b"not a lawgiver cache entry").expect("write unrelated bin");
        let wrong_prefix_bin = shard_aa.join(format!("{}.bin", "b".repeat(64)));
        fs::write(&wrong_prefix_bin, b"wrong shard prefix").expect("write wrong prefix bin");

        let wipe = FlatCache::clean_root(
            &cache_root,
            CleanOptions {
                max_age_days: 30,
                dry_run: false,
                all: true,
            },
        )
        .expect("wipe");
        assert_eq!(wipe.expired_entries, 1);
        assert!(keep_file.exists(), "unrelated dir must never be deleted");
        assert!(
            forged_note.exists(),
            "forged repo.json dir must never be deleted"
        );
        assert!(
            unknown_inside_live.exists(),
            "unknown file inside bucket must survive full wipe"
        );
        assert!(
            unrelated_bin.exists(),
            "unrelated .bin file inside valid shard must survive cleanup"
        );
        assert!(
            wrong_prefix_bin.exists(),
            "64-hex .bin with mismatched shard prefix must survive cleanup"
        );
    }

    #[test]
    fn future_schema_version_backlink_is_preserved_on_reopen_and_clean() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_root = dir.path().join("cache");
        let future_repo = dir.path().join("future-repo");
        fs::create_dir_all(&future_repo).expect("mkdir future repo");

        let future_cache = FlatCache::for_repo(&cache_root, &future_repo);
        let backlink_path = future_cache.root().join(BACKLINK_FILE);
        let raw = fs::read_to_string(&backlink_path).expect("read backlink");
        let mut val: serde_json::Value = serde_json::from_str(&raw).expect("parse backlink");
        assert_eq!(val["schemaVersion"], CACHE_SCHEMA_VERSION);
        val["schemaVersion"] = serde_json::json!(99);
        let future_raw = serde_json::to_string_pretty(&val).expect("ser");
        fs::write(&backlink_path, &future_raw).expect("write future backlink");

        let sentinel = future_cache.root().join("future-entry.bin");
        fs::write(&sentinel, b"future").expect("write sentinel");

        // Reopening the repo bucket via `for_repo` must NOT overwrite `repo.json` or allow writes.
        let reopened = FlatCache::for_repo(&cache_root, &future_repo);
        assert_eq!(
            fs::read_to_string(&backlink_path).expect("re-read backlink"),
            future_raw,
            "FlatCache::for_repo must not clobber a future-schema repo.json"
        );
        let sample = FileFacts {
            path: "src/lib.rs".into(),
            language: "rust".into(),
            extractor_id: "rust-syn".into(),
            extractor_version: "1".into(),
            content_hash: "abc".into(),
            facts: Vec::new(),
        };
        assert!(
            reopened.put(&sample).is_err(),
            "put must fail on an incompatible cache bucket"
        );
        assert!(
            reopened.get("abc", "rust-syn", "1", "src/lib.rs").is_none(),
            "get must return None on an incompatible cache bucket"
        );
        assert!(
            reopened.clear().is_err(),
            "clear must refuse to wipe an incompatible cache bucket"
        );
        assert!(
            sentinel.exists() && backlink_path.exists(),
            "clear must preserve entries and repo.json in an incompatible bucket"
        );

        // Snake-case future marker (`schema_version: 2`) must also be rejected and preserved.
        let snake_raw = format!(
            "{{\"schema_version\":2,\"repoRoot\":{},\"repoHash\":{},\"lastAccessedUnix\":1}}",
            val["repoRoot"], val["repoHash"]
        );
        fs::write(&backlink_path, &snake_raw).expect("write snake backlink");
        let _reopened_snake = FlatCache::for_repo(&cache_root, &future_repo);
        assert_eq!(
            fs::read_to_string(&backlink_path).expect("re-read snake"),
            snake_raw,
            "snake_case schema_version: 2 backlink must not be overwritten"
        );

        let wipe = FlatCache::clean_root(
            &cache_root,
            CleanOptions {
                max_age_days: 0,
                dry_run: false,
                all: true,
            },
        )
        .expect("wipe");
        assert_eq!(wipe.removed_buckets, 0);
        assert!(
            sentinel.exists(),
            "clean must never delete a future-schema cache bucket"
        );

        // Omitted schemaVersion defaults to v1 and upgrades cleanly on reopen.
        let omitted_raw = format!(
            "{{\"repoRoot\":{},\"repoHash\":{},\"lastAccessedUnix\":1}}",
            val["repoRoot"], val["repoHash"]
        );
        fs::write(&backlink_path, &omitted_raw).expect("write omitted backlink");
        let upgraded_cache = FlatCache::for_repo(&cache_root, &future_repo);
        let upgraded_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&backlink_path).expect("read upgraded"))
                .expect("parse upgraded");
        assert_eq!(upgraded_val["schemaVersion"], CACHE_SCHEMA_VERSION);
        upgraded_cache.put(&sample).expect("put on upgraded bucket");
    }

    #[test]
    fn workspace_snapshot_round_trips_and_rejects_corruption() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cache = FlatCache::new(tmp.path());

        let mut db = FactDatabase::new();
        db.insert_raw(&RawFact::new(
            "file",
            vec![RawValue::str("src/a.ts"), RawValue::str("ts")],
        ));
        db.insert_raw(&RawFact::new(
            "call",
            vec![
                RawValue::str("src/a.ts"),
                RawValue::int(42),
                RawValue::int(7),
                RawValue::str("readFileSync"),
            ],
        ));
        db.insert_raw(&RawFact::new(
            "flag_test",
            vec![
                RawValue::str("src/a.ts"),
                RawValue::int(-17),
                RawValue::bool(true),
                RawValue::bool(false),
            ],
        ));

        let manifest = vec![SnapshotFileStat {
            rel_path: "src/a.ts".into(),
            exists: true,
            len: 123,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 456,
        }];
        let encoded = encode_workspace_snapshot(
            UNIX_EPOCH + Duration::from_secs(1_700_000_100),
            1,
            2,
            &["ts".into()],
            &manifest,
            &[],
            &db,
        );

        let key = blake3::hash(b"snap-test").to_hex().to_string();
        cache
            .write_snapshot_bytes(&key, &encoded)
            .expect("write snap");
        let raw = cache.read_snapshot_bytes(&key).expect("read snap");
        let header = decode_workspace_snapshot_header(&raw).expect("decode header");
        assert_eq!(header.files_scanned, 1);
        assert_eq!(header.files_skipped, 2);
        assert_eq!(header.languages_seen, vec!["ts".to_owned()]);
        assert_eq!(header.file_manifest, manifest);

        let interner = crate::intern::StringInterner::decode_binary(
            &raw[header.interner_offset..header.interner_offset + header.interner_len],
        )
        .expect("decode interner");
        assert_eq!(interner.len(), db.interner.len());

        for (name, off, len) in &header.relation_spans {
            let rel =
                crate::facts::FactRelation::decode_binary(&raw[*off..*off + *len], interner.len())
                    .expect("decode relation");
            let orig = db.relation(name).expect("orig relation");
            assert_eq!(rel.len(), orig.len());
            let a: Vec<Vec<_>> = rel.iter().map(|r| r.to_vec()).collect();
            let b: Vec<Vec<_>> = orig.iter().map(|r| r.to_vec()).collect();
            assert_eq!(a, b);
        }

        // Truncated or corrupted snapshot bytes must fail closed with None.
        assert!(decode_workspace_snapshot_header(&raw[..raw.len() - 1]).is_none());
        let mut bad_magic = raw.clone();
        bad_magic[0] ^= 0xff;
        assert!(decode_workspace_snapshot_header(&bad_magic).is_none());
    }

    #[test]
    fn touch_backlink_skips_recent_rewrite_and_refreshes_stale_backlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_root = dir.path().join("cache");
        let repo_root = dir.path().join("repo");
        fs::create_dir_all(&repo_root).expect("mkdir repo");

        let cache = FlatCache::for_repo(&cache_root, &repo_root);
        let backlink_path = cache.root().join(BACKLINK_FILE);
        let mut meta = validate_existing_backlink(&backlink_path).expect("initial backlink");

        // Backdate by 60s (still within the 3600s refresh window): touch must not rewrite it.
        let recent_ts = unix_now().saturating_sub(60);
        meta.last_accessed_unix = recent_ts;
        fs::write(
            &backlink_path,
            serde_json::to_vec_pretty(&meta).expect("serialize recent"),
        )
        .expect("write recent");

        let cache2 = FlatCache::for_repo(&cache_root, &repo_root);
        let after_recent = validate_existing_backlink(&cache2.root().join(BACKLINK_FILE))
            .expect("recent backlink");
        assert_eq!(after_recent.last_accessed_unix, recent_ts);

        // Backdate past the 3600s window: touch must refresh last_accessed_unix.
        let stale_ts = unix_now().saturating_sub(7200);
        meta.last_accessed_unix = stale_ts;
        fs::write(
            &backlink_path,
            serde_json::to_vec_pretty(&meta).expect("serialize stale"),
        )
        .expect("write stale");

        let cache3 = FlatCache::for_repo(&cache_root, &repo_root);
        let after_stale =
            validate_existing_backlink(&cache3.root().join(BACKLINK_FILE)).expect("stale backlink");
        assert!(after_stale.last_accessed_unix > stale_ts);
    }
}
