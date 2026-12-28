use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lawgiver_core::cache::{
    snapshot_stat_matches, stat_snapshot_path, CachedGitStatus, SnapshotFileStat,
};

use crate::{external::OwnedProcess, stat_from_metadata, WalkOutput};

const MAX_UNIGNORED_EXTRA_FILES: usize = 1024;
const MAX_UNIGNORED_EXTRA_DIRS: usize = 256;

// The manifest tracks the worktree's own .git metadata, not paths supplied to Git.
fn has_git_path_override() -> bool {
    [
        "GIT_INDEX_FILE",
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ]
    .iter()
    .any(|key| std::env::var_os(key).is_some())
}

/// Resolves `(git_dir, common_dir)` for a repository root, supporting both standard `.git/`
/// directories and linked worktrees whose `.git` file contains `gitdir: <path>`.
pub(crate) fn resolve_git_dirs(repo_root: &Path) -> Option<(PathBuf, PathBuf)> {
    if has_git_path_override() {
        return None;
    }
    let dot_git = repo_root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    let git_dir = if meta.is_dir() {
        dot_git
    } else if meta.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let line = raw.lines().next()?.trim();
        let target = line.strip_prefix("gitdir:")?.trim();
        let target_path = PathBuf::from(target);
        if target_path.is_absolute() {
            target_path
        } else {
            repo_root.join(target_path)
        }
    } else {
        return None;
    };

    let commondir_file = git_dir.join("commondir");
    let common_dir = if let Ok(raw) = fs::read_to_string(&commondir_file) {
        let rel = raw.trim();
        if rel.is_empty() {
            git_dir.clone()
        } else {
            let p = PathBuf::from(rel);
            if p.is_absolute() {
                p
            } else {
                git_dir.join(p)
            }
        }
    } else {
        git_dir.clone()
    };

    // A shared clone can lose its backing store without a change to its own metadata.
    let objects = common_dir.join("objects");
    if !objects.is_dir() || objects.join("info/alternates").try_exists().ok()? {
        return None;
    }
    Some((git_dir, common_dir))
}

/// Parsed metadata for a single regular-file entry in a Git `DIRC` v2/v3/v4 binary index.
struct GitIndexEntry {
    path: String,
    #[cfg(unix)]
    mode: u32,
    oid: [u8; 20],
    stage: u8,
    assume_valid: bool,
    skip_worktree_or_ita: bool,
}

/// Parses tracked file entries from a Git `DIRC` v2/v3/v4 binary index.
///
/// Fails closed (`None`) on unknown versions, truncated/malformed input, non-SHA-1 OID lengths,
/// or when any entry is a gitlink/submodule (`0o160000`) or symlink (`0o120000`).
fn parse_git_index_entries(bytes: &[u8]) -> Option<Vec<GitIndexEntry>> {
    if bytes.len() < 12 || &bytes[0..4] != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes(bytes[4..8].try_into().ok()?);
    if !matches!(version, 2..=4) {
        return None;
    }
    let entry_count = u32::from_be_bytes(bytes[8..12].try_into().ok()?) as usize;
    let mut pos = 12usize;
    let mut entries = Vec::with_capacity(entry_count.min(65_536));
    let mut prev_path = String::new();

    for _ in 0..entry_count {
        let entry_start = pos;
        let fixed = bytes.get(pos..pos.checked_add(62)?)?;
        let mode = u32::from_be_bytes(fixed[24..28].try_into().ok()?);
        let file_type = mode & 0o170000;
        if file_type != 0o100000 {
            return None;
        }
        let oid: [u8; 20] = fixed[40..60].try_into().ok()?;
        let flags = u16::from_be_bytes(fixed[60..62].try_into().ok()?);
        let assume_valid = (flags & 0x8000) != 0;
        let extended = (flags & 0x4000) != 0;
        let stage = ((flags >> 12) & 0x03) as u8;
        let (header_len, skip_worktree_or_ita) = if extended {
            if version < 3 {
                return None;
            }
            let ext_bytes = bytes.get(pos.checked_add(62)?..pos.checked_add(64)?)?;
            let ext_flags = u16::from_be_bytes(ext_bytes.try_into().ok()?);
            (64usize, (ext_flags & 0x6000) != 0)
        } else {
            (62usize, false)
        };
        pos += header_len;

        let path = if version == 4 {
            let mut b = *bytes.get(pos)?;
            pos += 1;
            let mut strip_len = (b & 0x7F) as usize;
            while (b & 0x80) != 0 {
                b = *bytes.get(pos)?;
                pos += 1;
                strip_len = strip_len.checked_add(1)?.checked_shl(7)? | ((b & 0x7F) as usize);
            }
            let keep_len = prev_path.len().checked_sub(strip_len)?;
            let rest = bytes.get(pos..)?;
            let nul_rel = rest.iter().position(|&ch| ch == 0)?;
            let suffix = std::str::from_utf8(&rest[..nul_rel]).ok()?;
            pos += nul_rel + 1;
            let mut full = String::with_capacity(keep_len + suffix.len());
            full.push_str(prev_path.get(..keep_len)?);
            full.push_str(suffix);
            prev_path = full.clone();
            full
        } else {
            let rest = bytes.get(pos..)?;
            let nul_rel = rest.iter().position(|&ch| ch == 0)?;
            let p = std::str::from_utf8(&rest[..nul_rel]).ok()?.to_owned();
            let raw_len = header_len + nul_rel;
            let padded_len = (raw_len + 8) & !7;
            pos = entry_start.checked_add(padded_len)?;
            if pos > bytes.len() {
                return None;
            }
            p
        };

        entries.push(GitIndexEntry {
            path,
            #[cfg(unix)]
            mode,
            oid,
            stage,
            assume_valid,
            skip_worktree_or_ita,
        });
    }

    // Validate trailer or extension header to reject SHA-256 or corrupt indexes cleanly.
    if pos.checked_add(20) == Some(bytes.len()) {
        return Some(entries);
    }
    let ext_sig = bytes.get(pos..pos.checked_add(4)?)?;
    if pos.checked_add(28)? <= bytes.len() && ext_sig.iter().all(u8::is_ascii_alphabetic) {
        return Some(entries);
    }
    None
}

/// Parses tracked file paths from a Git `DIRC` v2/v3/v4 binary index.
pub(crate) fn parse_git_index_paths(bytes: &[u8]) -> Option<Vec<String>> {
    Some(
        parse_git_index_entries(bytes)?
            .into_iter()
            .map(|e| e.path)
            .collect(),
    )
}

/// Computes the Git SHA-1 blob OID (`SHA1("blob <len>\0<data>")`) in pure Rust (RFC 3174).
fn git_blob_sha1(data: &[u8]) -> [u8; 20] {
    let header = format!("blob {}\0", data.len());
    let total_len = (header.len() + data.len()) as u64;
    let mut state: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut block = [0u8; 64];
    let mut block_len = 0usize;

    let compress = |st: &mut [u32; 5], blk: &[u8; 64]| {
        let mut w = [0u32; 80];
        for (i, chunk) in blk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *st;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        st[0] = st[0].wrapping_add(a);
        st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c);
        st[3] = st[3].wrapping_add(d);
        st[4] = st[4].wrapping_add(e);
    };

    let mut feed = |bytes: &[u8]| {
        let mut offset = 0usize;
        if block_len > 0 {
            let take = (64 - block_len).min(bytes.len());
            block[block_len..block_len + take].copy_from_slice(&bytes[..take]);
            block_len += take;
            offset += take;
            if block_len == 64 {
                compress(&mut state, &block);
                block_len = 0;
            }
        }
        while offset + 64 <= bytes.len() {
            let mut full = [0u8; 64];
            full.copy_from_slice(&bytes[offset..offset + 64]);
            compress(&mut state, &full);
            offset += 64;
        }
        if offset < bytes.len() {
            let rem = bytes.len() - offset;
            block[..rem].copy_from_slice(&bytes[offset..]);
            block_len = rem;
        }
    };

    feed(header.as_bytes());
    feed(data);

    block[block_len] = 0x80;
    block_len += 1;
    if block_len > 56 {
        block[block_len..64].fill(0);
        compress(&mut state, &block);
        block.fill(0);
    } else {
        block[block_len..56].fill(0);
    }
    block[56..64].copy_from_slice(&(total_len * 8).to_be_bytes());
    compress(&mut state, &block);

    let mut digest = [0u8; 20];
    for (i, word) in state.iter().enumerate() {
        digest[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

fn is_git_rule_filename(rel_path: &str) -> bool {
    let base = rel_path.rsplit('/').next().unwrap_or(rel_path);
    base == ".gitignore" || base == ".gitattributes"
}

fn has_unsupported_gitattributes_or_filters(
    repo_root: &Path,
    common_dir: &Path,
    walk: &WalkOutput,
    extra_files: &[SnapshotFileStat],
) -> bool {
    // Reject if repo git config defines custom filters or an external attributes file.
    if let Ok(cfg) = fs::read_to_string(common_dir.join("config")) {
        let lower = cfg.to_ascii_lowercase();
        if lower.contains("attributesfile") || lower.contains("[filter ") {
            return true;
        }
    }

    let file_has_filter = |path: &Path| -> bool {
        let Ok(raw) = fs::read_to_string(path) else {
            return false;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.contains("filter=")
                || trimmed.contains("working-tree-encoding")
                || trimmed.split_whitespace().skip(1).any(|tok| tok == "ident")
            {
                return true;
            }
        }
        false
    };

    if file_has_filter(&common_dir.join("info").join("attributes")) {
        return true;
    }
    for c in &walk.files {
        if (c.rel_path == ".gitattributes" || c.rel_path.ends_with("/.gitattributes"))
            && file_has_filter(&repo_root.join(&c.rel_path))
        {
            return true;
        }
    }
    for f in extra_files {
        if (f.rel_path == ".gitattributes" || f.rel_path.ends_with("/.gitattributes"))
            && file_has_filter(&repo_root.join(&f.rel_path))
        {
            return true;
        }
    }
    false
}

fn crlf_to_lf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0usize;
    while i < data.len() {
        if data[i] == b'\r' && i + 1 < data.len() && data[i + 1] == b'\n' {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

fn collect_git_meta_manifest(git_dir: &Path, common_dir: &Path) -> Option<Vec<SnapshotFileStat>> {
    let head_path = git_dir.join("HEAD");
    let head_text = fs::read_to_string(&head_path).ok()?;
    let mut tracked_meta: Vec<PathBuf> = vec![
        head_path,
        git_dir.join("index"),
        common_dir.join("packed-refs"),
        common_dir.join("config"),
        common_dir.join("info").join("exclude"),
    ];
    if let Some(ref_name) = head_text.trim().strip_prefix("ref:") {
        let ref_rel = ref_name.trim();
        if !ref_rel.is_empty() {
            tracked_meta.push(common_dir.join(ref_rel));
            if git_dir != common_dir {
                tracked_meta.push(git_dir.join(ref_rel));
            }
        }
    }

    let mut manifest = Vec::with_capacity(tracked_meta.len());
    for abs in tracked_meta {
        let key = abs.to_string_lossy().into_owned();
        manifest.push(stat_snapshot_path(&abs, key));
    }
    Some(manifest)
}

/// `check-ignore -v -n -z` reports source, line, pattern and path even for nonmatches.
/// A negated pattern starts with `!`. Git preserves the backslash on a literal `\!`.
fn read_ignore_reply(reader: &mut impl BufRead, path: &str, record: &mut Vec<u8>) -> Option<bool> {
    record.clear();
    for _ in 0..4 {
        if reader.read_until(0, record).ok()? == 0 || record.last() != Some(&0) {
            return None;
        }
    }
    let mut fields = record.split(|&b| b == 0);
    let (source, line, pattern) = (fields.next()?, fields.next()?, fields.next()?);
    if fields.next()? != path.as_bytes() {
        return None;
    }
    match (source, line, pattern) {
        ([], [], []) => Some(false),
        ([], _, _) | (_, [], _) | (_, _, []) => None,
        _ if line.iter().all(u8::is_ascii_digit) => Some(!pattern.starts_with(b"!")),
        _ => None,
    }
}

/// Prune ignored directories before reading them, including large caches inside skipped roots.
fn discover_unignored_extras(
    repo_root: &Path,
    skipped_dirs: Vec<String>,
    symlinks: &[String],
    mut is_ignored: impl FnMut(&str) -> Option<bool>,
) -> Option<UnignoredExtras> {
    for path in symlinks {
        if !is_ignored(path)? {
            return None;
        }
    }
    let mut roots = Vec::new();
    for path in skipped_dirs {
        if !is_ignored(&path)? {
            roots.push(path);
        }
    }
    let mut files = Vec::new();
    let mut ignored_extra_dirs = Vec::new();
    let mut frontier = roots.clone();
    let mut dirs_visited = 0usize;

    while !frontier.is_empty() {
        let mut child_dirs = Vec::new();
        for rel_dir in frontier {
            dirs_visited += 1;
            if dirs_visited > MAX_UNIGNORED_EXTRA_DIRS {
                return None;
            }
            let dir = repo_root.join(&rel_dir);
            let read_dir = fs::read_dir(&dir).ok()?;
            for entry in read_dir {
                let entry = entry.ok()?;
                let ft = entry.file_type().ok()?;
                if ft.is_symlink() {
                    return None;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let rel = if rel_dir.is_empty() {
                    name
                } else {
                    format!("{rel_dir}/{name}")
                };
                if ft.is_dir() {
                    if is_ignored(&rel)? {
                        ignored_extra_dirs.push(rel);
                    } else {
                        child_dirs.push(rel);
                    }
                } else if ft.is_file() {
                    if files.len() >= MAX_UNIGNORED_EXTRA_FILES {
                        return None;
                    }
                    let meta = entry.metadata().ok()?;
                    files.push(stat_from_metadata(&meta, rel));
                } else {
                    return None;
                }
            }
        }

        frontier = child_dirs;
    }

    ignored_extra_dirs.sort_unstable();
    files.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Some(UnignoredExtras {
        roots,
        ignored_dirs: ignored_extra_dirs,
        files,
    })
}

/// Live validation walk of `roots` with ZERO `git` calls, pruning only subdirectories recorded in
/// `ignored_extra_dirs` and returning both the observed ignored subdirectories and all live files.
fn walk_unignored_roots_live(
    repo_root: &Path,
    roots: &[String],
    ignored_extra_dirs: &[String],
) -> Option<(Vec<String>, Vec<SnapshotFileStat>)> {
    let ignored_set: HashSet<&str> = ignored_extra_dirs.iter().map(String::as_str).collect();
    let mut files = Vec::new();
    let mut seen_ignored = Vec::new();
    let mut stack: Vec<(PathBuf, String)> = roots
        .iter()
        .map(|rel| (repo_root.join(rel), rel.clone()))
        .collect();
    let mut dirs_visited = 0usize;

    while let Some((dir, rel_dir)) = stack.pop() {
        dirs_visited += 1;
        if dirs_visited > MAX_UNIGNORED_EXTRA_DIRS {
            return None;
        }
        let read_dir = fs::read_dir(&dir).ok()?;
        for entry in read_dir {
            let entry = entry.ok()?;
            let ft = entry.file_type().ok()?;
            if ft.is_symlink() {
                return None;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if rel_dir.is_empty() {
                name
            } else {
                format!("{rel_dir}/{name}")
            };
            if ft.is_dir() {
                if ignored_set.contains(rel.as_str()) {
                    seen_ignored.push(rel);
                } else {
                    stack.push((entry.path(), rel));
                }
            } else if ft.is_file() {
                if files.len() >= MAX_UNIGNORED_EXTRA_FILES {
                    return None;
                }
                let meta = entry.metadata().ok()?;
                files.push(stat_from_metadata(&meta, rel));
            } else {
                return None;
            }
        }
    }

    seen_ignored.sort_unstable();
    files.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Some((seen_ignored, files))
}

/// Skipped directories that Git does not ignore, and what they contain.
pub(crate) struct UnignoredExtras {
    roots: Vec<String>,
    ignored_dirs: Vec<String>,
    files: Vec<SnapshotFileStat>,
}

/// Finds the extras of a finished walk using one Git process across all directory levels.
pub(crate) fn find_unignored_extras(
    repo_root: &Path,
    walk: &WalkOutput,
) -> Option<UnignoredExtras> {
    resolve_git_dirs(repo_root)?;
    if walk.skipped_dirs.is_empty() && walk.symlinks.is_empty() {
        return Some(UnignoredExtras {
            roots: Vec::new(),
            ignored_dirs: Vec::new(),
            files: Vec::new(),
        });
    }
    let mut git = OwnedProcess::spawn(
        Command::new("git")
            .args([
                "--no-optional-locks",
                "check-ignore",
                "-z",
                "--stdin",
                "-v",
                "-n",
            ])
            .env("GIT_FLUSH", "1")
            .current_dir(repo_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
    )
    .ok()?;
    let mut stdin = git.child.stdin.take()?;
    let mut stdout = BufReader::new(git.child.stdout.take()?);
    let root = repo_root.to_owned();
    let dirs = walk.skipped_dirs.clone();
    let symlinks = walk.symlinks.clone();
    let (tx, rx) = mpsc::channel();
    // Gort's slowest single-process extraction took 1.55 s in 100 fills. Bound a stalled
    // exchange independently of both pipes so a buffering Git cannot block enforcement.
    let deadline = Instant::now() + Duration::from_secs(10);
    std::thread::Builder::new()
        .spawn(move || {
            let mut record = Vec::new();
            let extras = discover_unignored_extras(&root, dirs, &symlinks, |path| {
                // Keep one request outstanding so neither side can fill the other's pipe.
                stdin.write_all(path.as_bytes()).ok()?;
                stdin.write_all(&[0]).ok()?;
                read_ignore_reply(&mut stdout, path, &mut record)
            })?;
            drop(stdin);
            if !stdout.fill_buf().ok()?.is_empty() {
                return None;
            }
            tx.send(extras).ok()
        })
        .ok()?;
    let extras = rx
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()?;
    loop {
        if let Some(status) = git.child.try_wait().ok()? {
            return matches!(status.code(), Some(0 | 1)).then_some(extras);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Builds a stat-validated `CachedGitStatus` for storage inside the workspace snapshot header.
///
/// Returns `None` whenever full soundness cannot be guaranteed (e.g. non-git directory, symlinks,
/// submodules, SHA-256 index, or large unignored skipped directories).
pub(crate) fn build_cached_git_status(
    repo_root: &Path,
    walk: &WalkOutput,
    extras: UnignoredExtras,
    includes_unified_diff: bool,
    porcelain_nul: &[u8],
    unified_diff: Option<&[u8]>,
) -> Option<CachedGitStatus> {
    let (git_dir, common_dir) = resolve_git_dirs(repo_root)?;
    let index_bytes = fs::read(git_dir.join("index")).ok()?;
    let index_paths = parse_git_index_paths(&index_bytes)?;
    let git_meta_manifest = collect_git_meta_manifest(&git_dir, &common_dir)?;

    let UnignoredExtras {
        roots: unignored_extra_roots,
        ignored_dirs: ignored_extra_dirs,
        files: unignored_extra_files,
    } = extras;

    let mut covered_paths: HashSet<&str> =
        HashSet::with_capacity(walk.files.len() + unignored_extra_files.len());
    for c in &walk.files {
        covered_paths.insert(c.rel_path.as_str());
    }
    for f in &unignored_extra_files {
        covered_paths.insert(f.rel_path.as_str());
    }

    let mut tracked_extra_manifest = Vec::new();
    for tracked in index_paths {
        if !covered_paths.contains(tracked.as_str()) {
            let abs = repo_root.join(&tracked);
            tracked_extra_manifest.push(stat_snapshot_path(&abs, tracked));
        }
    }

    Some(CachedGitStatus {
        includes_unified_diff,
        git_meta_manifest,
        tracked_extra_manifest,
        skipped_dirs: walk.skipped_dirs.clone(),
        skipped_files: walk.skipped_files.clone(),
        ignored_symlinks: walk.symlinks.clone(),
        unignored_extra_roots,
        ignored_extra_dirs,
        unignored_extra_files,
        porcelain_nul: porcelain_nul.to_vec(),
        unified_diff: unified_diff.unwrap_or_default().to_vec(),
    })
}

/// Validates a `CachedGitStatus` against the live filesystem and git metadata.
///
/// Assumes the caller has already verified `file_manifest` matches `walk.files` with
/// `safe_mtime_cutoff_secs`.
pub(crate) fn validate_cached_git_status(
    repo_root: &Path,
    cached: &CachedGitStatus,
    walk: &WalkOutput,
    need_changed_lines: bool,
    safe_mtime_cutoff_secs: u64,
) -> bool {
    if (need_changed_lines && !cached.includes_unified_diff)
        || resolve_git_dirs(repo_root).is_none()
    {
        return false;
    }
    if walk.skipped_dirs.as_slice() != cached.skipped_dirs.as_slice()
        || walk.skipped_files.as_slice() != cached.skipped_files.as_slice()
        || walk.symlinks.as_slice() != cached.ignored_symlinks.as_slice()
    {
        return false;
    }

    for expected in &cached.git_meta_manifest {
        let abs = Path::new(&expected.rel_path);
        let actual = stat_snapshot_path(abs, String::new());
        if !snapshot_stat_matches(&actual, expected, safe_mtime_cutoff_secs) {
            return false;
        }
    }

    for expected in &cached.tracked_extra_manifest {
        let abs = repo_root.join(&expected.rel_path);
        let actual = stat_snapshot_path(&abs, String::new());
        if !snapshot_stat_matches(&actual, expected, safe_mtime_cutoff_secs) {
            return false;
        }
    }

    if !cached.unignored_extra_roots.is_empty() {
        let Some((seen_ignored, live_extra)) = walk_unignored_roots_live(
            repo_root,
            &cached.unignored_extra_roots,
            &cached.ignored_extra_dirs,
        ) else {
            return false;
        };
        if seen_ignored.as_slice() != cached.ignored_extra_dirs.as_slice() {
            return false;
        }
        if live_extra.len() != cached.unignored_extra_files.len() {
            return false;
        }
        let extra_valid = live_extra
            .iter()
            .zip(cached.unignored_extra_files.iter())
            .all(|(actual, expected)| {
                actual.rel_path == expected.rel_path
                    && snapshot_stat_matches(actual, expected, safe_mtime_cutoff_secs)
            });
        if !extra_valid {
            return false;
        }
    }

    true
}

/// Refreshes a previously valid `CachedGitStatus` with newly collected `porcelain_nul` /
/// `unified_diff` without spawning `git check-ignore`, provided ignore rules and skipped-dir
/// topology have not changed. Fails closed (`None`) so callers fall back to `build_cached_git_status`.
pub(crate) fn refresh_cached_git_status(
    repo_root: &Path,
    prev: &CachedGitStatus,
    walk: &WalkOutput,
    prev_safe_cutoff_secs: u64,
    includes_unified_diff: bool,
    porcelain_nul: &[u8],
    unified_diff: Option<&[u8]>,
) -> Option<CachedGitStatus> {
    if walk.skipped_dirs.as_slice() != prev.skipped_dirs.as_slice()
        || walk.skipped_files.as_slice() != prev.skipped_files.as_slice()
        || walk.symlinks.as_slice() != prev.ignored_symlinks.as_slice()
    {
        return None;
    }

    let (git_dir, common_dir) = resolve_git_dirs(repo_root)?;

    // Ignore rules depend on `.git/info/exclude` and `.git/config` (e.g. `core.excludesfile`);
    // require both to remain unchanged before reusing `unignored_extra_roots` / `ignored_extra_dirs`.
    let exclude_key = common_dir
        .join("info")
        .join("exclude")
        .to_string_lossy()
        .into_owned();
    let config_key = common_dir.join("config").to_string_lossy().into_owned();
    for key in [&exclude_key, &config_key] {
        let expected = prev.git_meta_manifest.iter().find(|s| &s.rel_path == key)?;
        let actual = stat_snapshot_path(Path::new(key), String::new());
        if !snapshot_stat_matches(&actual, expected, prev_safe_cutoff_secs) {
            return None;
        }
    }

    // Re-walk `unignored_extra_roots` with zero git calls and ensure ignored child dirs match
    // and no `.gitignore` inside extra roots was added, removed, or modified.
    let unignored_extra_files = if prev.unignored_extra_roots.is_empty() {
        Vec::new()
    } else {
        let (seen_ignored, live_extra) = walk_unignored_roots_live(
            repo_root,
            &prev.unignored_extra_roots,
            &prev.ignored_extra_dirs,
        )?;
        if seen_ignored.as_slice() != prev.ignored_extra_dirs.as_slice() {
            return None;
        }
        let prev_gitignores: Vec<&SnapshotFileStat> = prev
            .unignored_extra_files
            .iter()
            .filter(|f| is_git_rule_filename(&f.rel_path))
            .collect();
        let live_gitignores: Vec<&SnapshotFileStat> = live_extra
            .iter()
            .filter(|f| is_git_rule_filename(&f.rel_path))
            .collect();
        if prev_gitignores.len() != live_gitignores.len()
            || !live_gitignores
                .iter()
                .zip(prev_gitignores.iter())
                .all(|(a, e)| {
                    a.rel_path == e.rel_path && snapshot_stat_matches(a, e, prev_safe_cutoff_secs)
                })
        {
            return None;
        }
        live_extra
    };

    let index_bytes = fs::read(git_dir.join("index")).ok()?;
    let index_paths = parse_git_index_paths(&index_bytes)?;
    let git_meta_manifest = collect_git_meta_manifest(&git_dir, &common_dir)?;

    let mut covered_paths: HashSet<&str> =
        HashSet::with_capacity(walk.files.len() + unignored_extra_files.len());
    for c in &walk.files {
        covered_paths.insert(c.rel_path.as_str());
    }
    for f in &unignored_extra_files {
        covered_paths.insert(f.rel_path.as_str());
    }

    let mut tracked_extra_manifest = Vec::new();
    for tracked in index_paths {
        if !covered_paths.contains(tracked.as_str()) {
            let abs = repo_root.join(&tracked);
            tracked_extra_manifest.push(stat_snapshot_path(&abs, tracked));
        }
    }

    Some(CachedGitStatus {
        includes_unified_diff,
        git_meta_manifest,
        tracked_extra_manifest,
        skipped_dirs: prev.skipped_dirs.clone(),
        skipped_files: prev.skipped_files.clone(),
        ignored_symlinks: prev.ignored_symlinks.clone(),
        unignored_extra_roots: prev.unignored_extra_roots.clone(),
        ignored_extra_dirs: prev.ignored_extra_dirs.clone(),
        unignored_extra_files,
        porcelain_nul: porcelain_nul.to_vec(),
        unified_diff: unified_diff.unwrap_or_default().to_vec(),
    })
}

/// Incrementally updates a previously valid `CachedGitStatus` in-process (zero `git` subprocesses)
/// when only existing tracked files in `modified_paths` changed while `.git/index`, `HEAD`,
/// ignore rules, and all other files remain unchanged.
///
/// Fails closed (`None`) on any untracked file, non-stage-0 entry, CRLF-only ambiguity,
/// `.gitattributes` clean/smudge filter, Unix executable-bit change, or dirty edit when
/// `need_changed_lines` requires exact `git diff -U0 HEAD` hunks.
pub(crate) fn try_patch_cached_git_status(
    repo_root: &Path,
    prev: &CachedGitStatus,
    walk: &WalkOutput,
    modified_paths: &[&str],
    need_changed_lines: bool,
    prev_safe_cutoff_secs: u64,
) -> Option<CachedGitStatus> {
    if modified_paths.is_empty() || modified_paths.iter().any(|p| is_git_rule_filename(p)) {
        return None;
    }

    if !validate_cached_git_status(
        repo_root,
        prev,
        walk,
        need_changed_lines,
        prev_safe_cutoff_secs,
    ) {
        return None;
    }

    let (git_dir, common_dir) = resolve_git_dirs(repo_root)?;
    if has_unsupported_gitattributes_or_filters(
        repo_root,
        &common_dir,
        walk,
        &prev.unignored_extra_files,
    ) {
        return None;
    }

    let index_bytes = fs::read(git_dir.join("index")).ok()?;
    let entries = parse_git_index_entries(&index_bytes)?;

    // Look up each modified path in `.git/index` and classify worktree cleanliness by blob SHA-1.
    let target_set: HashSet<&str> = modified_paths.iter().copied().collect();
    let mut dirty_states: Vec<(&str, bool)> = Vec::with_capacity(target_set.len());
    let mut seen_targets: HashSet<&str> = HashSet::with_capacity(target_set.len());

    for entry in &entries {
        let Some(&target_path) = target_set.get(entry.path.as_str()) else {
            continue;
        };
        if entry.stage != 0 || entry.assume_valid || entry.skip_worktree_or_ita {
            return None;
        }
        if !seen_targets.insert(target_path) {
            return None;
        }
        let abs = repo_root.join(target_path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(&abs).ok()?;
            let fs_exec = (meta.permissions().mode() & 0o111) != 0;
            let idx_exec = (entry.mode & 0o111) != 0;
            if fs_exec != idx_exec {
                return None;
            }
        }
        let raw_bytes = fs::read(&abs).ok()?;
        let raw_oid = git_blob_sha1(&raw_bytes);
        let worktree_dirty = if raw_oid == entry.oid {
            false
        } else if raw_bytes.windows(2).any(|w| w == b"\r\n")
            && git_blob_sha1(&crlf_to_lf(&raw_bytes)) == entry.oid
        {
            // CRLF-only change: defer to Git's exact `core.autocrlf`/`.gitattributes` rules.
            return None;
        } else {
            true
        };
        dirty_states.push((target_path, worktree_dirty));
    }

    if seen_targets.len() != target_set.len() {
        // At least one modified path is not tracked in `.git/index`.
        return None;
    }

    let (new_porcelain, new_includes_unified_diff, new_unified_diff) = patch_porcelain_nul(
        &prev.porcelain_nul,
        prev.includes_unified_diff,
        &prev.unified_diff,
        &dirty_states,
        need_changed_lines,
    )?;

    Some(CachedGitStatus {
        includes_unified_diff: new_includes_unified_diff,
        git_meta_manifest: prev.git_meta_manifest.clone(),
        tracked_extra_manifest: prev.tracked_extra_manifest.clone(),
        skipped_dirs: prev.skipped_dirs.clone(),
        skipped_files: prev.skipped_files.clone(),
        ignored_symlinks: prev.ignored_symlinks.clone(),
        unignored_extra_roots: prev.unignored_extra_roots.clone(),
        ignored_extra_dirs: prev.ignored_extra_dirs.clone(),
        unignored_extra_files: prev.unignored_extra_files.clone(),
        porcelain_nul: new_porcelain,
        unified_diff: new_unified_diff,
    })
}

fn patch_porcelain_nul(
    prev_porcelain: &[u8],
    prev_includes_diff: bool,
    prev_unified_diff: &[u8],
    dirty_states: &[(&str, bool)],
    need_changed_lines: bool,
) -> Option<(Vec<u8>, bool, Vec<u8>)> {
    let mut records: Vec<(u8, u8, String, Option<String>)> = Vec::new();
    let mut iter = prev_porcelain
        .split(|&b| b == 0)
        .filter(|tok| !tok.is_empty());
    while let Some(rec) = iter.next() {
        if rec.len() < 4 || rec[2] != b' ' {
            return None;
        }
        let x = rec[0];
        let y = rec[1];
        let path = std::str::from_utf8(&rec[3..]).ok()?.to_owned();
        let old_path = if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            let old = iter.next()?;
            Some(std::str::from_utf8(old).ok()?.to_owned())
        } else {
            None
        };
        records.push((x, y, path, old_path));
    }

    let mut includes_diff = prev_includes_diff;
    let mut unified_diff_invalidated = false;

    for &(path, worktree_dirty) in dirty_states {
        if let Some(pos) = records.iter().position(|r| r.2 == path) {
            let (x, y, _, _) = &mut records[pos];
            if matches!(*x, b'R' | b'C' | b'U' | b'?' | b'D' | b'!')
                || matches!(*y, b'R' | b'C' | b'U' | b'?' | b'D' | b'!')
            {
                return None;
            }
            if worktree_dirty {
                if need_changed_lines {
                    return None;
                }
                *y = b'M';
                includes_diff = false;
                unified_diff_invalidated = true;
            } else if *y == b' ' {
                // Still clean in working tree; record stays identical.
            } else if *y == b'M' {
                if need_changed_lines {
                    return None;
                }
                includes_diff = false;
                unified_diff_invalidated = true;
                if *x == b' ' {
                    records.remove(pos);
                } else {
                    *y = b' ';
                }
            } else {
                return None;
            }
        } else if worktree_dirty {
            if need_changed_lines {
                return None;
            }
            includes_diff = false;
            unified_diff_invalidated = true;
            let insert_at = records.partition_point(|r| r.2.as_str() < path);
            records.insert(insert_at, (b' ', b'M', path.to_owned(), None));
        }
    }

    let mut out = Vec::with_capacity(prev_porcelain.len() + 64);
    for (x, y, path, old_path) in &records {
        out.push(*x);
        out.push(*y);
        out.push(b' ');
        out.extend_from_slice(path.as_bytes());
        out.push(0);
        if let Some(old) = old_path {
            out.extend_from_slice(old.as_bytes());
            out.push(0);
        }
    }

    if out.is_empty() {
        Some((out, true, Vec::new()))
    } else if unified_diff_invalidated {
        Some((out, false, Vec::new()))
    } else {
        Some((out, includes_diff, prev_unified_diff.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignore_replies_require_complete_matching_records() {
        let mut record = Vec::new();
        let mut replies = &b"\0\0\0a\nb\0.gitignore\x001\0cache/\0cache\0"[..];
        assert_eq!(
            read_ignore_reply(&mut replies, "a\nb", &mut record),
            Some(false)
        );
        assert_eq!(
            read_ignore_reply(&mut replies, "cache", &mut record),
            Some(true)
        );
        for mut invalid in [
            &b"\0\0\0wrong\0"[..],
            b"\0\0\0cache",
            b".gitignore\0bad\0cache/\0cache\0",
            b"\0\0cache/\0cache\0",
            b".gitignore\0",
        ] {
            assert_eq!(read_ignore_reply(&mut invalid, "cache", &mut record), None);
        }
    }

    #[test]
    fn ignore_discovery_requires_every_skipped_symlink_to_be_ignored() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        assert!(Command::new("git")
            .args(["init", "-q"])
            .current_dir(root)
            .status()
            .unwrap()
            .success());
        // Supply the walker's result directly so Windows does not need symlink privileges.
        let walk = WalkOutput {
            symlinks: vec!["first".into(), "second".into()],
            ..WalkOutput::default()
        };
        let rules = root.join(".gitignore");
        fs::write(&rules, "first\nsecond\n").unwrap();
        let extras = find_unignored_extras(root, &walk).expect("both ignored");
        assert!(extras.roots.is_empty() && extras.files.is_empty());
        fs::write(rules, "first\n!second\n").unwrap();
        assert!(find_unignored_extras(root, &walk).is_none());
    }

    #[test]
    fn ignore_discovery_matches_git_and_invalidates_on_nested_rule_change() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .args(args)
                .current_dir(root)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {out:?}");
            out.stdout
        };
        git(&["init", "-q"]);
        let paths = [
            "extra/!bang",
            "extra/drop",
            "extra/keep me/inside",
            "extra/tracked",
        ];
        for path in paths {
            fs::create_dir_all(root.join(path)).unwrap();
            fs::write(root.join(path).join("file"), "content").unwrap();
        }
        fs::write(root.join("extra/.gitignore"), "*/\n!keep me/\n\\!bang/\n").unwrap();
        let nested = root.join("extra/keep me/.gitignore");
        fs::write(&nested, "!inside/\n").unwrap();
        git(&["add", "-f", "extra/tracked/file"]);
        let walk = WalkOutput {
            skipped_dirs: vec!["extra".into()],
            ..WalkOutput::default()
        };
        let discover = || find_unignored_extras(root, &walk).expect("Git discovery");
        let extras = discover();
        let mut args = vec!["check-ignore", "--"];
        args.extend(paths);
        let ignored = String::from_utf8(git(&args)).unwrap();
        assert_eq!(extras.ignored_dirs, ignored.lines().collect::<Vec<_>>());
        let files: Vec<_> = extras.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            files,
            [
                "extra/.gitignore",
                "extra/keep me/.gitignore",
                "extra/keep me/inside/file",
                "extra/tracked/file",
            ]
        );
        let cached = build_cached_git_status(root, &walk, extras, false, b"", None).unwrap();
        assert!(validate_cached_git_status(
            root,
            &cached,
            &walk,
            false,
            u64::MAX
        ));
        fs::write(nested, "inside/\n# changed\n").unwrap();
        assert!(!validate_cached_git_status(
            root,
            &cached,
            &walk,
            false,
            u64::MAX
        ));
        assert!(
            refresh_cached_git_status(root, &cached, &walk, u64::MAX, false, b"", None).is_none()
        );
        assert_eq!(
            discover().ignored_dirs,
            ["extra/!bang", "extra/drop", "extra/keep me/inside"]
        );
    }

    fn hex_oid(bytes: [u8; 20]) -> String {
        let mut s = String::with_capacity(40);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn git_blob_sha1_matches_canonical_git_vectors() {
        // Canonical Git empty blob OID and `"hello\n"` blob OID.
        assert_eq!(
            hex_oid(git_blob_sha1(b"")),
            "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
        );
        assert_eq!(
            hex_oid(git_blob_sha1(b"hello\n")),
            "ce013625030ba8dba906f756967f9e9ca394464a"
        );
    }

    #[test]
    fn patch_porcelain_handles_clean_dirty_and_revert_transitions() {
        // Clean -> dirty (without changed lines) inserts ` M path\0` and clears `includes_diff`.
        let (porc, inc, diff) =
            patch_porcelain_nul(b"", true, b"", &[("src/a.ts", true)], false).expect("dirty");
        assert_eq!(porc, b" M src/a.ts\0");
        assert!(!inc);
        assert!(diff.is_empty());

        // Dirty -> clean (reverted) removes ` M path\0` and restores empty `includes_diff = true`.
        let (porc2, inc2, diff2) =
            patch_porcelain_nul(&porc, inc, &diff, &[("src/a.ts", false)], false).expect("clean");
        assert!(porc2.is_empty());
        assert!(inc2);
        assert!(diff2.is_empty());

        // Clean -> touched (still clean) preserves unified diff even when `need_changed_lines` is true.
        let (porc3, inc3, diff3) = patch_porcelain_nul(
            b" M src/other.ts\0",
            true,
            b"@@ -1 +1 @@\n",
            &[("src/a.ts", false)],
            true,
        )
        .expect("touched clean");
        assert_eq!(porc3, b" M src/other.ts\0");
        assert!(inc3);
        assert_eq!(diff3, b"@@ -1 +1 @@\n");

        // Clean -> dirty when `need_changed_lines` is true must fail closed (`None`).
        assert!(patch_porcelain_nul(b"", true, b"", &[("src/a.ts", true)], true).is_none());
    }

    fn make_v2_entry(mode: u32, path: &str) -> Vec<u8> {
        let mut out = vec![0u8; 62];
        out[24..28].copy_from_slice(&mode.to_be_bytes());
        let name_len = (path.len().min(0x0FFF)) as u16;
        out[60..62].copy_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(path.as_bytes());
        let raw_len = 62 + path.len();
        let padded_len = (raw_len + 8) & !7;
        out.resize(padded_len, 0);
        out
    }

    #[test]
    fn parses_v2_index_and_rejects_submodules() {
        let mut blob = Vec::new();
        blob.extend_from_slice(b"DIRC");
        blob.extend_from_slice(&2u32.to_be_bytes());
        blob.extend_from_slice(&2u32.to_be_bytes());
        blob.extend_from_slice(&make_v2_entry(0o100644, "a.rs"));
        blob.extend_from_slice(&make_v2_entry(0o100755, "scripts/run.sh"));
        blob.extend_from_slice(&[0u8; 20]); // SHA-1 trailer

        let parsed = parse_git_index_paths(&blob).expect("parse v2 index");
        assert_eq!(parsed, vec!["a.rs", "scripts/run.sh"]);

        // Submodule entry (0o160000) must fail closed with None.
        let mut sub_blob = Vec::new();
        sub_blob.extend_from_slice(b"DIRC");
        sub_blob.extend_from_slice(&2u32.to_be_bytes());
        sub_blob.extend_from_slice(&1u32.to_be_bytes());
        sub_blob.extend_from_slice(&make_v2_entry(0o160000, "submod"));
        sub_blob.extend_from_slice(&[0u8; 20]);
        assert!(parse_git_index_paths(&sub_blob).is_none());
    }
}
