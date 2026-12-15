use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use lawgiver_core::cache::{stat_snapshot_path, CachedGitStatus, SnapshotFileStat};

use crate::{snapshot_stat_matches, stat_from_metadata, WalkOutput};

const MAX_UNIGNORED_EXTRA_FILES: usize = 1024;
const MAX_UNIGNORED_EXTRA_DIRS: usize = 256;

/// Resolves `(git_dir, common_dir)` for a repository root, supporting both standard `.git/`
/// directories and linked worktrees whose `.git` file contains `gitdir: <path>`.
pub(crate) fn resolve_git_dirs(repo_root: &Path) -> Option<(PathBuf, PathBuf)> {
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

    Some((git_dir, common_dir))
}

/// Parses tracked file paths from a Git `DIRC` v2/v3/v4 binary index.
///
/// Fails closed (`None`) on unknown versions, truncated/malformed input, non-SHA-1 OID lengths,
/// or when any entry is a gitlink/submodule (`0o160000`) or symlink (`0o120000`).
pub(crate) fn parse_git_index_paths(bytes: &[u8]) -> Option<Vec<String>> {
    if bytes.len() < 12 || &bytes[0..4] != b"DIRC" {
        return None;
    }
    let version = u32::from_be_bytes(bytes[4..8].try_into().ok()?);
    if !matches!(version, 2..=4) {
        return None;
    }
    let entry_count = u32::from_be_bytes(bytes[8..12].try_into().ok()?) as usize;
    let mut pos = 12usize;
    let mut paths = Vec::with_capacity(entry_count.min(65_536));
    let mut prev_path = String::new();

    for _ in 0..entry_count {
        let entry_start = pos;
        let fixed = bytes.get(pos..pos.checked_add(62)?)?;
        let mode = u32::from_be_bytes(fixed[24..28].try_into().ok()?);
        let file_type = mode & 0o170000;
        if file_type != 0o100000 {
            return None;
        }
        let flags = u16::from_be_bytes(fixed[60..62].try_into().ok()?);
        let extended = (flags & 0x4000) != 0;
        let header_len = if extended {
            if version < 3 {
                return None;
            }
            if pos.checked_add(64)? > bytes.len() {
                return None;
            }
            64usize
        } else {
            62usize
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

        paths.push(path);
    }

    // Validate trailer or extension header to reject SHA-256 or corrupt indexes cleanly.
    if pos.checked_add(20) == Some(bytes.len()) {
        return Some(paths);
    }
    let ext_sig = bytes.get(pos..pos.checked_add(4)?)?;
    if pos.checked_add(28)? <= bytes.len() && ext_sig.iter().all(u8::is_ascii_alphabetic) {
        return Some(paths);
    }
    None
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

/// Runs a single batched `git check-ignore -z --stdin` over `dirs` and returns the subset of
/// paths that are NOT ignored by Git. Returns `None` if `git check-ignore` fails.
fn find_unignored_dirs(repo_root: &Path, dirs: &[String]) -> Option<Vec<String>> {
    if dirs.is_empty() {
        return Some(Vec::new());
    }
    let mut child = Command::new("git")
        .args(["--no-optional-locks", "check-ignore", "-z", "--stdin"])
        .current_dir(repo_root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdin = child.stdin.take();
    let output = std::thread::scope(|scope| {
        let writer = stdin.map(|mut stdin| {
            scope.spawn(move || {
                for dir in dirs {
                    if stdin.write_all(dir.as_bytes()).is_err()
                        || stdin.write_all(&[0]).is_err()
                    {
                        return false;
                    }
                }
                true
            })
        });
        let out = child.wait_with_output().ok();
        let wrote_ok = writer.is_none_or(|h| h.join().unwrap_or(false));
        if wrote_ok {
            out
        } else {
            None
        }
    })?;
    // `git check-ignore` exits 0 when at least one path is ignored, 1 when none are ignored,
    // and 128 on fatal errors.
    if !matches!(output.status.code(), Some(0 | 1)) {
        return None;
    }
    let mut ignored: HashSet<&str> = HashSet::new();
    for entry in output.stdout.split(|&b| b == 0) {
        if entry.is_empty() {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(entry) {
            ignored.insert(s.trim_end_matches('/'));
        }
    }
    let unignored: Vec<String> = dirs
        .iter()
        .filter(|d| !ignored.contains(d.trim_end_matches('/')))
        .cloned()
        .collect();
    Some(unignored)
}

/// Level-by-level discovery walk of non-gitignored skipped root directories (such as `.lawgiver`,
/// `build`, `resources`, or `native`). Prunes any gitignored child subdirectories via batched
/// `git check-ignore` so large ignored caches inside excluded directories stay bounded.
fn discover_unignored_roots(
    repo_root: &Path,
    roots: &[String],
) -> Option<(Vec<String>, Vec<SnapshotFileStat>)> {
    let mut files = Vec::new();
    let mut ignored_extra_dirs = Vec::new();
    let mut frontier: Vec<String> = roots.to_vec();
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
                    child_dirs.push(rel);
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

        if child_dirs.is_empty() {
            break;
        }
        let unignored_children = find_unignored_dirs(repo_root, &child_dirs)?;
        let unignored_set: HashSet<&str> = unignored_children.iter().map(String::as_str).collect();
        let mut next_frontier = Vec::new();
        for d in child_dirs {
            if unignored_set.contains(d.as_str()) {
                next_frontier.push(d);
            } else {
                ignored_extra_dirs.push(d);
            }
        }
        frontier = next_frontier;
    }

    ignored_extra_dirs.sort_unstable();
    files.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Some((ignored_extra_dirs, files))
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

/// Builds a stat-validated `CachedGitStatus` for storage inside the workspace snapshot header.
///
/// Returns `None` whenever full soundness cannot be guaranteed (e.g. non-git directory, symlinks,
/// submodules, SHA-256 index, or large unignored skipped directories).
pub(crate) fn build_cached_git_status(
    repo_root: &Path,
    walk: &WalkOutput,
    includes_unified_diff: bool,
    porcelain_nul: &[u8],
    unified_diff: Option<&[u8]>,
) -> Option<CachedGitStatus> {
    let (git_dir, common_dir) = resolve_git_dirs(repo_root)?;
    let index_bytes = fs::read(git_dir.join("index")).ok()?;
    let index_paths = parse_git_index_paths(&index_bytes)?;
    let git_meta_manifest = collect_git_meta_manifest(&git_dir, &common_dir)?;

    // Batch `skipped_dirs` and `symlinks` into a single `git check-ignore` call:
    // any unignored symlink fails closed (`None`), while gitignored symlinks are safe to skip
    // as long as the exact set of symlink paths and `.gitignore` / `.git/info/exclude` stay unchanged.
    let mut check_paths: Vec<String> =
        Vec::with_capacity(walk.skipped_dirs.len() + walk.symlinks.len());
    check_paths.extend(walk.skipped_dirs.iter().cloned());
    check_paths.extend(walk.symlinks.iter().cloned());
    let unignored_all = find_unignored_dirs(repo_root, &check_paths)?;
    let unignored_set: HashSet<&str> = unignored_all.iter().map(String::as_str).collect();
    if walk
        .symlinks
        .iter()
        .any(|s| unignored_set.contains(s.as_str()))
    {
        return None;
    }
    let unignored_extra_roots: Vec<String> = walk
        .skipped_dirs
        .iter()
        .filter(|d| unignored_set.contains(d.as_str()))
        .cloned()
        .collect();
    let (ignored_extra_dirs, unignored_extra_files) =
        discover_unignored_roots(repo_root, &unignored_extra_roots)?;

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
    if need_changed_lines && !cached.includes_unified_diff {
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

#[cfg(test)]
mod tests {
    use super::*;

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
