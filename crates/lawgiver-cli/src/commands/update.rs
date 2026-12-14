use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use serde::Serialize;
use serde_json::Value;

use crate::args::{GlobalOpts, UpdateOpts};
use crate::commands::{write_err, write_ok};
use crate::perf::PerfCollector;
use crate::{RunOutcome, VERSION};

pub const DEFAULT_RELEASE_REPO: &str = "supermem613/lawgiver";

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedMode {
    Source {
        root: PathBuf,
    },
    Release {
        repo: String,
        explicit_tag: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PlatformAsset {
    archive_name: &'static str,
    bin_name: &'static str,
    is_zip: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpdateOutput {
    mode: &'static str,
    status: &'static str,
    dry_run: bool,
    current_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vcs: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    asset: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    executable: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    steps: Vec<String>,
}

pub fn run<W: Write>(
    opts: UpdateOpts,
    global: &GlobalOpts,
    cwd: &Path,
    started: Instant,
    stdout: &mut W,
) -> RunOutcome {
    let perf = PerfCollector::new(global.perf, started);

    let mode = match resolve_mode(&opts, cwd, compiled_build_source_root()) {
        Ok(mode) => mode,
        Err(msg) => {
            return write_err(
                "update",
                "update_invalid_args",
                msg,
                Some("Run `lawgiver schema update` to inspect valid flags.".into()),
                started,
                perf.finish(),
                stdout,
            );
        }
    };

    let result = match mode {
        ResolvedMode::Source { root } => run_source_update(&root, opts.dry_run),
        ResolvedMode::Release { repo, explicit_tag } => {
            run_release_update(&repo, explicit_tag.as_deref(), opts.dry_run)
        }
    };

    match result {
        Ok(data) => write_ok("update", data, started, perf.finish(), 0, stdout),
        Err(msg) => write_err(
            "update",
            "update_failed",
            msg,
            Some(
                "Use `lawgiver update -n` to inspect mode and target, or pass `-s <repo>` / `-v <tag>`."
                    .into(),
            ),
            started,
            perf.finish(),
            stdout,
        ),
    }
}

fn compiled_build_source_root() -> Option<&'static Path> {
    option_env!("LAWGIVER_BUILD_SOURCE_ROOT").map(Path::new)
}

fn resolve_mode(
    opts: &UpdateOpts,
    cwd: &Path,
    embedded_source_root: Option<&Path>,
) -> Result<ResolvedMode, String> {
    if opts.source_dir.is_some() && (opts.version.is_some() || opts.repo.is_some()) {
        return Err(
            "Cannot combine `-s <dir>` (source mode) with `-v` or `-r` (release mode).".into(),
        );
    }

    if let Some(dir) = opts.source_dir.as_deref() {
        let candidate = if Path::new(dir).is_absolute() {
            PathBuf::from(dir)
        } else {
            cwd.join(dir)
        };
        let verified = verify_source_root(&candidate)?;
        return Ok(ResolvedMode::Source { root: verified });
    }

    if opts.version.is_some() || opts.repo.is_some() {
        let repo = match opts.repo.as_deref() {
            Some(raw) => validate_repo_slug(raw)?,
            None => DEFAULT_RELEASE_REPO.to_owned(),
        };
        let explicit_tag = match opts.version.as_deref() {
            Some(raw) => Some(normalize_release_tag(raw)?),
            None => None,
        };
        return Ok(ResolvedMode::Release { repo, explicit_tag });
    }

    if let Some(root) = embedded_source_root {
        if let Ok(verified) = verify_source_root(root) {
            return Ok(ResolvedMode::Source { root: verified });
        }
    }

    Ok(ResolvedMode::Release {
        repo: DEFAULT_RELEASE_REPO.to_owned(),
        explicit_tag: None,
    })
}

fn validate_repo_slug(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(format!(
            "Invalid GitHub repository `{raw}`; expected `<owner>/<repo>`."
        ));
    };
    if owner.is_empty()
        || name.is_empty()
        || name.contains('/')
        || owner == "."
        || owner == ".."
        || name == "."
        || name == ".."
        || !owner
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(format!(
            "Invalid GitHub repository `{raw}`; expected `<owner>/<repo>`."
        ));
    }
    Ok(trimmed.to_owned())
}

fn normalize_release_tag(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Release tag cannot be empty.".into());
    }
    let normalized = if trimmed.starts_with('v') {
        trimmed.to_owned()
    } else {
        format!("v{trimmed}")
    };
    if normalized.len() < 2
        || normalized.contains("..")
        || !normalized[1..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '+')
    {
        return Err(format!("Invalid release tag `{raw}`."));
    }
    Ok(normalized)
}

fn verify_source_root(root: &Path) -> Result<PathBuf, String> {
    let cli_manifest = root.join("crates").join("lawgiver-cli").join("Cargo.toml");
    let content = fs::read_to_string(&cli_manifest).map_err(|err| {
        format!(
            "Not a Lawgiver source checkout at {} (missing {}): {err}",
            root.display(),
            cli_manifest.display()
        )
    })?;
    let parsed: toml::Value = toml::from_str(&content)
        .map_err(|err| format!("Failed to parse {}: {err}", cli_manifest.display()))?;
    let pkg_name = parsed
        .get("package")
        .and_then(|pkg| pkg.get("name"))
        .and_then(|v| v.as_str());
    if pkg_name != Some("lawgiver-cli") {
        return Err(format!(
            "{} declares package `{}` instead of `lawgiver-cli`.",
            cli_manifest.display(),
            pkg_name.unwrap_or("<missing>")
        ));
    }
    let canonical = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    #[cfg(windows)]
    {
        let text = canonical.to_string_lossy();
        if let Some(stripped) = text.strip_prefix(r"\\?\") {
            return Ok(PathBuf::from(stripped));
        }
    }
    Ok(canonical)
}

fn detect_vcs(root: &Path) -> &'static str {
    if root.join(".sd").is_dir() {
        "soda"
    } else {
        "git"
    }
}

fn run_source_update(root: &Path, dry_run: bool) -> Result<UpdateOutput, String> {
    let vcs = detect_vcs(root);
    let pull_desc = if vcs == "soda" {
        "sd pull"
    } else {
        "git pull --ff-only"
    };
    let build_desc = "cargo install --path crates/lawgiver-cli --locked --force";
    let exe_str = std::env::current_exe()
        .ok()
        .map(|p| p.display().to_string());

    if dry_run {
        return Ok(UpdateOutput {
            mode: "source",
            status: "planned",
            dry_run: true,
            current_version: format!("v{VERSION}"),
            target_version: None,
            source_root: Some(root.display().to_string()),
            vcs: Some(vcs),
            repo: None,
            asset: None,
            executable: exe_str,
            steps: vec![pull_desc.into(), build_desc.into()],
        });
    }

    let mut steps = Vec::new();
    let pull_out = if vcs == "soda" {
        run_checked_command("sd", &["pull"], root)?
    } else {
        run_checked_command("git", &["pull", "--ff-only"], root)?
    };
    let _ = pull_out;
    steps.push(format!("ran `{pull_desc}`"));

    // Re-verify package identity after pulling remote changes.
    verify_source_root(root)?;

    #[cfg(windows)]
    let windows_backup = prepare_windows_exe_slot()?;

    let install_res = run_checked_command(
        "cargo",
        &[
            "install",
            "--path",
            "crates/lawgiver-cli",
            "--locked",
            "--force",
        ],
        root,
    );

    #[cfg(windows)]
    if let Err(err) = install_res {
        restore_windows_exe_if_missing(&windows_backup);
        return Err(err);
    }

    #[cfg(not(windows))]
    install_res?;

    steps.push(format!("ran `{build_desc}`"));

    let new_ver = read_workspace_version(root).map(|v| format!("v{v}"));

    Ok(UpdateOutput {
        mode: "source",
        status: "updated",
        dry_run: false,
        current_version: format!("v{VERSION}"),
        target_version: new_ver,
        source_root: Some(root.display().to_string()),
        vcs: Some(vcs),
        repo: None,
        asset: None,
        executable: exe_str,
        steps,
    })
}

fn read_workspace_version(root: &Path) -> Option<String> {
    let text = fs::read_to_string(root.join("Cargo.toml")).ok()?;
    let parsed: toml::Value = toml::from_str(&text).ok()?;
    parsed
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
}

fn run_release_update(
    repo: &str,
    explicit_tag: Option<&str>,
    dry_run: bool,
) -> Result<UpdateOutput, String> {
    let asset = platform_asset(std::env::consts::OS, std::env::consts::ARCH)?;
    let target_tag = match explicit_tag {
        Some(tag) => tag.to_owned(),
        None => fetch_latest_release_tag(repo)?,
    };
    let current_tag = format!("v{VERSION}");
    let exe_path = std::env::current_exe()
        .map_err(|err| format!("Could not resolve current executable path: {err}"))?;

    if explicit_tag.is_none() && target_tag == current_tag {
        return Ok(UpdateOutput {
            mode: "release",
            status: "up-to-date",
            dry_run,
            current_version: current_tag,
            target_version: Some(target_tag),
            source_root: None,
            vcs: None,
            repo: Some(repo.to_owned()),
            asset: Some(asset.archive_name),
            executable: Some(exe_path.display().to_string()),
            steps: Vec::new(),
        });
    }

    if dry_run {
        return Ok(UpdateOutput {
            mode: "release",
            status: "update-available",
            dry_run: true,
            current_version: current_tag,
            target_version: Some(target_tag.clone()),
            source_root: None,
            vcs: None,
            repo: Some(repo.to_owned()),
            asset: Some(asset.archive_name),
            executable: Some(exe_path.display().to_string()),
            steps: vec![
                format!("download {} from {repo}@{target_tag}", asset.archive_name),
                "verify SHA-256 against checksums.txt".into(),
                format!("replace {}", exe_path.display()),
            ],
        });
    }

    let tmp = tempfile::tempdir().map_err(|err| format!("Could not create temp dir: {err}"))?;
    let base_url = format!("https://github.com/{repo}/releases/download/{target_tag}");
    let archive_path = tmp.path().join(asset.archive_name);
    let checksums_path = tmp.path().join("checksums.txt");

    download_file(&format!("{base_url}/{}", asset.archive_name), &archive_path)?;
    download_file(&format!("{base_url}/checksums.txt"), &checksums_path)?;

    let checksums_text = fs::read_to_string(&checksums_path)
        .map_err(|err| format!("Could not read downloaded checksums.txt: {err}"))?;
    let archive_bytes = fs::read(&archive_path)
        .map_err(|err| format!("Could not read downloaded archive: {err}"))?;
    verify_archive_checksum(asset.archive_name, &archive_bytes, &checksums_text)?;

    let extract_dir = tmp.path().join("extract");
    fs::create_dir_all(&extract_dir)
        .map_err(|err| format!("Could not create extract directory: {err}"))?;
    extract_archive(&archive_path, &extract_dir, asset.is_zip)?;

    let extracted_bin = extract_dir.join(asset.bin_name);
    let meta = fs::metadata(&extracted_bin).map_err(|err| {
        format!(
            "Extracted archive did not contain `{}`: {err}",
            asset.bin_name
        )
    })?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(format!("Extracted binary `{}` is empty.", asset.bin_name));
    }

    replace_current_executable(&exe_path, &extracted_bin)?;

    Ok(UpdateOutput {
        mode: "release",
        status: "updated",
        dry_run: false,
        current_version: current_tag,
        target_version: Some(target_tag.clone()),
        source_root: None,
        vcs: None,
        repo: Some(repo.to_owned()),
        asset: Some(asset.archive_name),
        executable: Some(exe_path.display().to_string()),
        steps: vec![
            format!("downloaded {} ({target_tag})", asset.archive_name),
            "verified SHA-256 checksum".into(),
            format!("replaced {}", exe_path.display()),
        ],
    })
}

fn platform_asset(os: &str, arch: &str) -> Result<PlatformAsset, String> {
    match (os, arch) {
        ("linux", "x86_64") => Ok(PlatformAsset {
            archive_name: "lawgiver-linux-x86_64.tar.gz",
            bin_name: "lawgiver",
            is_zip: false,
        }),
        ("linux", "aarch64") => Ok(PlatformAsset {
            archive_name: "lawgiver-linux-aarch64.tar.gz",
            bin_name: "lawgiver",
            is_zip: false,
        }),
        ("macos", "aarch64") => Ok(PlatformAsset {
            archive_name: "lawgiver-darwin-aarch64.tar.gz",
            bin_name: "lawgiver",
            is_zip: false,
        }),
        ("macos", "x86_64") => Ok(PlatformAsset {
            archive_name: "lawgiver-darwin-x86_64.tar.gz",
            bin_name: "lawgiver",
            is_zip: false,
        }),
        ("windows", "x86_64") => Ok(PlatformAsset {
            archive_name: "lawgiver-windows-x86_64.zip",
            bin_name: "lawgiver.exe",
            is_zip: true,
        }),
        _ => Err(format!(
            "No prebuilt release binary for {os}/{arch}. Build from source with `cargo install --git https://github.com/{DEFAULT_RELEASE_REPO} lawgiver-cli`."
        )),
    }
}

fn fetch_latest_release_tag(repo: &str) -> Result<String, String> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let body = fetch_url_text(&url)?;
    let parsed: Value = serde_json::from_str(&body)
        .map_err(|err| format!("Failed to parse GitHub releases API response: {err}"))?;
    let raw_tag = parsed
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("GitHub releases API for {repo} did not return `tag_name`."))?;
    normalize_release_tag(raw_tag)
}

fn github_auth_header() -> Option<String> {
    let token = std::env::var("GITHUB_TOKEN")
        .ok()
        .or_else(|| std::env::var("GH_TOKEN").ok())?;
    let trimmed = token.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(format!("Authorization: Bearer {trimmed}"))
    }
}

fn curl_binary() -> &'static str {
    #[cfg(windows)]
    {
        "curl.exe"
    }
    #[cfg(not(windows))]
    {
        "curl"
    }
}

fn fetch_url_text(url: &str) -> Result<String, String> {
    let mut cmd = Command::new(curl_binary());
    cmd.args([
        "-fsSL",
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        &format!("User-Agent: lawgiver-cli/{VERSION}"),
    ]);
    if let Some(auth) = github_auth_header() {
        cmd.args(["-H", &auth]);
    }
    cmd.arg(url);
    let output = cmd
        .output()
        .map_err(|err| format!("Failed to invoke `{}` to fetch {url}: {err}", curl_binary()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(format!("HTTP request failed for {url}: {stderr}"));
    }
    String::from_utf8(output.stdout).map_err(|err| format!("Non-UTF-8 response from {url}: {err}"))
}

fn download_file(url: &str, dest: &Path) -> Result<(), String> {
    let mut cmd = Command::new(curl_binary());
    cmd.args([
        "-fsSL",
        "-H",
        &format!("User-Agent: lawgiver-cli/{VERSION}"),
        "-o",
    ]);
    cmd.arg(dest);
    if let Some(auth) = github_auth_header() {
        cmd.args(["-H", &auth]);
    }
    cmd.arg(url);
    let output = cmd.output().map_err(|err| {
        format!(
            "Failed to invoke `{}` to download {url}: {err}",
            curl_binary()
        )
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(format!("Download failed for {url}: {stderr}"));
    }
    Ok(())
}

fn extract_archive(archive: &Path, dest_dir: &Path, is_zip: bool) -> Result<(), String> {
    if is_zip {
        #[cfg(windows)]
        {
            let status = Command::new("tar.exe")
                .arg("-xf")
                .arg(archive)
                .arg("-C")
                .arg(dest_dir)
                .output();
            if let Ok(out) = status {
                if out.status.success() {
                    return Ok(());
                }
            }
            let ps_out = Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-Command",
                    &format!(
                        "Expand-Archive -LiteralPath '{}' -DestinationPath '{}' -Force",
                        archive.display().to_string().replace('\'', "''"),
                        dest_dir.display().to_string().replace('\'', "''")
                    ),
                ])
                .output()
                .map_err(|err| format!("Failed to extract zip archive: {err}"))?;
            if !ps_out.status.success() {
                return Err(format!(
                    "Expand-Archive failed: {}",
                    String::from_utf8_lossy(&ps_out.stderr).trim()
                ));
            }
            return Ok(());
        }
        #[cfg(not(windows))]
        {
            let out = Command::new("unzip")
                .arg("-o")
                .arg(archive)
                .arg("-d")
                .arg(dest_dir)
                .output()
                .map_err(|err| format!("Failed to run unzip: {err}"))?;
            if !out.status.success() {
                return Err(format!(
                    "unzip failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            return Ok(());
        }
    }

    let out = Command::new("tar")
        .arg("-xzf")
        .arg(archive)
        .arg("-C")
        .arg(dest_dir)
        .output()
        .map_err(|err| format!("Failed to run tar: {err}"))?;
    if !out.status.success() {
        return Err(format!(
            "tar extraction failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn replace_current_executable(current_exe: &Path, new_bin: &Path) -> Result<(), String> {
    let parent = current_exe.parent().ok_or_else(|| {
        format!(
            "Current executable {} has no parent directory.",
            current_exe.display()
        )
    })?;
    let file_name = current_exe
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Current executable path has non-UTF-8 file name.".to_owned())?;

    let staged = parent.join(format!(".{file_name}.new-{}", std::process::id()));
    fs::copy(new_bin, &staged)
        .map_err(|err| format!("Failed to stage new binary at {}: {err}", staged.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
            .map_err(|err| format!("Failed to mark staged binary executable: {err}"))?;
        fs::rename(&staged, current_exe).map_err(|err| {
            let _ = fs::remove_file(&staged);
            format!(
                "Failed to replace {} with new binary: {err}",
                current_exe.display()
            )
        })?;
        Ok(())
    }

    #[cfg(windows)]
    {
        let backup = parent.join(format!("{file_name}.old"));
        let _ = fs::remove_file(&backup);
        fs::rename(current_exe, &backup).map_err(|err| {
            let _ = fs::remove_file(&staged);
            format!(
                "Failed to move running executable {} aside: {err}",
                current_exe.display()
            )
        })?;
        if let Err(err) = fs::rename(&staged, current_exe) {
            let _ = fs::rename(&backup, current_exe);
            let _ = fs::remove_file(&staged);
            return Err(format!(
                "Failed to install new binary at {}: {err}",
                current_exe.display()
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
struct WindowsBackup {
    current: PathBuf,
    backup: PathBuf,
}

#[cfg(windows)]
fn prepare_windows_exe_slot() -> Result<WindowsBackup, String> {
    let current = std::env::current_exe()
        .map_err(|err| format!("Could not resolve current executable path: {err}"))?;
    let file_name = current
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Current executable has non-UTF-8 file name.".to_owned())?;
    let backup = current.with_file_name(format!("{file_name}.old"));
    let _ = fs::remove_file(&backup);
    // Windows locks a running executable against overwrite, but allows renaming it on
    // the same volume so `cargo install` can write the fresh binary directly into place.
    fs::rename(&current, &backup).map_err(|err| {
        format!(
            "Could not move running executable {} aside before cargo install: {err}",
            current.display()
        )
    })?;
    Ok(WindowsBackup { current, backup })
}

#[cfg(windows)]
fn restore_windows_exe_if_missing(backup: &WindowsBackup) {
    if !backup.current.exists() && backup.backup.exists() {
        let _ = fs::rename(&backup.backup, &backup.current);
    }
}

fn run_checked_command(program: &str, args: &[&str], cwd: &Path) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(|err| format!("Failed to launch `{program}`: {err}"))?;
    if output.status.success() {
        return Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned());
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let detail = match (stdout.is_empty(), stderr.is_empty()) {
        (false, false) => format!("{stdout}; {stderr}"),
        (false, true) => stdout,
        (true, false) => stderr,
        (true, true) => "no diagnostic output".into(),
    };
    Err(format!(
        "`{program} {}` failed (exit {:?}): {detail}",
        args.join(" "),
        output.status.code()
    ))
}

fn parse_expected_checksum(checksums_text: &str, asset_name: &str) -> Result<String, String> {
    for line in checksums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash) = parts.next() else { continue };
        let Some(raw_name) = parts.next() else {
            continue;
        };
        let clean_name = raw_name.trim_start_matches('*');
        if clean_name == asset_name {
            let lower = hash.to_ascii_lowercase();
            if lower.len() != 64 || !lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("Malformed SHA-256 entry for {asset_name}."));
            }
            return Ok(lower);
        }
    }
    Err(format!(
        "checksums.txt did not contain an entry for `{asset_name}`."
    ))
}

fn verify_archive_checksum(
    asset_name: &str,
    archive_bytes: &[u8],
    checksums_text: &str,
) -> Result<(), String> {
    let expected = parse_expected_checksum(checksums_text, asset_name)?;
    let actual = sha256_hex(archive_bytes);
    if actual != expected {
        return Err(format!(
            "SHA-256 mismatch for {asset_name}: expected {expected}, got {actual}."
        ));
    }
    Ok(())
}

/// Pure-Rust FIPS 180-4 / RFC 6234 SHA-256 so release checksum verification works
/// identically on every platform without external tools or extra crate dependencies.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn checksum_verification_accepts_match_and_rejects_mismatch_or_missing() {
        let payload = b"lawgiver binary bytes";
        let digest = sha256_hex(payload);
        let manifest = format!(
            "{digest}  lawgiver-linux-x86_64.tar.gz\n\
             {digest} *lawgiver-windows-x86_64.zip\n"
        );
        assert!(
            verify_archive_checksum("lawgiver-linux-x86_64.tar.gz", payload, &manifest).is_ok()
        );
        assert!(verify_archive_checksum("lawgiver-windows-x86_64.zip", payload, &manifest).is_ok());
        assert!(
            verify_archive_checksum("lawgiver-linux-x86_64.tar.gz", b"tampered", &manifest)
                .unwrap_err()
                .contains("SHA-256 mismatch")
        );
        assert!(
            verify_archive_checksum("lawgiver-darwin-aarch64.tar.gz", payload, &manifest)
                .unwrap_err()
                .contains("did not contain an entry")
        );
    }

    #[test]
    fn mode_resolution_prefers_embedded_source_and_falls_back_to_release() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fake_repo = tmp.path().join("repo");
        fs::create_dir_all(fake_repo.join("crates").join("lawgiver-cli")).expect("mkdir");
        fs::write(
            fake_repo
                .join("crates")
                .join("lawgiver-cli")
                .join("Cargo.toml"),
            "[package]\nname = \"lawgiver-cli\"\nversion = \"0.2.0\"\n",
        )
        .expect("write Cargo.toml");

        let default_opts = UpdateOpts {
            dry_run: true,
            version: None,
            repo: None,
            source_dir: None,
        };
        let resolved = resolve_mode(&default_opts, tmp.path(), Some(&fake_repo)).expect("source");
        assert!(matches!(resolved, ResolvedMode::Source { .. }));

        // When built in CI (no embedded source root) or checkout deleted -> release mode.
        let ci_resolved = resolve_mode(&default_opts, tmp.path(), None).expect("release");
        assert_eq!(
            ci_resolved,
            ResolvedMode::Release {
                repo: DEFAULT_RELEASE_REPO.into(),
                explicit_tag: None,
            }
        );

        let missing = tmp.path().join("deleted-repo");
        let stale_resolved =
            resolve_mode(&default_opts, tmp.path(), Some(&missing)).expect("fallback release");
        assert!(matches!(stale_resolved, ResolvedMode::Release { .. }));

        // Explicit -v forces release mode even on a local source build.
        let pin_opts = UpdateOpts {
            dry_run: true,
            version: Some("0.2.0".into()),
            repo: None,
            source_dir: None,
        };
        let pinned = resolve_mode(&pin_opts, tmp.path(), Some(&fake_repo)).expect("pinned");
        assert_eq!(
            pinned,
            ResolvedMode::Release {
                repo: DEFAULT_RELEASE_REPO.into(),
                explicit_tag: Some("v0.2.0".into()),
            }
        );

        // Combining -s and -v fails loudly.
        let conflict = UpdateOpts {
            dry_run: true,
            version: Some("0.2.0".into()),
            repo: None,
            source_dir: Some(fake_repo.display().to_string()),
        };
        assert!(resolve_mode(&conflict, tmp.path(), None).is_err());
    }

    #[test]
    fn validates_repo_slugs_tags_and_platform_assets() {
        assert_eq!(
            validate_repo_slug("supermem613/lawgiver").unwrap(),
            "supermem613/lawgiver"
        );
        assert!(validate_repo_slug("../evil").is_err());
        assert!(validate_repo_slug("https://github.com/a/b").is_err());

        assert_eq!(normalize_release_tag("0.2.0").unwrap(), "v0.2.0");
        assert_eq!(normalize_release_tag("v0.2.1-rc.1").unwrap(), "v0.2.1-rc.1");
        assert!(normalize_release_tag("../v0.2.0").is_err());

        assert_eq!(
            platform_asset("windows", "x86_64").unwrap().archive_name,
            "lawgiver-windows-x86_64.zip"
        );
        assert_eq!(
            platform_asset("macos", "aarch64").unwrap().archive_name,
            "lawgiver-darwin-aarch64.tar.gz"
        );
        assert!(platform_asset("freebsd", "riscv64").is_err());
    }
}
