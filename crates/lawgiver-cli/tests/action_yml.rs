use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};

const ZIP_NAME: &str = "lawgiver-windows-x86_64.zip";
const BINARY_NAME: &str = "lawgiver.exe";
const BINARY_BYTES: &[u8] = b"MZ-test-lawgiver-binary";

fn action_script() -> String {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let action = manifest.join("../../action.yml");
    let text = fs::read_to_string(&action)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", action.display()));

    let mut run_indent = None;
    let mut script = Vec::new();
    let mut in_run = false;

    for line in text.lines() {
        if !in_run {
            if line == "      run: |" {
                in_run = true;
                run_indent = Some(8);
            }
            continue;
        }

        if line.is_empty() {
            script.push(String::new());
            continue;
        }
        if let Some(indent) = run_indent {
            if line.starts_with(&" ".repeat(indent)) {
                script.push(line[indent..].to_string());
                continue;
            }
        }
        break;
    }

    assert!(in_run, "could not find the `run: |` block in action.yml");
    let script = script.join("\n");
    assert!(
        script.contains("set -euo pipefail"),
        "action.yml run block does not contain `set -euo pipefail`"
    );
    script
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xffff_ffff
}

fn sha256(data: &[u8]) -> [u8; 32] {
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

    let mut padded = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut hash = [
        0x6a09e667_u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (index, word) in chunk.as_chunks::<4>().0.iter().take(16).enumerate() {
            w[index] = u32::from_be_bytes(*word);
        }
        for index in 16..64 {
            let s0 = w[index - 15].rotate_right(7)
                ^ w[index - 15].rotate_right(18)
                ^ (w[index - 15] >> 3);
            let s1 = w[index - 2].rotate_right(17)
                ^ w[index - 2].rotate_right(19)
                ^ (w[index - 2] >> 10);
            w[index] = w[index - 16]
                .wrapping_add(s0)
                .wrapping_add(w[index - 7])
                .wrapping_add(s1);
        }

        let mut a = hash[0];
        let mut b = hash[1];
        let mut c = hash[2];
        let mut d = hash[3];
        let mut e = hash[4];
        let mut f = hash[5];
        let mut g = hash[6];
        let mut h = hash[7];

        for index in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(K[index])
                .wrapping_add(w[index]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        hash[0] = hash[0].wrapping_add(a);
        hash[1] = hash[1].wrapping_add(b);
        hash[2] = hash[2].wrapping_add(c);
        hash[3] = hash[3].wrapping_add(d);
        hash[4] = hash[4].wrapping_add(e);
        hash[5] = hash[5].wrapping_add(f);
        hash[6] = hash[6].wrapping_add(g);
        hash[7] = hash[7].wrapping_add(h);
    }

    let mut digest = [0u8; 32];
    for (index, word) in hash.iter().enumerate() {
        digest[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

fn hex_digest(digest: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(digest.len() * 2);
    for &byte in digest {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 0xf) as usize] as char);
    }
    text
}

fn push_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn stored_zip(filename: &str, data: &[u8]) -> Vec<u8> {
    let name = filename.as_bytes();
    let checksum = crc32(data);
    let mut zip = Vec::new();

    push_u32(&mut zip, 0x0403_4b50);
    push_u16(&mut zip, 20);
    push_u16(&mut zip, 0);
    push_u16(&mut zip, 0);
    push_u16(&mut zip, 0);
    push_u16(&mut zip, 0);
    push_u32(&mut zip, checksum);
    push_u32(&mut zip, data.len() as u32);
    push_u32(&mut zip, data.len() as u32);
    push_u16(&mut zip, name.len() as u16);
    push_u16(&mut zip, 0);
    zip.extend_from_slice(name);
    zip.extend_from_slice(data);

    let central_offset = zip.len() as u32;
    push_u32(&mut zip, 0x0201_4b50);
    push_u16(&mut zip, 20);
    push_u16(&mut zip, 20);
    push_u16(&mut zip, 0);
    push_u16(&mut zip, 0);
    push_u16(&mut zip, 0);
    push_u16(&mut zip, 0);
    push_u32(&mut zip, checksum);
    push_u32(&mut zip, data.len() as u32);
    push_u32(&mut zip, data.len() as u32);
    push_u16(&mut zip, name.len() as u16);
    push_u16(&mut zip, 0);
    push_u16(&mut zip, 0);
    push_u16(&mut zip, 0);
    push_u16(&mut zip, 0);
    push_u32(&mut zip, 0);
    push_u32(&mut zip, 0);
    zip.extend_from_slice(name);

    let central_size = zip.len() as u32 - central_offset;
    push_u32(&mut zip, 0x0605_4b50);
    push_u16(&mut zip, 0);
    push_u16(&mut zip, 0);
    push_u16(&mut zip, 1);
    push_u16(&mut zip, 1);
    push_u32(&mut zip, central_size);
    push_u32(&mut zip, central_offset);
    push_u16(&mut zip, 0);
    zip
}

fn create_assets(asset_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(asset_dir)?;
    let zip = stored_zip(BINARY_NAME, BINARY_BYTES);
    fs::write(asset_dir.join(ZIP_NAME), zip)?;

    let zip_bytes = fs::read(asset_dir.join(ZIP_NAME))?;
    let digest = hex_digest(&sha256(&zip_bytes));
    fs::write(
        asset_dir.join("checksums.txt"),
        format!("{digest}  {ZIP_NAME}\n"),
    )?;
    Ok(())
}

fn write_curl_stub(stub_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(stub_dir)?;
    let curl = r#"#!/bin/sh
out=
url=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o)
      shift
      out=$1
      ;;
    http://*|https://*)
      url=$1
      ;;
  esac
  shift
done

case "$url" in
  */lawgiver-windows-x86_64.zip)
    cp "$STUB_ASSETS_DIR/lawgiver-windows-x86_64.zip" "$out"
    ;;
  */checksums.txt)
    cp "$STUB_ASSETS_DIR/checksums.txt" "$out"
    ;;
  *)
    echo "unexpected curl URL: $url" >&2
    exit 22
    ;;
esac
"#;
    let path = stub_dir.join("curl");
    fs::write(&path, curl.as_bytes())?;

    #[cfg(unix)]
    {
        let mut permissions = fs::metadata(&path)?.permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&path, permissions)?;
    }
    Ok(())
}

#[cfg(unix)]
fn resolve_unix_executable(name: &str) -> Option<PathBuf> {
    for directory in ["/usr/bin", "/bin", "/usr/local/bin", "/opt/homebrew/bin"] {
        let candidate = Path::new(directory).join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

#[cfg(unix)]
fn create_unix_coreutils(coreutils_dir: &Path) -> PathBuf {
    fs::create_dir_all(coreutils_dir).expect("failed to create Unix coreutils directory");
    for name in [
        "sh",
        "bash",
        "awk",
        "mktemp",
        "mkdir",
        "rm",
        "cp",
        "sha256sum",
        "shasum",
    ] {
        if let Some(source) = resolve_unix_executable(name) {
            let destination = coreutils_dir.join(name);
            let _ = fs::remove_file(&destination);
            symlink(&source, &destination).unwrap_or_else(|error| {
                panic!(
                    "failed to symlink coreutils {name} from {} to {}: {error}",
                    source.display(),
                    destination.display()
                )
            });
        }
    }
    coreutils_dir.to_path_buf()
}

#[cfg(windows)]
fn find_git_bash() -> Option<(PathBuf, PathBuf)> {
    const DIRECT: &[(&str, &str)] = &[
        (
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin",
        ),
        (
            r"C:\Program Files\Git\usr\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin",
        ),
        (
            r"C:\Program Files (x86)\Git\bin\bash.exe",
            r"C:\Program Files (x86)\Git\usr\bin",
        ),
    ];
    for &(bash, usr_bin) in DIRECT {
        let bash = PathBuf::from(bash);
        if bash.is_file() {
            return Some((bash, PathBuf::from(usr_bin)));
        }
    }

    if let Ok(output) = Command::new("where").arg("git").output() {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            for line in text.lines() {
                let git = PathBuf::from(line.trim().trim_matches('"'));
                if !git.is_file() {
                    continue;
                }
                let mut candidates = Vec::new();
                if let Some(parent) = git.parent() {
                    candidates.push(parent.join("bash.exe"));
                    if let Some(root) = parent.parent() {
                        candidates.push(root.join("bin").join("bash.exe"));
                        candidates.push(root.join("usr").join("bin").join("bash.exe"));
                    }
                }
                for bash in candidates {
                    if bash.is_file() {
                        let usr_bin = if bash
                            .parent()
                            .is_some_and(|parent| parent.ends_with("usr\\bin"))
                        {
                            bash.parent().unwrap().to_path_buf()
                        } else if let Some(parent) = bash.parent().and_then(|bin| bin.parent()) {
                            parent.join("usr").join("bin")
                        } else {
                            continue;
                        };
                        return Some((bash, usr_bin));
                    }
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn create_windows_coreutils(coreutils_dir: &Path, source_usr_bin: &Path) -> io::Result<()> {
    fs::create_dir_all(coreutils_dir)?;
    for name in [
        "sh",
        "bash",
        "awk",
        "mktemp",
        "mkdir",
        "rm",
        "cp",
        "sha256sum",
        "shasum",
    ] {
        for candidate_name in [format!("{name}.exe"), name.to_string()] {
            let source = source_usr_bin.join(&candidate_name);
            if source.is_file() {
                fs::copy(&source, coreutils_dir.join(&candidate_name))?;
                break;
            }
        }
    }
    if let Ok(entries) = fs::read_dir(source_usr_bin) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| extension.eq_ignore_ascii_case("dll"))
            {
                if let Some(filename) = path.file_name() {
                    let _ = fs::copy(&path, coreutils_dir.join(filename));
                }
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn create_unix_optional_extractors(optional_dir: &Path) {
    fs::create_dir_all(optional_dir).expect("failed to create optional extractor directory");
    for name in ["pwsh", "7z"] {
        if let Some(source) = resolve_unix_executable(name) {
            let destination = optional_dir.join(name);
            let _ = fs::remove_file(&destination);
            symlink(&source, &destination).unwrap_or_else(|error| {
                panic!(
                    "failed to symlink optional extractor {name} from {} to {}: {error}",
                    source.display(),
                    destination.display()
                )
            });
        }
    }
}

fn path_separator_join(paths: &[&Path]) -> String {
    #[cfg(windows)]
    {
        paths
            .iter()
            .map(|path| path.to_string_lossy())
            .collect::<Vec<_>>()
            .join(";")
    }
    #[cfg(not(windows))]
    {
        paths
            .iter()
            .map(|path| path.to_string_lossy())
            .collect::<Vec<_>>()
            .join(":")
    }
}

struct Harness {
    temp: tempfile::TempDir,
    asset_dir: PathBuf,
    stub_dir: PathBuf,
    coreutils_dir: PathBuf,
    bash: PathBuf,
}

fn build_harness(with_extractors: bool) -> Harness {
    let temp = tempfile::tempdir().expect("failed to create test temp directory");
    let asset_dir = temp.path().join("assets");
    create_assets(&asset_dir).expect("failed to create ZIP test assets");

    let stub_dir = temp.path().join("stub-bin");
    write_curl_stub(&stub_dir).expect("failed to write curl stub");

    let coreutils_dir = temp.path().join("coreutils");

    #[cfg(unix)]
    let bash = {
        resolve_unix_executable("bash").unwrap_or_else(|| {
            panic!("bash not found");
        })
    };
    #[cfg(windows)]
    let bash = {
        let (bash, usr_bin) = find_git_bash().unwrap_or_else(|| panic!("bash not found"));
        create_windows_coreutils(&coreutils_dir, &usr_bin)
            .unwrap_or_else(|error| panic!("failed to prepare Windows coreutils: {error}"));
        bash
    };

    #[cfg(unix)]
    {
        create_unix_coreutils(&coreutils_dir);
    }

    if with_extractors {
        #[cfg(unix)]
        {
            let optional_dir = temp.path().join("optional-extractors");
            create_unix_optional_extractors(&optional_dir);
        }
    }

    Harness {
        temp,
        asset_dir,
        stub_dir,
        coreutils_dir,
        bash,
    }
}

fn run_action(script: &str, harness: &Harness, with_extractors: bool) -> Output {
    let tool_cache = harness.temp.path().join("cache");
    let github_path = harness.temp.path().join("github_path");
    let github_output = harness.temp.path().join("github_output");
    fs::write(&github_path, "").expect("failed to create GITHUB_PATH file");
    fs::write(&github_output, "").expect("failed to create GITHUB_OUTPUT file");

    let mut path_parts = vec![harness.stub_dir.as_path(), harness.coreutils_dir.as_path()];
    #[cfg(windows)]
    if with_extractors {
        path_parts.push(Path::new(r"C:\Windows\System32\WindowsPowerShell\v1.0"));
        path_parts.push(Path::new(r"C:\Windows\System32"));
    }
    #[cfg(unix)]
    let optional_dir;
    #[cfg(unix)]
    {
        optional_dir = harness.temp.path().join("optional-extractors");
        if with_extractors {
            path_parts.push(optional_dir.as_path());
        }
    }

    let path = path_separator_join(&path_parts);
    let stub_curl = harness.stub_dir.join("curl");
    let script = format!("curl() {{ sh \"$STUB_CURL\" \"$@\"; }}\nexport -f curl\n{script}");
    Command::new(&harness.bash)
        .arg("-c")
        .arg(script)
        .env("RUNNER_OS", "Windows")
        .env("RUNNER_ARCH", "X64")
        .env("INPUT_VERSION", "v0.4.2")
        .env("INPUT_REPO", "supermem613/lawgiver")
        .env("INPUT_TOKEN", "")
        .env("RUNNER_TOOL_CACHE", &tool_cache)
        .env("GITHUB_PATH", &github_path)
        .env("GITHUB_OUTPUT", &github_output)
        .env("STUB_ASSETS_DIR", &harness.asset_dir)
        .env("STUB_CURL", &stub_curl)
        .env("PATH", path)
        .output()
        .expect("failed to execute action.yml bash script")
}

fn output_text(output: &Output) -> String {
    format!(
        "status={:?}\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    )
}

fn assert_status_zero(output: &Output) {
    if !output.status.success() {
        panic!(
            "action.yml script exited unsuccessfully\n{}",
            output_text(output)
        );
    }
}

fn assert_status_nonzero(output: &Output) {
    if output.status.success() {
        panic!(
            "action.yml script unexpectedly succeeded\n{}",
            output_text(output)
        );
    }
}

#[test]
fn action_yml_extracts_windows_zip_without_unzip() {
    let script = action_script();
    let harness = build_harness(true);
    #[cfg(unix)]
    {
        let optional_dir = harness.temp.path().join("optional-extractors");
        if !optional_dir.join("pwsh").is_symlink() && !optional_dir.join("7z").is_symlink() {
            return;
        }
    }
    let output = run_action(&script, &harness, true);
    assert_status_zero(&output);

    let cache_dir = harness
        .temp
        .path()
        .join("cache/lawgiver/v0.4.2/windows-x86_64");
    let extracted = cache_dir.join(BINARY_NAME);
    assert_eq!(
        fs::read(&extracted).unwrap_or_else(|error| {
            panic!("failed to read extracted {}: {error}", extracted.display())
        }),
        BINARY_BYTES
    );

    let github_path = fs::read_to_string(harness.temp.path().join("github_path"))
        .expect("failed to read GITHUB_PATH");
    assert!(
        github_path.contains(&cache_dir.to_string_lossy().to_string()),
        "GITHUB_PATH did not contain cache directory {}:\n{github_path}",
        cache_dir.display()
    );

    let github_output = fs::read_to_string(harness.temp.path().join("github_output"))
        .expect("failed to read GITHUB_OUTPUT");
    assert!(
        github_output.contains("version=v0.4.2"),
        "GITHUB_OUTPUT did not contain version=v0.4.2:\n{github_output}"
    );
    assert!(
        github_output
            .lines()
            .any(|line| line == format!("path={}", cache_dir.to_string_lossy())),
        "GITHUB_OUTPUT did not contain path=<cache-dir>:\n{github_output}"
    );
}

#[test]
fn action_yml_fails_clearly_when_no_zip_extractor_exists() {
    let script = action_script();
    let harness = build_harness(false);
    let output = run_action(&script, &harness, false);
    assert_status_nonzero(&output);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("No zip extraction tool found"),
        "stderr did not contain `No zip extraction tool found`:\n{stderr}"
    );
}
