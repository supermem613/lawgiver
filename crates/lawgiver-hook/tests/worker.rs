use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Output, Stdio};

use serde_json::Value;

struct Worker {
    child: Child,
    replies: BufReader<ChildStdout>,
}

impl Worker {
    fn start(root: &Path, policies: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_lawgiver-hook"))
            .current_dir(root)
            .env("HOME", root)
            .env("USERPROFILE", root)
            .args(["stream", "-f", "json", "-p"])
            .arg(policies)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let replies = BufReader::new(child.stdout.take().unwrap());
        Self { child, replies }
    }

    fn response(&mut self) -> Value {
        let input = self.child.stdin.as_mut().unwrap();
        writeln!(
            input,
            "{}",
            serde_json::json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "fixture-command"}
            })
        )
        .unwrap();
        input.flush().unwrap();
        let mut reply = String::new();
        self.replies.read_line(&mut reply).unwrap();
        serde_json::from_str(&reply).unwrap()
    }

    fn wait_for(&mut self, matches: impl Fn(&Value) -> bool) -> Value {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let response = self.response();
            if matches(&response) {
                return response;
            }
            assert!(std::time::Instant::now() < deadline, "{response}");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    fn close(mut self) {
        drop(self.child.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn stream_reloads_policy_membership_without_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let policies = root.join("policies");
    fs::create_dir(&policies).unwrap();
    fs::write(
        policies.join("block.dl"),
        r#"@law hook/block
@lang hook
violation("<hook>", 1, 1, Cmd) :- hook_command(_, Cmd), Cmd = "fixture-command".
"#,
    )
    .unwrap();
    let mut initial = Worker::start(root, &policies);
    assert_eq!(initial.response()["data"]["decision"], "block");
    fs::remove_file(policies.join("block.dl")).unwrap();
    fs::write(
        policies.join("allow.dl"),
        r#"@law hook/other
@lang hook
violation("<hook>", 1, 1, Cmd) :- hook_command(_, Cmd), Cmd = "different-command".
"#,
    )
    .unwrap();
    initial.wait_for(|response| response["data"]["decision"] == "allow");
    let config = policies.join("lawgiver.toml");
    fs::write(&config, "not valid TOML").unwrap();
    let error = initial.wait_for(|response| response["error"]["code"] == "law_load_error");
    assert!(error["error"]["message"]
        .as_str()
        .is_some_and(|message| message.contains("lawgiver.toml")));
    fs::remove_file(config).unwrap();
    initial.wait_for(|response| response["data"]["decision"] == "allow");
    initial.close();
}

fn request(root: &Path, endpoint: &Path, command: &str) -> Output {
    request_payload(
        root,
        endpoint,
        serde_json::json!({
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command}
        }),
    )
}

fn request_payload(root: &Path, endpoint: &Path, payload: Value) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_lawgiver-hook"))
        .current_dir(root)
        .args(["request"])
        .arg(endpoint)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    write!(child.stdin.take().unwrap(), "{payload}").unwrap();
    child.wait_with_output().unwrap()
}

fn endpoint(root: &Path) -> std::path::PathBuf {
    if cfg!(windows) {
        root.file_name().unwrap().into()
    } else {
        root.join("hook.sock")
    }
}

fn private_root() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    root
}

#[test]
fn command_hook_blocks_if_worker_is_unavailable() {
    let root = private_root();
    let out = request(root.path(), &endpoint(root.path()), "fixture-command");
    assert_eq!(
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
                .starts_with("Lawgiver hook worker unavailable (fail-closed): "),
        ),
        (Some(2), true),
        "{out:?}"
    );
}

#[test]
fn command_worker_uses_each_request_working_directory() {
    let root = private_root();
    let root = root.path();
    let policies = root.join("policies");
    let blocked = root.join("blocked");
    let clean = root.join("clean");
    for dir in [&policies, &blocked, &clean] {
        fs::create_dir(dir).unwrap();
    }
    fs::write(blocked.join("fixture-marker"), "").unwrap();
    fs::write(blocked.join("body.txt"), "private fixture text").unwrap();
    let law = policies.join("block.dl");
    fs::write(
        &law,
        r#"@law hook/block
@lang hook
violation("<hook>", 1, 1, Cmd) :- hook_command(_, Cmd), Cmd = "fixture-command", ancestor_has(".", "fixture-marker").

@law hook/block-file-body
@lang hook
violation("<hook>", 1, 1, Text) :- hook_arg(_, "body.@file_content", Text), Text = "private fixture text".

@law hook/block-structured-file
@lang hook
violation("<hook>", 1, 1, Text) :- shell_arg(_, _, _, Text), Text = "private fixture text".
"#,
    )
    .unwrap();
    let endpoint = endpoint(root);
    let mut child = Command::new(env!("CARGO_BIN_EXE_lawgiver-hook"))
        .current_dir(root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .arg("serve")
        .arg(&endpoint)
        .arg("-p")
        .arg(&policies)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let replies = BufReader::new(child.stdout.take().unwrap());
    let mut worker = Worker { child, replies };
    let mut ready = String::new();
    worker.replies.read_line(&mut ready).unwrap();
    assert_eq!(ready.trim(), "ready");

    // A second worker must never replace the first worker's policy endpoint.
    let mut duplicate = Command::new(env!("CARGO_BIN_EXE_lawgiver-hook"))
        .current_dir(root)
        .arg("serve")
        .arg(&endpoint)
        .arg("-p")
        .arg(&policies)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut banner = String::new();
    BufReader::new(duplicate.stdout.take().unwrap())
        .read_line(&mut banner)
        .unwrap();
    if !banner.is_empty() {
        duplicate.kill().unwrap();
        duplicate.wait().unwrap();
        panic!("Duplicate worker opened the endpoint: {banner}");
    }
    let duplicate = duplicate.wait_with_output().unwrap();
    assert_eq!(duplicate.status.code(), Some(2), "{duplicate:?}");

    let first = request(&clean, &endpoint, "fixture-command");
    assert!(first.status.success(), "{first:?}");
    assert_eq!(
        serde_json::from_slice::<Value>(&first.stdout).unwrap(),
        serde_json::json!({})
    );
    assert!(!root.join(".lawgiver").exists());
    let responses = [&blocked, &clean, &blocked].map(|cwd| {
        let out = request(cwd, &endpoint, "fixture-command");
        assert!(out.status.success(), "{out:?}");
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    });
    let decisions = responses
        .each_ref()
        .map(|output| output["hookSpecificOutput"]["permissionDecision"].as_str());
    assert_eq!(
        decisions,
        [Some("deny"), None, Some("deny")],
        "{responses:?}"
    );
    assert_eq!(responses[1], serde_json::json!({}));

    for (input, law_id) in [
        (
            serde_json::json!({"body": {"file": "body.txt"}}),
            "hook/block-file-body",
        ),
        (
            serde_json::json!({"tool": "example", "args": [{"file": "body.txt"}]}),
            "hook/block-structured-file",
        ),
    ] {
        let permission = request_payload(
            &blocked,
            &endpoint,
            serde_json::json!({
                "hook_event_name": "PermissionRequest",
                "tool_name": "example",
                "tool_input": input
            }),
        );
        assert!(permission.status.success(), "{permission:?}");
        let output: Value = serde_json::from_slice(&permission.stdout).unwrap();
        let decision = &output["hookSpecificOutput"]["decision"];
        assert_eq!(decision["behavior"], "deny", "{law_id}: {output}");
        assert!(decision["message"].as_str().unwrap().contains(law_id));
    }
}

#[test]
fn codex_worker_denies_instead_of_asking_and_names_each_event() {
    let root = private_root();
    let root = root.path();
    let policies = root.join("codex-laws");
    fs::create_dir(&policies).unwrap();
    fs::write(
        policies.join("decisions.dl"),
        r#"@law hook/ask
@decision ask
@lang hook
violation("<hook>", 1, 1, Cmd) :- hook_command(_, Cmd), Cmd = "ask-first".

@law hook/deny
@lang hook
violation("<hook>", 1, 1, Cmd) :- hook_command(_, Cmd), Cmd = "never".
"#,
    )
    .unwrap();
    let endpoint = endpoint(root);
    let mut child = Command::new(env!("CARGO_BIN_EXE_lawgiver-hook"))
        .current_dir(root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .arg("serve")
        .arg(&endpoint)
        .arg("-p")
        .arg(&policies)
        .args(["-f", "codex"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let replies = BufReader::new(child.stdout.take().unwrap());
    let mut worker = Worker { child, replies };
    let mut ready = String::new();
    worker.replies.read_line(&mut ready).unwrap();
    assert_eq!(ready.trim(), "ready");

    for (event, command, decision) in [
        ("PreToolUse", "ask-first", Some("deny")),
        ("PostToolUse", "never", None),
    ] {
        let out = request_payload(
            root,
            &endpoint,
            serde_json::json!({
                "hook_event_name": event,
                "tool_name": "Bash",
                "tool_input": {"command": command}
            }),
        );
        assert!(out.status.success(), "{out:?}");
        let output: Value = serde_json::from_slice(&out.stdout).unwrap();
        let specific = &output["hookSpecificOutput"];
        assert_eq!(specific["hookEventName"], event, "{output}");
        assert_eq!(
            specific["permissionDecision"].as_str(),
            decision,
            "{output}"
        );
    }
}

#[cfg(unix)]
#[test]
fn command_hook_rejects_a_shared_socket_directory() {
    use std::os::unix::fs::PermissionsExt;

    let root = private_root();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let out = request(root.path(), &endpoint(root.path()), "fixture-command");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("exclude group and other access"),
        "{out:?}"
    );
}
