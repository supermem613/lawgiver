use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

struct Client {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    id: u64,
}

impl Client {
    fn start(root: &Path, policies: &Path) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lawgiver-mcp"));
        command.arg("-p").arg(policies);
        let mut child = command
            .current_dir(root)
            .env("HOME", root)
            .env("USERPROFILE", root)
            .env("PATH", "")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut client = Self {
            child,
            input,
            output,
            id: 0,
        };
        let reply = client.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "stdio-test", "version": "1"}
            }),
        );
        assert!(reply.get("result").is_some(), "{reply}");
        client.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        client
    }

    fn send(&mut self, message: Value) {
        writeln!(self.input, "{message}").unwrap();
        self.input.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        self.send(json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}));
        let mut line = String::new();
        assert!(self.output.read_line(&mut line).unwrap() > 0);
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], self.id, "{reply}");
        reply
    }

    fn check(&mut self, text: &str) -> Value {
        self.request(
            "tools/call",
            json!({"name": "check_prose", "arguments": {"text": text}}),
        )
    }

    fn wait_for(&mut self, text: &str, matches: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let reply = self.check(text);
            if matches(&reply) {
                return reply;
            }
            assert!(Instant::now() < deadline, "{reply}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn checks_inline_text_against_both_selected_law_files() {
    let temp = tempfile::tempdir().unwrap();
    let policies = temp.path().join("policies");
    std::fs::create_dir(&policies).unwrap();
    std::fs::write(policies.join("alpha.dl"), law("alpha", "alpha")).unwrap();
    std::fs::write(policies.join("beta.dl"), law("beta", "beta")).unwrap();
    std::fs::write(temp.path().join("outside.dl"), "invalid policy").unwrap();
    std::fs::write(policies.join("lawgiver.toml"), "invalid config").unwrap();
    std::fs::create_dir(policies.join("nested")).unwrap();
    std::fs::write(
        policies.join("nested").join("bad.dl"),
        "invalid nested policy",
    )
    .unwrap();
    let mut client = Client::start(temp.path(), &policies);
    let reply = client.check("Use alpha and beta.");
    assert_eq!(
        finding_ids(&reply),
        Some(vec!["test/alpha", "test/beta"]),
        "{reply}"
    );
    assert_eq!(reply["result"]["structuredContent"]["lawsEvaluated"], 2);
    assert!(!temp.path().join("draft.md").exists());
    assert!(!temp.path().join(".lawgiver").exists());
}

#[test]
fn adds_replaces_and_removes_policy_without_restarting() {
    let root = tempfile::tempdir().unwrap();
    let alpha = root.path().join("alpha.dl");
    let beta = root.path().join("beta.dl");
    std::fs::write(&alpha, law("alpha", "alpha")).unwrap();
    let mut client = Client::start(root.path(), root.path());
    let text = "Use alpha, beta, and gamma.";
    assert_eq!(finding_ids(&client.check(text)), Some(vec!["test/alpha"]));

    #[cfg(windows)]
    let alpha_lock = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&alpha)
            .unwrap()
    };

    assert_eq!(finding_ids(&client.check(text)), Some(vec!["test/alpha"]));
    std::fs::write(&beta, law("beta", "beta")).unwrap();
    client.wait_for(text, |reply| {
        finding_ids(reply).as_deref() == Some(&["test/alpha", "test/beta"])
    });
    let mut replacement = tempfile::NamedTempFile::new_in(root.path()).unwrap();
    replacement
        .write_all(law("gamma", "gamma").as_bytes())
        .unwrap();
    replacement.persist(&beta).unwrap();
    client.wait_for(text, |reply| {
        finding_ids(reply).as_deref() == Some(&["test/alpha", "test/gamma"])
    });
    std::fs::write(&beta, "not a valid law").unwrap();
    let error = client.wait_for(text, |reply| reply["result"]["isError"] == true);
    assert!(error["result"]["content"][0]["text"]
        .as_str()
        .is_some_and(|text| text.contains("beta.dl")));
    std::fs::remove_file(&beta).unwrap();
    client.wait_for(text, |reply| {
        finding_ids(reply).as_deref() == Some(&["test/alpha"])
    });
    #[cfg(windows)]
    drop(alpha_lock);
    std::fs::remove_file(alpha).unwrap();
    client.wait_for(text, |reply| {
        reply["result"]["isError"] == true
            && reply["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|text| text.contains("no active laws"))
    });
}

fn finding_ids(reply: &Value) -> Option<Vec<&str>> {
    reply["result"]["structuredContent"]["findings"]
        .as_array()?
        .iter()
        .map(|finding| finding["law_id"].as_str())
        .collect()
}

fn law(id: &str, token: &str) -> String {
    format!(
        r#"@law test/{id}
@lang text
@message "Found {token}."
violation(File, Line, 1, "{token}") :-
    text_line(File, Line, "prose", Text), contains_ci(Text, "{token}").
"#
    )
}
