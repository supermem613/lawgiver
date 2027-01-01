#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as local;
#[cfg(windows)]
use windows as local;

use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

use lawgiver_cli::commands::hook::HookWorker;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::{timeout_at, Instant};

// Use the Copilot bridge's measured blocking budget for command hooks as well.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    cwd: PathBuf,
    payload: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    output: Value,
}

pub async fn serve(endpoint: &str, worker: &mut HookWorker) -> io::Result<()> {
    tokio::select! {
        result = local::serve(endpoint, worker) => result,
        interrupted = tokio::signal::ctrl_c() => interrupted,
    }
}

pub async fn request(endpoint: &str, cwd: PathBuf, payload: String) -> io::Result<Value> {
    let event = payload_event(&payload)?;
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let stream = local::connect(endpoint, deadline).await?;
    timeout_at(deadline, exchange(stream, Request { cwd, payload }, &event)).await?
}

async fn exchange(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    request: Request,
    event: &str,
) -> io::Result<Value> {
    let mut stream = BufReader::new(stream);
    send_frame(stream.get_mut(), &request).await?;
    let reply: Reply = read_frame(&mut stream).await?;
    verify_reply(&reply.output, event)?;
    // Windows disconnect discards unread pipe bytes. Acknowledge a complete reply first.
    stream.get_mut().write_all(b"\n").await?;
    Ok(reply.output)
}

async fn handle(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    worker: &mut HookWorker,
) -> io::Result<()> {
    let mut stream = BufReader::new(stream);
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    let request: Request = timeout_at(deadline, read_frame(&mut stream)).await??;
    payload_event(&request.payload)?;
    if !request.cwd.is_absolute() {
        return Err(invalid("Hook request workspace must be absolute."));
    }

    let mut output = Vec::new();
    let result = worker.evaluate_request(&request.payload, &request.cwd, &mut output);
    if result.exit_code != 0 {
        return Err(io::Error::other("Hook evaluation failed."));
    }
    let output = serde_json::from_slice(&output)?;
    timeout_at(deadline, send_frame(stream.get_mut(), &Reply { output })).await??;
    if timeout_at(deadline, stream.read_u8()).await?? != b'\n' {
        return Err(invalid("Invalid hook response acknowledgement."));
    }
    Ok(())
}

fn ready() -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "ready")?;
    stdout.flush()
}

async fn read_frame<T: for<'de> Deserialize<'de>>(
    stream: &mut BufReader<impl AsyncRead + Unpin>,
) -> io::Result<T> {
    let mut line = Vec::new();
    stream.read_until(b'\n', &mut line).await?;
    if line.last() != Some(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Incomplete hook frame.",
        ));
    }
    Ok(serde_json::from_slice(&line)?)
}

async fn send_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    frame: &impl Serialize,
) -> io::Result<()> {
    let mut bytes = serde_json::to_vec(frame)?;
    bytes.push(b'\n');
    stream.write_all(&bytes).await
}

fn payload_event(payload: &str) -> io::Result<String> {
    let value: Value = serde_json::from_str(payload)?;
    value["hook_event_name"]
        .as_str()
        .filter(|event| !event.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| invalid("Expected a command hook payload with hook_event_name."))
}

fn verify_reply(output: &Value, event: &str) -> io::Result<()> {
    let valid = match output.as_object() {
        Some(object) if object.is_empty() => true,
        Some(object) if event == "Stop" => {
            output["decision"] == "block"
                && object
                    .iter()
                    .all(|(key, value)| key == "decision" || (key == "reason" && value.is_string()))
        }
        Some(object) if object.len() == 1 => {
            let specific = &output["hookSpecificOutput"];
            match (
                event,
                specific["hookEventName"].as_str(),
                specific.as_object(),
            ) {
                ("PermissionRequest", Some("PermissionRequest"), Some(fields)) => {
                    let deny = &specific["decision"];
                    fields.len() == 2
                        && deny["behavior"] == "deny"
                        && deny.as_object().is_some_and(|decision| {
                            decision.iter().all(|(key, value)| {
                                key == "behavior" || (key == "message" && value.is_string())
                            })
                        })
                }
                (event, Some(name), Some(fields))
                    if event != "PermissionRequest" && name == event && event != "PreToolUse" =>
                {
                    fields.len() == 2 && specific["additionalContext"].is_string()
                }
                (event, Some("PreToolUse"), Some(fields)) if event != "PermissionRequest" => {
                    fields.iter().all(|(key, value)| match key.as_str() {
                        "hookEventName" => true,
                        "permissionDecision" => matches!(value.as_str(), Some("deny" | "ask")),
                        "permissionDecisionReason" | "additionalContext" => value.is_string(),
                        _ => false,
                    }) && (fields.contains_key("permissionDecision")
                        || fields.contains_key("additionalContext"))
                }
                _ => false,
            }
        }
        _ => false,
    };
    if valid {
        Ok(())
    } else {
        Err(invalid("Invalid hook worker response."))
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn incomplete_or_invalid_response_fails_without_replay() {
        for reply in [
            "",
            "{\"output\":{\"permissionDecision\":\"allow\"}}\n",
            "{\"output\":{}",
        ] {
            let (client, server) = tokio::io::duplex(1024);
            let cwd = std::env::current_dir().unwrap();
            let payload = r#"{"hook_event_name":"PreToolUse"}"#.to_owned();
            let exchange = exchange(
                client,
                Request {
                    cwd: cwd.clone(),
                    payload: payload.clone(),
                },
                "PreToolUse",
            );
            let mock = async {
                let mut server = BufReader::new(server);
                let received: Request = read_frame(&mut server).await.unwrap();
                assert_eq!((received.cwd, received.payload), (cwd, payload));
                server.get_mut().write_all(reply.as_bytes()).await.unwrap();
                server.get_mut().shutdown().await.unwrap();
                let mut remaining = Vec::new();
                server.read_to_end(&mut remaining).await.unwrap();
                assert!(remaining.is_empty(), "client must not replay the request");
            };
            let (response, ()) = tokio::join!(exchange, mock);
            assert!(matches!(
                response.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData
            ));
        }
    }
}
