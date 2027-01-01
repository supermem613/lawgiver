use std::path::Path;
use std::sync::Mutex;

use lawgiver::prose::{ProsePolicy, ProseReport};
use lawgiver_laws::dedup::LoadedLaw;
use lawgiver_laws::loader::load_explicit_law_file;
use lawgiver_policy_watch::PolicyDirectory;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{schemars, tool, tool_handler, tool_router, ServerHandler, ServiceExt};
use serde::Deserialize;

const USAGE: &str = "Usage: lawgiver-mcp -p <laws-dir>";
const VERSION: &str = env!("CARGO_PKG_VERSION");

struct ProseServer {
    checker: Mutex<DraftChecker>,
}

struct DraftChecker {
    directory: PolicyDirectory<Vec<LoadedLaw>>,
    policy: Result<ProsePolicy, String>,
}

impl DraftChecker {
    fn check(&mut self, text: &str) -> Result<ProseReport, String> {
        if let Some(updated) = self
            .directory
            .refresh(|path| load_explicit_law_file(path).map_err(|err| err.to_string()))
        {
            self.policy = updated.and_then(|entries| {
                let mut candidates = Vec::new();
                for input in entries.values() {
                    candidates.extend(input.as_ref().map_err(Clone::clone)?.iter().cloned());
                }
                ProsePolicy::new(candidates)
            });
        }
        self.policy.as_mut().map_err(|err| err.clone())?.check(text)
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct CheckProse {
    /// Markdown draft text, not a path.
    text: String,
}

#[tool_router]
impl ProseServer {
    #[tool(
        description = "Check one Markdown draft against the configured prose laws.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    fn check_prose(
        &self,
        Parameters(CheckProse { text }): Parameters<CheckProse>,
    ) -> CallToolResult {
        let outcome = self
            .checker
            .lock()
            .map_err(|err| err.to_string())
            .and_then(|mut policy| policy.check(&text))
            .and_then(|report| serde_json::to_value(report).map_err(|err| err.to_string()));
        match outcome {
            Ok(report) => CallToolResult::structured(report),
            Err(err) => CallToolResult::error(vec![ContentBlock::text(err)]),
        }
    }
}

#[tool_handler(router = Self::tool_router())]
impl ServerHandler for ProseServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("lawgiver-mcp", VERSION))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let directory = match args.as_slice() {
        [flag] if flag == "-V" => {
            println!("lawgiver-mcp v{VERSION}");
            return Ok(());
        }
        [flag] if flag == "-h" => {
            println!("{USAGE}");
            return Ok(());
        }
        [flag, path] if flag == "-p" => PolicyDirectory::open(Path::new(path), false)?,
        _ => return Err(USAGE.into()),
    };
    let server = ProseServer {
        checker: Mutex::new(DraftChecker {
            directory,
            policy: Err("prose policy has not loaded".into()),
        }),
    };
    server
        .serve(rmcp::transport::stdio())
        .await?
        .waiting()
        .await?;
    Ok(())
}
