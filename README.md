# Lawgiver

Lawgiver evaluates Datalog (`.dl`) laws against source code, documentation, JSON registries, and hook payloads from Copilot CLI, Claude Code, and Codex CLI. Run it as a standalone CLI or in a Rust integration test.

Repository checks require no database engine or background process. Lawgiver extracts facts in parallel, reuses facts and findings from `~/.lawgiver/cache`, and evaluates laws with a stratified semi-naive Datalog engine. The optional `lawgiver-hook` and `lawgiver-mcp` executables serve agent hooks and inline prose checks.

## Lint vs. Law

Lint checks how code uses a language or framework. Law checks whether the repository keeps a contract about how it is built, changed, or operated.

| Lint | Law |
| --- | --- |
| Flag unsafe type casts. | **Built:** Require callers, the manifest, and the runbook to agree on which component owns a user path. |
| Flag missing React effect dependencies. | **Changed:** Reject a PR that removes a required CI check. |
| Flag promises that code neither awaits nor handles. | **Operated:** Block an agent's `git push --force` before it runs. |

If a native lint rule covers the full requirement, keep it in lint; otherwise, use Lawgiver for contracts that span files, artifacts, diffs, or agent actions.

## Run repository laws with Cargo

To use the library from this checkout, add a path dependency to a workspace member's `Cargo.toml`. Set the path relative to that manifest:

```toml
[dev-dependencies]
lawgiver = { path = "../lawgiver/crates/lawgiver" }
```

For registry installs, use a published version from [crates.io](https://crates.io/crates/lawgiver). GitHub binary releases and crates.io library releases are separate.

Put rules in `.lawgiver/laws/` at the workspace root. In the member's `tests/laws.rs`:

```rust
#[test]
fn repository_laws() {
    lawgiver::enforce_workspace().unwrap();
}
```

Run `cargo test` once to update the workspace lockfile. Commit the lockfile before running
`cargo test --release --workspace --all-targets --locked` in CI. No CLI, build script,
or runtime dependency is needed.

The test scans repository laws from the nearest ancestor with `.lawgiver/laws/`,
`lawgiver.toml`, or `.lawgiver/lawgiver.toml`. Discovery stops at the Git root.
Use `lawgiver::enforce_at(path)` to select the root without changing the working directory.
It rejects a root whose `.lawgiver` directory is an explicit hook law directory.
Both functions use repository laws only and skip the disk cache.
Warnings alone return `Ok(Vec<Finding>)`. Error findings return `Error::Violations` with
the findings. Invalid rules and scan failures return `Error::Execution`.

Only Rust extraction is enabled by default. For Rust and C#, add
`features = ["csharp"]` to the dependency. Enable the languages your laws
use. Other features are `typescript` (including JS and JSX), `c`, `cpp`, `scala`, `text`,
`json`, `yaml`, and `toml`. Use `full` for the same built-in extractors as the CLI.

## Quick Start

**Upgrading to 1.0:** Fact schema 2 replaces producer-prefixed names without aliases. Unknown facts and incorrect built-in argument counts now stop law loading, even if no files match. Update personal and repository laws with the [migration guide](docs/FACT-SCHEMA.md#upgrading-to-fact-schema-2), check `lawgiver schema -r`, and rerun their tests. Keep `@schema 1` in `.dl` files.

Lawgiver ships with no built-in laws enabled. Normal builds, tests, and enforcement evaluate only repository `.dl` laws in `<repo>/.lawgiver/laws/` and the repository config. There is no implicit home law or config lookup.

**[Browse Law Examples](docs/LAW-EXAMPLES.md)** by category. Each entry explains what the law checks and links to its definition and tests.

### 1. Install or build

Install the latest prebuilt `lawgiver` release (set `LAWGIVER_VERSION=vX.Y.Z` to pin). The standard installers do not install the optional workers or activate host hooks:

```bash
# macOS / Linux
curl -fsSL https://github.com/supermem613/lawgiver/releases/latest/download/install.sh | sh
```

```powershell
# Windows PowerShell
irm https://github.com/supermem613/lawgiver/releases/latest/download/install.ps1 | iex
```

Or build from source and install `lawgiver.exe` onto your `PATH`:

```powershell
cargo install --path crates/lawgiver-cli --locked --bin lawgiver --force
lawgiver -V
lawgiver doctor
```

Run Clippy and the locked workspace test suite with:

```powershell
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

Starting with `v1.2.0`, [GitHub Releases](https://github.com/supermem613/lawgiver/releases) use three separate downloads per platform: `lawgiver-*` for the CLI, `lawgiver-hook-*` for hooks, and `lawgiver-mcp-*` for prose checks. The standard installers install only the CLI. Check each download's SHA-256 against `checksums.txt` before using it. Use the same release for the CLI and hook worker. See the [hook setup guides](#agent-cli-guides) or the [prose MCP guide](docs/agents/mcp.md).

### 2. Onboard a repository with `lawgiver init`

Scaffold `lawgiver.toml`, starter `.lawgiver/laws/*.dl` + `*.test.toml` suites, a GitHub Actions workflow (`-g`), a zero-install bootstrap wrapper (`-w`), and agent hook configs (`-a`) in one command:

```powershell
# Core starter law + tests + GitHub Actions CI + zero-install wrapper
lawgiver init -p core -g -w

# Add hook laws and install Copilot, Claude Code, and Codex CLI hooks
lawgiver init -p hooks -a all

# Preview changes without writing files
lawgiver init -p all -g -w -a all -n
```

In GitHub Actions, `uses: supermem613/lawgiver@main` installs `latest` by default (cached in `RUNNER_TOOL_CACHE` with SHA-256 verification) or accepts `version: vX.Y.Z` to pin.

For contributors without `lawgiver` installed locally, commit `scripts/lawgiver.mjs` (generated by `lawgiver init -w`, or copied from `scripts/wrapper/lawgiver.{mjs,sh,ps1}`). It prefers `lawgiver` on `PATH` when present and otherwise downloads the latest verified release binary into `~/.lawgiver/bin/` once.

### 3. Use with Copilot CLI hooks

Choose one explicit plain directory for hook laws. It directly contains `.dl` files and may contain an optional `lawgiver.toml`. No implicit repository or home policy is looked up. Put the starter laws in the selected directory before wiring a hook:

```powershell
$laws = "$PWD\.github\hooks\lawgiver-laws"
New-Item -ItemType Directory -Force $laws | Out-Null
Copy-Item .\examples\hooks.dl $laws
```

Save this file to `.github/hooks/lawgiver.json`. Replace the example paths with the absolute path to the laws directory you created. For a personal hook that runs across repositories, save the JSON under `~/.copilot/hooks/` and point both commands at a personal laws directory outside the repositories. Installer-generated commands also use explicit `-p`:

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "lawgiver hook -p '/absolute/path/repo/.github/hooks/lawgiver-laws'",
        "powershell": "lawgiver hook -p 'C:\\absolute\\path\\repo\\.github\\hooks\\lawgiver-laws'",
        "matcher": "bash|powershell|edit|create"
      }
    ]
  }
}
```

Test a blocked call and an allowed call in Copilot host mode (the default `-f copilot` output). Replace the laws path with an absolute directory:

```powershell
'{"toolName":"powershell","toolArgs":{"command":"git push --force origin main"}}' | lawgiver hook -p "C:\absolute\path\laws"
# {"permissionDecision":"deny","permissionDecisionReason":"[hooks/no-force-push] Force push commands are blocked by hook policy. Fix: Push without --force or -f, or confirm with the operator first.","additionalContext":"Push without --force or -f, or confirm with the operator first."}

'{"toolName":"powershell","toolArgs":{"command":"git status"}}' | lawgiver hook -p "C:\absolute\path\laws"
# {"permissionDecision":"allow"}
```

For persistent `PermissionRequest` support in Copilot CLI, follow the [SDK extension setup](docs/agents/copilot-cli.md#mode-1-persistent-sdk-extension-recommended). It uses the optional `lawgiver-hook` worker and selects the laws beside the extension.

The extension starts `lawgiver-hook stream` with the explicit `laws/` directory beside the installed extension. The worker loads policy on demand, retains it in memory, and applies detected file changes on the next request. Claude and Codex can use the same worker through a [private local endpoint](docs/AGENT-CONTRACT.md#optional-resident-worker-for-command-hooks). Normal `lawgiver` use and the existing one-shot hooks do not need the worker.

Pass `-f json` with `-p <laws-dir>` when a script wants full finding details and exit code `2` on block, or use `-i <file>` to test a saved payload:

```powershell
'{"toolName":"powershell","toolArgs":{"command":"git push --force origin main"}}' | lawgiver hook -p "C:\absolute\path\laws" -f json
lawgiver hook -p "C:\absolute\path\laws" -i payload.json -f json
```

To mark an explicit hook law as locked, put the `.dl` file in the selected hook laws directory and use `@locked true`:

```prolog
@law user/no-co-authored-by
@severity error
@message "Do not add Co-authored-by trailers to commit commands."
@fix "Remove the Co-authored-by trailer from the commit message."
@lang hook
@locked true

violation("<hook>", 1, 1, Cmd) :-
    hook_command(_, Cmd),
    contains_ci(Cmd, "co-authored-by:").
```

An explicit directory does not create a system-wide policy. A repository cannot override or weaken the selected directory. Locked explicit hook laws use global approvals; `lawgiver approve` remains the approval mechanism.

### 4. Enforce laws on a repository

Run `lawgiver init -p core` (or copy any starter `.dl` files from `examples/` into `<repo>/.lawgiver/laws/`), then run `lawgiver enforce`:

```powershell
lawgiver init -p core
lawgiver enforce
```

Common enforcement modes:

```powershell
# Target another repository
lawgiver -C C:\repos\my-app enforce

# Run one law against one directory
lawgiver enforce -l correctness/no-lint-suppression crates/lawgiver-core

# CI mode: hide info findings (-q), ratchet baseline (-b), or emit SARIF/GitHub annotations
lawgiver enforce -q
lawgiver enforce -b .lawgiver/baseline.json
lawgiver enforce -f sarif > results.sarif
lawgiver enforce -f github

# Safe rollout, scoped approvals, anti-weakening CI diff, and agent hook config installation
lawgiver baseline -o .lawgiver/baseline.json
lawgiver approve -l hooks/no-destructive-rm -c rm -t 900 -u 1
lawgiver diff -r origin/main
lawgiver hook-install -a all

# Run optional *.test.toml unit tests and precision/recall suites
lawgiver test examples

# Profile slow stages and laws (-z = top 5 slowest, -Z = all laws, -N = bypass cache)
lawgiver enforce -z
lawgiver enforce -Z -N

# Opt into repository-defined external extractors in lawgiver.toml
lawgiver enforce -X
```

Exit codes for `enforce`: `0` when clean, `1` when any `error`-severity law fires, `2` on invalid flags, bad syntax, or runtime error.

#### Check one file without repository discovery or a cache

```powershell
lawgiver enforce -p .\rule.dl .\target.md
```

`-p` selects exact law files. Repeat it to supply more than one `.dl` file. Give exactly one target file supported by a built-in extractor. Lawgiver reads only those law files and that target. It does not load configuration, discover other files, consult Git, or read or write a disk cache. No `-N` flag is necessary. Laws that use `ancestor_has` are rejected because that predicate probes the filesystem.

### 5. Configure a repository

Add `lawgiver.toml` at the repository root (or `.lawgiver/lawgiver.toml`):

```toml
exclude = ["target/**", "crates/lawgiver-cli/tests/**"]

[laws."core/no-import-cycles"]
enabled = true
severity = "error"
```

Add repository-specific Datalog laws under `.lawgiver/laws/*.dl`:

```prolog
@law repo/no-todo-macro
@severity error
@message "Remove todo!() before shipping."
@fix "Implement the branch or return an explicit error."
@lang rust

violation(File, Line, Col, Macro) :-
    macro_call(File, Line, Col, Macro, false),
    Macro == "todo".
```

### 6. Inspect laws, flags, and cache

Every public switch uses one hyphen and one letter (long flags like `--law` fail with exit code `2`):

```powershell
lawgiver init -p core   # Scaffold lawgiver.toml, starter laws/tests, CI (-g), wrapper (-w), hooks (-a)
lawgiver laws           # List active repository laws, lock status, AST hashes, and dedup events
lawgiver test           # Run optional *.test.toml unit tests and precision/recall suites
lawgiver approve -L     # List, grant (-l/-c/-p/-t/-u), or revoke (-x) time-boxed hook approvals
lawgiver baseline -o f  # Snapshot current findings into a line-independent baseline file
lawgiver diff -r ref    # Fail CI (exit 1) if laws were removed, unlocked, or weakened vs a git ref
lawgiver hook-install -a all # Generate or merge Copilot, Claude Code, and Codex CLI hook configs
lawgiver schema -s      # List every command in JSON
lawgiver schema -r      # List all fact relations and the extractor capability matrix in JSON
lawgiver schema enforce # List every switch for enforce in JSON
lawgiver cache          # Show cached repo buckets and backlink status under ~/.lawgiver/cache
lawgiver clean -n       # Dry-run prune of deleted repos and cache entries older than 30 days
lawgiver clean -a 14    # Prune deleted repos and cache entries older than 14 days
lawgiver doctor         # Verify extractors, workspace laws, guidance/hook conflicts, config, and cache
lawgiver update -n      # Dry-run self-update (pulls + rebuilds local checkout, or downloads GitHub Release)
```

## Publish the Rust libraries

A GitHub release distributes binaries. `cargo publish` uploads source packages to
crates.io for Cargo to resolve by version. The manual **Release** workflow publishes
the libraries by default. Clear `publish_crates` for a binary-only release.

1. Check availability or ownership of all five names below. Use a verified crates.io
   account. Set the Actions secret `CARGO_REGISTRY_TOKEN` with permission to publish
   these crates, including new crates for the first release.
2. Update the workspace version and exact internal dependency versions together.
   Run `cargo update --workspace` and include `Cargo.lock`. Verify with
   `cargo package --locked --workspace --exclude lawgiver-cli --exclude lawgiver-hook --exclude lawgiver-mcp --exclude lawgiver-policy-watch` on a clean checkout.
3. Use the approved commit SHA, asset checksums, and matching `v<version>` tag.
   After the binary release succeeds, the optional job packages that commit and
   publishes `lawgiver-core`, `lawgiver-datalog`, `lawgiver-extract`, `lawgiver-laws`,
   then `lawgiver`. The CLI and hook executables are not published to crates.io.
4. If publication stops, check crates.io for versions already accepted. From the same
   approved commit, run `cargo publish --locked --registry crates-io -p <name>` only for
   missing packages in the order above. A published version cannot be overwritten.
   Corrections require a new version.

## Example Law Files (`examples/`)

Each starter pack in [examples/](examples/) pairs a `.dl` file with a sibling `*.test.toml` suite. Run `lawgiver test examples` for current results. See [Law Authoring](docs/LAW-AUTHORING.md) for test syntax and precision/recall suites.

| File | Pillar | Examples |
|---|---|---|
| `examples/architecture.dl` | Boundaries and ownership | Circular imports, shared-layer runtime built-ins, host globals, glob re-exports, single-owner writes and schemas |
| `examples/ci-guard.dl` | CI and dependency boundaries | Malformed config, weakened lint rules, cross-layer imports through aliases |
| `examples/cli-switches.dl` | Command-line switches | Single-letter names, long names in parsers, global switch reuse, a reserved switch owner, one meaning per letter |
| `examples/correctness.dl` | Code hygiene and shape | Lint suppressions, parameter and function-body limits, redundant unit returns, bare `JSON.parse`, production `.unwrap()`, zip archives |
| `examples/data-registry.dl` | Ownership registries | Command owners, file references, specifications and paired changes |
| `examples/dead-code.dl` | Reachability and unused code | Unused locals, unread writes, unreachable statements and private declarations across all six code extractors |
| `examples/docs.dl` | Prose and documentation quality | Emojis, marketing cliches, em-dashes, semicolons, `TODO` and `TBD` placeholders |
| `examples/hooks.dl` | Agent and CLI runtime guardrails | Bypass-resistant shell lexer (`shell_cmd`/`shell_arg`/`shell_io`/`shell_opaque`), force push, destructive `rm`, pipe-to-shell, opaque `eval`, Stop test-freshness (`session_edited`/`session_test_run`), protected guard edits, secret exfiltration, marker-gated wrapper VCS checks |
| `examples/performance.dl` | Hot paths and async latency | Sequential `await` in loops, regex compilation in loops, blocking I/O in loops and async functions, deep loop nesting, namespace star imports |
| `examples/rust-guards.dl` | Rust deep AST invariants | `module_decl`, `method_chain`, `struct_def`, `const_def`, visibility and ownership checks |
| `examples/security.dl` | Trust boundaries and secrets | `unsafe` boundaries, dynamic `eval`, process spawning, raw network egress, env reads, hardcoded secrets, JSX inner-HTML sinks |
| `examples/skills.dl` | Agent skills and guidance docs | Skill names and descriptions, broken links, stale paths and commands, duplicate guidance |
| `examples/testing.dl` | Test and oracle discipline | Ignored and focused tests, test sleeps, `networkidle` waits, oracle model independence, `golden_paths.json` registry integrity |
| `examples/toml-manifest.dl` | TOML and Cargo manifests | TOML parse errors, wildcard or git dependencies, workspace manifest hygiene |
| `examples/yaml-ci.dl` | YAML and GitHub Actions CI | Action pins, required test steps, error handling, container privileges and image tags |

## Language Guides

| Language / Domain | Guide | Extractor | Extensions | Key Capabilities |
|---|---|---|---|---|
| Rust | [docs/languages/rust.md](docs/languages/rust.md) | `rust-syn` | `.rs` | `call_arg`, `method_chain`, `method_chain_link`, `unsafe_site`, `glob_export`, `unit_return`, `macro_call`, `struct_def`, `const_def` |
| TypeScript & JavaScript | [docs/languages/typescript.md](docs/languages/typescript.md) | `ts-oxc` | `.ts`, `.tsx`, `.mts`, `.cts`, `.js`, `.jsx`, `.mjs`, `.cjs` | `call_arg`, relative import cycles, `await_in_loop`, `jsx_attr`, `global_object_member` |
| C | [docs/languages/c.md](docs/languages/c.md) | `c-ts` (+ `cpp-ts` for `.h`) | `.c`, `.h` | `#include` cycles, `NOLINT` and `#pragma` suppressions, `DISABLED_*` tests |
| C++ | [docs/languages/cpp.md](docs/languages/cpp.md) | `cpp-ts` | `.cpp`, `.cxx`, `.cc`, `.hpp`, `.hxx`, `.hh`, `.h` | C++20 `co_await` in loops, shared `.h` dual-tagging, GoogleTest/Catch2 tests |
| C# | [docs/languages/csharp.md](docs/languages/csharp.md) | `csharp-ts` | `.cs` | `async`/`await` in loops, xUnit/NUnit/MSTest skips, `#pragma` and `[SuppressMessage]` |
| Scala | [docs/languages/scala.md](docs/languages/scala.md) | `scala-ts` | `.scala`, `.sc` | ScalaTest/MUnit `test`/`ignore`, `@nowarn` suppressions, wildcard import checks |
| Markdown, Skills, Text & Data | [docs/languages/text-and-json.md](docs/languages/text-and-json.md) | `text-markdown`, `json-manifest`, `yaml-manifest`, `toml-manifest` | `.md`, `.mdx`, `.txt`, `.rst`, `.json`, `.yml`, `.yaml`, `.toml` | Structural `text_*` relations (frontmatter, links, fences, sections, paragraphs), `glob_match`, `data_value`, `data_parse_error`, `anchor_decl`, `repo_file` drift locks |

## Agent CLI Guides

**Upgrading to 1.1:** Each hook now requires `-p <laws-dir>`. Put its `.dl` files and optional `lawgiver.toml` beside the host integration and reinstall or update the hook. Hooks do not discover repository or home policy. Repository commands use repository policy by default and no longer accept `-U`.

| Agent CLI | Guide | Integration | Supported Events & Features |
|---|---|---|---|
| GitHub Copilot CLI | [docs/agents/copilot-cli.md](docs/agents/copilot-cli.md) | `lawgiver hook-install -a copilot` for one-shot JSON, or the SDK extension with `lawgiver-hook stream` | The JSON installer wires pre-tool, post-tool, session start, and stop. The SDK extension handles permission requests instead of stop. |
| Claude Code | [docs/agents/claude-code.md](docs/agents/claude-code.md) | `lawgiver hook-install -a claude` for one-shot commands, or a manual `lawgiver-hook request` relay | The installer wires pre-tool, post-tool, post-tool failure, permission request, session start, and stop. |
| OpenAI Codex CLI | [docs/agents/codex-cli.md](docs/agents/codex-cli.md) | `lawgiver hook-install -a codex` for one-shot commands, or a manual `lawgiver-hook request` relay | The guide shows how to review hooks and wire permission requests. |

## Agentic Skills and Sub-Agents

This repository ships a portable, lean router skill and specialized sub-agents for coding agents (Claude Code, GitHub Copilot CLI, and Codex CLI):

- **Skill router:** [`.claude/skills/lawgiver/SKILL.md`](.claude/skills/lawgiver/SKILL.md) routes to focused references for authoring `.dl` laws, harvesting existing repo lints/scripts/tests into Lawgiver, calibrating statistical precision/recall test suites (`*.test.toml`), wiring agent hooks, linting `SKILL.md`/`AGENTS.md` files, and rolling out shadow/baseline/CI gates. Copy `.claude/skills/lawgiver/` into any project's `.claude/skills/` or your user `~/.claude/skills/` / `~/.copilot/skills/` directory to use it across repositories.
- **Sub-agents:** [`.claude/agents/law-harvester.md`](.claude/agents/law-harvester.md) (read-only repo audit into ranked law candidates) and [`.claude/agents/law-calibrator.md`](.claude/agents/law-calibrator.md) (red-team bypass and statistical FP/FN calibration).
- **Repo guidance:** [`AGENTS.md`](AGENTS.md) and [`CLAUDE.md`](CLAUDE.md).

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/FACT-SCHEMA.md](docs/FACT-SCHEMA.md)
- [docs/LAW-EXAMPLES.md](docs/LAW-EXAMPLES.md)
- [docs/LAW-AUTHORING.md](docs/LAW-AUTHORING.md)
- [docs/AGENT-CONTRACT.md](docs/AGENT-CONTRACT.md)
- [docs/EXTENDING-LANGUAGES.md](docs/EXTENDING-LANGUAGES.md)

## License

MIT. See [LICENSE](LICENSE).
