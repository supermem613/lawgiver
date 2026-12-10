# Lawgiver

Lawgiver is a single-binary Rust CLI that evaluates Datalog (`.dl`) laws against source code, documentation, JSON registries, and Copilot CLI hook payloads.

Lawgiver requires no database engine and no background daemon. It extracts facts in parallel across CPU cores, caches per-file facts as flat BLAKE3-addressed binary files in `~/.lawgiver/cache`, and evaluates laws with a stratified semi-naive Datalog engine.

## Quick Start

Lawgiver ships with no built-in laws enabled. It evaluates only the `.dl` files you place in `~/.lawgiver/laws/` (personal) and `<repo>/.lawgiver/laws/` (repository). Copyable starter laws live in `examples/`.

### 1. Build and install

Build and install `lawgiver.exe` onto your `PATH`, then verify extractors, laws, and cache access:

```powershell
.\build-install.cmd
lawgiver -V
lawgiver doctor
```

Run the workspace test suite with:

```powershell
.\test.cmd
```

### 2. Use with Copilot CLI hooks

Copy the starter hook laws into your personal `~/.lawgiver/laws/` directory:

```powershell
New-Item -ItemType Directory -Force $HOME\.lawgiver\laws | Out-Null
Copy-Item examples\hooks.dl $HOME\.lawgiver\laws\
```

Save this file to `~/.copilot/hooks/lawgiver.json` to guard every repository, or to `.github/hooks/lawgiver.json` for one repository:

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "lawgiver hook",
        "powershell": "lawgiver hook",
        "matcher": "bash|powershell|edit|create"
      }
    ]
  }
}
```

Test a blocked call and an allowed call in Copilot host mode (the default `-f copilot` output):

```powershell
'{"toolName":"powershell","toolArgs":{"command":"git push --force origin main"}}' | lawgiver hook
# {"permissionDecision":"deny","permissionDecisionReason":"[hooks/no-force-push] Force push commands are blocked by hook policy. Fix: Push without --force or -f, or confirm with the operator first.","additionalContext":"Push without --force or -f, or confirm with the operator first."}

'{"toolName":"powershell","toolArgs":{"command":"git status"}}' | lawgiver hook
# {"permissionDecision":"allow"}
```

For sub-millisecond warm latency and `PermissionRequest` support inside Copilot CLI without per-call process spawn overhead, install the thin Copilot CLI SDK extension from `integrations/copilot-extension/`:

```powershell
.\integrations\copilot-extension\install.cmd
```

The extension keeps `lawgiver hook -S` warm across tool bursts, auto-closes the child after 30 seconds of inactivity so edited `.dl` laws reload and binaries stay unlocked on Windows, forwards both `PreToolUse` and `PermissionRequest` events, and fails closed if the stream stops. All policy rules still live in your `.dl` laws under `~/.lawgiver/laws/` and `<repo>/.lawgiver/laws/`.

Pass `-f json` when a script wants full finding details and exit code `2` on block, or `-i <file>` to test a saved payload:

```powershell
'{"toolName":"powershell","toolArgs":{"command":"git push --force origin main"}}' | lawgiver hook -f json
lawgiver hook -i payload.json -f json
```

To enforce a personal hook law across all repositories that no repository config can disable, add a `.dl` file with `@locked true` under `~/.lawgiver/laws/`:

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

### 3. Enforce laws on a repository

Copy any starter `.dl` files from `examples/` into `<repo>/.lawgiver/laws/`, then run `lawgiver enforce`:

```powershell
New-Item -ItemType Directory -Force .lawgiver\laws | Out-Null
Copy-Item examples\correctness.dl, examples\docs.dl .lawgiver\laws\
lawgiver enforce
```

Common enforcement modes:

```powershell
# Target another repository
lawgiver -C C:\repos\my-app enforce

# Run one law against one directory
lawgiver enforce -l correctness/no-lint-suppression crates/lawgiver-core

# CI mode: skip personal laws (-U), hide info findings (-q), ratchet baseline (-b), or emit SARIF/GitHub annotations
lawgiver enforce -U -q
lawgiver enforce -U -b .lawgiver/baseline.json
lawgiver enforce -U -f sarif > results.sarif
lawgiver enforce -U -f github

# Safe rollout, scoped approvals, anti-weakening CI diff, and agent config sync
lawgiver baseline -o .lawgiver/baseline.json
lawgiver approve -l hooks/no-destructive-rm -c rm -t 900 -u 1
lawgiver diff -r origin/main
lawgiver sync -a all

# Run optional *.test.toml unit tests and precision/recall suites
lawgiver test examples

# Profile slow stages and laws (-z = top 5 slowest, -Z = all laws, -N = bypass cache)
lawgiver enforce -z
lawgiver enforce -Z -N

# Opt into repository-defined external extractors in lawgiver.toml
lawgiver enforce -X
```

Exit codes for `enforce`: `0` when clean, `1` when any `error`-severity law fires, `2` on invalid flags, bad syntax, or runtime error.

### 4. Configure a repository

Add `lawgiver.toml` at the repository root (or `.lawgiver/lawgiver.toml`):

```toml
exclude = ["target/**", "crates/lawgiver-cli/tests/**"]

[laws."core/max-file-lines"]
enabled = true
severity = "warning"
```

Add repository-specific Datalog laws under `.lawgiver/laws/*.dl`:

```prolog
@law repo/no-todo-macro
@severity error
@message "Remove todo!() before shipping."
@fix "Implement the branch or return an explicit error."
@lang rust

violation(File, Line, Col, Macro) :-
    rust_macro_call(File, Line, Col, Macro, false),
    Macro == "todo".
```

### 5. Inspect laws, flags, and cache

Every public switch uses one hyphen and one letter (long flags like `--law` fail with exit code `2`):

```powershell
lawgiver laws           # List active personal and repo laws, lock status, AST hashes, and dedup events
lawgiver test           # Run optional *.test.toml unit tests and precision/recall suites
lawgiver approve -L     # List, grant (-l/-c/-p/-t/-u), or revoke (-x) time-boxed hook approvals
lawgiver baseline -o f  # Snapshot current findings into a line-independent baseline file
lawgiver diff -r ref    # Fail CI (exit 1) if laws were removed, unlocked, or weakened vs a git ref
lawgiver sync -a all    # Generate or merge Copilot, Claude Code, and Codex CLI hook configs
lawgiver schema -s      # List every command in JSON
lawgiver schema -r      # List all 53 relations and the extractor capability matrix in JSON
lawgiver schema enforce # List every switch for enforce in JSON
lawgiver cache          # Show cached repo buckets and backlink status under ~/.lawgiver/cache
lawgiver clean -n       # Dry-run prune of deleted repos and cache entries older than 30 days
lawgiver clean -a 14    # Prune deleted repos and cache entries older than 14 days
lawgiver doctor         # Verify extractors, workspace laws, guidance/hook conflicts, config, and cache
```

## Example Law Files (`examples/`)

Every starter law in `examples/` ships as pure `.dl` policy paired with a sibling `*.test.toml` unit test suite (70 starter laws and 159 unit and false-positive cases across 9 suites verified by `lawgiver test examples`). See [docs/LAW-AUTHORING.md](docs/LAW-AUTHORING.md) for minimal unit tests and optional precision/recall suites:

| File | Pillar | Examples |
|---|---|---|
| `examples/architecture.dl` | Boundaries and ownership | Circular imports, shared-layer runtime built-ins, host globals, glob re-exports, single-owner writes and schemas |
| `examples/correctness.dl` | Code hygiene and shape | Lint suppressions, parameter and function-body limits, redundant unit returns, bare `JSON.parse`, production `.unwrap()` |
| `examples/dead-code.dl` | Reachability and unused code | Unused exported symbols, unused internal modules, unused private functions, unreachable call subgraphs |
| `examples/performance.dl` | Hot paths and async latency | Sequential `await` in loops, regex compilation in loops, blocking I/O in loops and async functions, deep loop nesting, namespace star imports |
| `examples/security.dl` | Trust boundaries and secrets | `unsafe` boundaries, dynamic `eval`, process spawning, raw network egress, env reads, hardcoded secrets, JSX inner-HTML sinks |
| `examples/testing.dl` | Test and oracle discipline | Ignored and focused tests, test sleeps, `networkidle` waits, oracle model independence, `golden_paths.json` registry integrity |
| `examples/hooks.dl` | Agent and CLI runtime guardrails | Bypass-resistant shell lexer (`shell_cmd`/`shell_arg`/`shell_io`/`shell_opaque`), force push, destructive `rm`, pipe-to-shell, opaque `eval`, Stop test-freshness (`session_edited`/`session_test_run`), protected guard edits, secret exfiltration, marker-gated wrapper VCS checks |
| `examples/skills.dl` | Agent skills and guidance docs | `SKILL.md` frontmatter, name/description budgets, broken relative links, absolute paths, unfilled templates, unsafe skill shell commands, `CLAUDE.md`/`AGENTS.md` size limits |
| `examples/docs.dl` | Prose and documentation quality | Emojis, marketing cliches, em-dashes, semicolons, `TODO` and `TBD` placeholders |

## Language Guides

| Language / Domain | Guide | Extractor | Extensions | Key Capabilities |
|---|---|---|---|---|
| Rust | [docs/languages/rust.md](docs/languages/rust.md) | `rust-syn` | `.rs` | Full 18/18 code relations plus `rust_unsafe`, `rust_glob_export`, `rust_unit_return`, `rust_macro_call`, `rust_struct_def`, `rust_const` |
| TypeScript & JavaScript | [docs/languages/typescript.md](docs/languages/typescript.md) | `ts-oxc` | `.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs` | 16/18 code relations, relative import cycles, `await_in_loop`, `ts_jsx_attr`, `ts_global_access` |
| C | [docs/languages/c.md](docs/languages/c.md) | `c-ts` (+ `cpp-ts` for `.h`) | `.c`, `.h` | 17/18 code relations, `#include` cycles, `NOLINT` and `#pragma` suppressions, `DISABLED_*` tests |
| C++ | [docs/languages/cpp.md](docs/languages/cpp.md) | `cpp-ts` | `.cpp`, `.cxx`, `.cc`, `.hpp`, `.hxx`, `.hh`, `.h` | Full 18/18 code relations, C++20 `co_await` in loops, shared `.h` dual-tagging, GoogleTest/Catch2 tests |
| C# | [docs/languages/csharp.md](docs/languages/csharp.md) | `csharp-ts` | `.cs` | Full 18/18 code relations, `async`/`await` in loops, xUnit/NUnit/MSTest skips, `#pragma` and `[SuppressMessage]` |
| Scala | [docs/languages/scala.md](docs/languages/scala.md) | `scala-ts` | `.scala`, `.sc` | 17/18 code relations, ScalaTest/MUnit `test`/`ignore`, `@nowarn` suppressions, wildcard import checks |
| Markdown, Skills, Text & JSON | [docs/languages/text-and-json.md](docs/languages/text-and-json.md) | `text-markdown`, `json-manifest` | `.md`, `.mdx`, `.txt`, `.rst`, `.json` | Structural `md_*` relations (frontmatter, links, fences, sections, paragraphs), `glob_match`, `text_line`, `json_value`, `repo_file` drift locks |

## Agent CLI Guides

| Agent CLI | Guide | Integration | Supported Events & Features |
|---|---|---|---|
| GitHub Copilot CLI | [docs/agents/copilot-cli.md](docs/agents/copilot-cli.md) | `lawgiver hook`, `lawgiver sync -a copilot`, or [`integrations/copilot-extension/`](integrations/copilot-extension/) (`lawgiver hook -S`) | `PreToolUse`, `PostToolUse`, `PermissionRequest`, `SessionStart`, `Stop`, `@decision ask/warn/deny`, `@severity shadow`, `shell_*`, `approve`, 0.21 ms warm latency |
| Claude Code | [docs/agents/claude-code.md](docs/agents/claude-code.md) | `lawgiver hook -f claude` (`lawgiver sync -a claude`) | `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PermissionRequest`, `SessionStart`, `Stop`, `hookSpecificOutput`, non-bypassing `{}` allow, `@decision`, `@severity shadow` |
| OpenAI Codex CLI | [docs/agents/codex-cli.md](docs/agents/codex-cli.md) | `lawgiver hook -f codex` (`lawgiver sync -a codex`) | `PreToolUse`, `PostToolUse`, `PermissionRequest`, `SessionStart`, `Stop`, `hookSpecificOutput`, `command_windows`, `@decision`, `@severity shadow`, shared `~/.lawgiver/laws/` |

## Agentic Skills and Sub-Agents

This repository ships a portable, lean router skill and specialized sub-agents for coding agents (Claude Code, GitHub Copilot CLI, and Codex CLI):

- **Skill router:** [`.claude/skills/lawgiver/SKILL.md`](.claude/skills/lawgiver/SKILL.md) routes to focused references for authoring `.dl` laws, harvesting existing repo lints/scripts/tests into Lawgiver, calibrating statistical precision/recall test suites (`*.test.toml`), wiring agent hooks, linting `SKILL.md`/`AGENTS.md` files, and rolling out shadow/baseline/CI gates. Copy `.claude/skills/lawgiver/` into any project's `.claude/skills/` or your user `~/.claude/skills/` / `~/.copilot/skills/` directory to use it across repositories.
- **Sub-agents:** [`.claude/agents/law-harvester.md`](.claude/agents/law-harvester.md) (read-only repo audit into ranked law candidates) and [`.claude/agents/law-calibrator.md`](.claude/agents/law-calibrator.md) (red-team bypass and statistical FP/FN calibration).
- **Repo guidance:** [`AGENTS.md`](AGENTS.md) and [`CLAUDE.md`](CLAUDE.md).

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- [docs/FACT-SCHEMA.md](docs/FACT-SCHEMA.md)
- [docs/LAW-AUTHORING.md](docs/LAW-AUTHORING.md)
- [docs/AGENT-CONTRACT.md](docs/AGENT-CONTRACT.md)
- [docs/EXTENDING-LANGUAGES.md](docs/EXTENDING-LANGUAGES.md)
