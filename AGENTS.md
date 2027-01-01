# Lawgiver

Deterministic Datalog policy engine for codebases, documentation, agent skills, and AI coding-agent hooks (Copilot CLI, Claude Code, Codex CLI).

## Build and Verify

Run these commands from the repository root. Keep `--locked` so local checks
reject stale lockfiles instead of rewriting them. After changing workspace
versions, run `cargo update --workspace` and include `Cargo.lock` in the same commit.

```bash
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run --locked -p lawgiver-cli -- test examples
cargo run --locked -p lawgiver-cli -- enforce -z
cargo run --locked -p lawgiver-cli -- doctor
```

On Windows, rebuild and install the release `lawgiver.exe` onto `PATH` via `cargo install --path crates/lawgiver-cli --locked --bin lawgiver --force`.

## Repository Map

- `crates/lawgiver-core/` - Fact schema (`FactStore`), violation model, config, and error types.
- `crates/lawgiver/` - Shared scan engine and Rust integration test API.
- `crates/lawgiver-datalog/` - Stratified bottom-up Datalog parser, validator, and solver.
- `crates/lawgiver-extract/` - Neutral fact extractors (native Rust `syn`, TS/JS/JSX `oxc_parser`, Tree-sitter for C/C++/C#/Scala, Markdown, JSON, YAML, TOML, shell AST, git diff, and agent hook payloads).
- `crates/lawgiver-laws/` - Repository and explicit hook policy loaders, and `*.test.toml` runner with TP/FP/FN precision and recall scoring.
- `crates/lawgiver-cli/` - CLI commands and the shared hook evaluator. `lawgiver hook -S -p <laws-dir>` is the compatibility stream with policy reloads.
- `crates/lawgiver-hook/` - Optional resident hook executable, distributed separately from the CLI. It retains explicit hook policy in memory and owns the local relay transport.
- `crates/lawgiver-mcp/` - Optional stdio MCP server for inline Markdown checks.
- `crates/lawgiver-policy-watch/` - Shared on-demand loader and change listener for both resident executables.
- `.lawgiver/laws/` - Self-enforced repository laws (checked by `lawgiver enforce`).
- `examples/` - Ready-to-use `.dl` packs and sibling `*.test.toml` suites.
- `docs/` - Authoritative references (`LAW-AUTHORING.md`, `FACT-SCHEMA.md`, `AGENT-CONTRACT.md`, `ARCHITECTURE.md`, and `docs/agents/`).

## Authoring Laws, Hooks, and Statistical Tests

Use the repository skill at [.claude/skills/lawgiver/SKILL.md](.claude/skills/lawgiver/SKILL.md) when authoring `.dl` laws, harvesting existing repo lints/tests into Lawgiver, calibrating precision/recall suites, linting skills, or wiring Copilot/Claude/Codex hooks. Specialized sub-agents live in `.claude/agents/`.

## Guidelines

- Keep `crates/lawgiver-extract/` strictly neutral: emit structural facts only, with zero policy wordlists, zero regex dependencies, and zero imports of `lawgiver_laws` or `lawgiver_datalog` (enforced by `.lawgiver/laws/lawgiver.dl`).
- Keep documentation and prose free of emojis, em-dashes, and marketing cliches (enforced by `.lawgiver/laws/text.dl`).
- Query `lawgiver schema -s` and `lawgiver schema -r` for live CLI flags and fact relations rather than hardcoding stale tables.
