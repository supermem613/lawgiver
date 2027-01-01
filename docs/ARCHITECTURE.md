# Lawgiver Architecture

Lawgiver has a reusable enforcement library, a standalone CLI, and optional resident executables for hooks and prose.

## Workspace Layout

| Crate | Responsibility |
|---|---|
| `lawgiver` | Shared enforcement pipeline, performance tracing, and repository-only Cargo integration test API |
| `lawgiver-core` | Canonical relation names, string interning, `Extractor` trait, Tarjan SCC import graph, and `FlatCache` with `repo.json` backlinks |
| `lawgiver-datalog` | Recursive-descent `.dl` parser, alpha-renamed semantic AST BLAKE3 hasher, and stratified semi-naive Datalog evaluator |
| `lawgiver-extract` | `ExtractorRegistry`, `rayon` parallel runner, native Rust (`syn`), TS/JS/JSX (`oxc_parser`), Tree-sitter (`C`, `C++`, `C#`, `Scala`), Markdown/text (`text_*`), JSON, YAML, TOML, hook JSON + bypass-resistant shell lexer (`shell.rs`), demand-gated git diff facts, and external process extractors |
| `lawgiver-laws` | `lawgiver.toml` loader, repository `.dl` loading, explicit hook-law directory loading, `@locked` protection, and three-level deduplication |
| `lawgiver-cli` | Single-letter argument parser, `-z`/`-Z` performance trace collector, JSON/SARIF/GitHub output, `*.test.toml` unit/precision runner, session state/shadow store (`session.rs`), onboarding and rollout commands (`init`, `approve`, `baseline`, `diff`, `hook-install`), and `doctor` conflict checks (`W110`) |
| `lawgiver-hook` | Resident hook worker and local relay. It uses the CLI hook evaluator. The CLI does not depend on the worker or its transport. |
| `lawgiver-mcp` | Stdio server that checks inline Markdown with the linked extractor and Datalog engine. |
| `lawgiver-policy-watch` | Directory listener and per-file policy cache shared by the resident workers. |

## Execution Pipeline

`lawgiver enforce` runs in four stages:

1. **Load laws (`load_laws`).** The default scan loads repository laws from `.lawgiver/laws/*.dl` and repository `lawgiver.toml`, not home policy.
2. **Extract facts and build graph (`extract_and_graph`).** Walks target paths, matches files to extractors needed by active laws, checks the flat BLAKE3 cache, parses cache misses in parallel with `rayon`, merges `FileFacts` into one `FactDatabase`, computes `import_cycle` and `scc` relations with Tarjan strongly connected components, and extracts `git_changed_file`/`git_changed_line` only when demanded by an active law.
3. **Evaluate laws (`evaluate_laws`).** Evaluates each active `LawProgram` in parallel against the read-only `FactDatabase`. Each worker thread uses a `LocalInterner` overlay so ground string constants do not mutate shared state.
4. **Deduplicate findings (`dedup_findings`).** Applies exact-severity v2 baseline budgets per law before display dedup. It then collapses duplicate `(file, line, column, symbol)` findings from the same law or with identical messages while keeping the highest severity, sorts results by file, line, column, severity, and law ID, and exits with code `0` (clean or shadow/warning-only), `1` (error findings), or `2` (invalid arguments or runtime error).

With `enforce -p <law.dl> <file>`, only the named law files and one target are read. This path uses built-in extraction and does not use config, Git, the scan cache, or workspace-wide relations from other files.

## Hook Evaluation

The CLI and worker both use one explicit laws directory. They load its direct `.dl` files and optional `lawgiver.toml`, with no implicit repository or home policy. The one-shot CLI reads the policy files on each invocation. The `lawgiver hook -S` compatibility stream checks file metadata between events. The resident worker uses a listener and loads changed files on demand instead. Copilot owns its worker on stdin and stdout. Claude and Codex can send requests through a same-user local endpoint. See the [hook contract](AGENT-CONTRACT.md#scenario-3-gate-agent-cli-tool-calls-with-hook).

Hooks do not open the scan cache. Clean stateless tool events do not write state or logs. An event that denies several laws saves those denial counters in one transaction. Lifecycle state, approval use, shadow findings, and enabled audit logging can still write independently.

## Resident Prose Checks

The [prose MCP](agents/mcp.md) watches one explicit directory with the same loader as the resident hook. A check extracts only the inline draft. The process does not walk the repository, write drafts, use the disk cache, or start the CLI.

## Scan Cache and Backlink Cleanup

`~/.lawgiver/` holds data, not policy. Besides the fact cache, it holds cached release binaries for the wrapper, hook session state and shadow findings, user-wide approvals, and the default hook audit log when enabled. User-wide approvals let locked hook laws require approval from outside the checkout. The repository loader does not treat the user state directory as a repository policy directory, even when invoked from home.

Lawgiver stores cached facts outside repositories at `~/.lawgiver/cache/<repo_hash>/` by default. This keeps `git status` and `sd status` clean and works on read-only checkouts.

Each repository bucket contains:

- `repo.json`: Backlink metadata recording `schemaVersion`, `repoRoot`, `repoHash`, and `lastAccessedUnix`.
- `<shard>/<entry_hash>.bin`: Sharded `postcard`-serialized `FileFacts` keyed by BLAKE3 of `(cache_schema_version, content_hash, extractor_id, extractor_version, rel_path)`.

Changing file contents or bumping an extractor version changes the key and invalidates stale entries. Repositories that need an in-repo or CI-local cache can set `cache_dir` in `lawgiver.toml` or pass `-d <dir>`.

The same bucket can hold a packed workspace snapshot and a separate findings entry. An unchanged findings hit still checks the included paths but normally does not rewrite these payloads. A changed file or demanded Git facts can cause a full packed snapshot rewrite even when most file facts are reused. Use `lawgiver enforce -N` to bypass scan cache reads and writes for one run, or `-z` to see which cache phases ran.

## On-Disk Artifact Schema Versioning

The following artifacts have versioned formats. Lawgiver validates the version before using them:

- `.dl` laws: `@schema 1` at file top or inside a `@law` block (omitted defaults to `1`).
- `*.test.toml` suites: `schema_version = 1` at top level (omitted defaults to `1`).
- `lawgiver.toml` configs: `schema_version = 1` at top level (omitted defaults to `1`).
- `.lawgiver/baseline.json`: `"version": 2`, the only accepted baseline format. Baseline entries include exact severity and are validated before both read and overwrite. Shadow findings never enter baselines.
- `.lawgiver/approvals.json`: `"schemaVersion": 1` envelope (`{ "schemaVersion": 1, "approvals": [...] }`, matching Lawgiver's camelCase JSON wire convention with `"schema_version"` as a read alias); legacy bare JSON arrays and omitted-version envelopes are accepted on read and upgraded on write.
- `~/.lawgiver/state/<worktree-hash>/sessions/<session-hash>.json`, one file per session, and the read-only `session-state.json` of versions before 1.2.2: `"schemaVersion": 1` (omitted defaults to `1`, `"schema_version"` read alias); incompatible versions fail closed during hook evaluation and are never overwritten. Writers lock the full update and replace the file atomically.
- `~/.lawgiver/state/<worktree-hash>/shadow.jsonl`: `"schemaVersion": 1` on each appended JSONL record (omitted defaults to `1`, `"schema_version"` read alias); incompatible records are rejected before append and flagged by `lawgiver doctor`.
- Cache `repo.json` backlinks: `"schemaVersion": 1` (omitted defaults to `1`, `"schema_version"` read alias); buckets with unsupported versions are preserved untouched on reopen, `clear`, and `lawgiver clean`.

Run `lawgiver schema` or `lawgiver schema -s` to inspect the live `artifactVersions` object, and run `lawgiver doctor` to validate persisted `.lawgiver/` artifacts on disk.

Run `lawgiver clean` to reclaim space:

- Buckets whose `repo.json` backlink points to a deleted directory are removed.
- Individual `.bin` files older than the `-a <days>` threshold (default `30` days) are removed.
- Pass `-n` for a dry run without deleting files, or `-A` to wipe all buckets.

## Performance Tracing

Every command records wall-clock `timingMs`. Pass `-z` to include a `perf` object with phase durations, cache hit and miss counts, total facts, relation counts, and the five slowest laws. Pass `-Z` to include timings for every evaluated law.
