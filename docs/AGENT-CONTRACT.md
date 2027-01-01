# Agent Contract

Lawgiver uses single-letter flags, JSON output, and strict exit codes so coding agents and CI scripts can run it without scraping prose.

## Scenario 1: Discover flags before invoking a command

Agents should query `schema` instead of guessing long flags. Public flags use one hyphen and one character only. Long flags (`--law`, `--help`, `--json`) and multi-character short flags (`-law`, `-help`) fail before execution with exit code `2` and a JSON error pointing to `lawgiver schema <cmd>`.

```powershell
lawgiver schema -s        # Compact JSON list of all commands
lawgiver schema -r        # Relation catalog and extractor capability matrix
lawgiver schema enforce   # Exact switches and exit codes for enforce
lawgiver help enforce     # Human usage text on stderr (stdout stays empty)
```

Global switches accepted before or with commands:

| Flag | Effect |
|---|---|
| `-C <dir>` | Run against `<dir>` as the repository root |
| `-z` | Include phase timings, counts, and the five slowest laws in JSON output |
| `-Z` | Include timings for every evaluated law in JSON output |
| `-h` | Write usage text to `stderr` (stdout empty) and exit `0` |
| `-V` | Write `lawgiver v<version>` to `stdout` and exit `0` |

## Scenario 2: Enforce laws in local runs or CI

Run `lawgiver enforce` to scan files against repository laws in `<repo>/.lawgiver/laws/` and read findings from `stdout`:

```powershell
lawgiver enforce
lawgiver -C C:\repos\my-app enforce -l security/no-unsafe-code
lawgiver enforce -q                         # CI: omit info findings
lawgiver enforce -b .lawgiver/baseline.json # CI: suppress pre-existing findings by (law, file, symbol, count)
lawgiver enforce -f sarif                   # CI: emit OASIS SARIF 2.1.0
lawgiver enforce -f github                  # CI: emit GitHub Actions ::error/::warning annotations
lawgiver enforce -X                            # Opt into repository-defined external extractors
```

Every standard JSON response uses the same top-level fields (`ok`, `command`, `data`, `timingMs`):

```json
{
  "ok": true,
  "command": "enforce",
  "data": {
    "summary": { "filesScanned": 44, "lawsEvaluated": 7, "errors": 0, "warnings": 0 },
    "findings": []
  },
  "timingMs": 21
}
```

Branch on exit code without parsing prose:

- `0`: Zero `error`-severity findings.
- `1`: One or more `error`-severity findings (`data.findings` lists file, line, column, `law_id`, message, and `fix`).
- `2`: Invalid flags, config or `.dl` parse error, or I/O failure.

For an isolated single-file check, use:

```powershell
lawgiver enforce -p .\rule.dl .\target.md
```

Repeat `-p` for each exact `.dl` path. This mode reads only those law files and the target file. It uses built-in extraction and does not read config, repository or home policy, Git, or any other input file. It does not read or write a disk cache or write a shadow log. `-N` is not needed. `ancestor_has` and options that change the inputs or write to disk are not available in this mode. The exit codes stay the same.

## Scenario 3: Gate agent CLI tool calls with `hook`

Place hook `.dl` laws (such as `examples/hooks.dl`) in one explicit plain directory. That directory directly contains `.dl` files and may contain `lawgiver.toml`. Neither hook executable discovers it from the repository or home directory.

1. **Copilot CLI one-shot (`lawgiver hook -p <laws-dir>`)**: Wire the command with explicit `-p` into `~/.copilot/hooks/lawgiver.json` or `.github/hooks/lawgiver.json` under `preToolUse`. Global Copilot JSON defaults to `~/.copilot/hooks/lawgiver-laws`; repository Copilot JSON defaults to `.github/hooks/lawgiver-laws`.
2. **Copilot CLI persistent NDJSON stream (`lawgiver-hook stream -p <laws-dir>`)**: Use the optional worker with `integrations/copilot-extension/extension.mjs`. The extension resolves `laws/` beside its installed copy. The older `lawgiver hook -S` command still supports policy reload during a stream.
3. **Claude Code and OpenAI Codex CLI (`lawgiver hook -p <laws-dir> -f claude` / `-f codex`)**: Claude defaults to `.claude/hooks/lawgiver/laws`; Codex defaults to `.codex/hooks/lawgiver/laws`. Existing host hook-install flags remain.

In default `-f copilot` host mode, `lawgiver hook -p <laws-dir>` exits `0` and writes the exact decision JSON Copilot CLI expects:

- Single `PreToolUse` allow: `{"permissionDecision":"allow"}` (or with `additionalContext` for `@decision warn`).
- Single `PreToolUse` ask: `{"permissionDecision":"ask","permissionDecisionReason":"...","additionalContext":"..."}` when a law sets `@decision ask`.
- Single `PreToolUse` deny: `{"permissionDecision":"deny","permissionDecisionReason":"...","additionalContext":"..."}` (`additionalContext` carries `@context` or falls back to `@fix`). Repeating the same denied `(session_id, law_id)` three or more times appends repeat-denial guidance instructing the agent to stop retrying and consult the operator.
- Batched `toolCalls`: a JSON map of denied call IDs to reason strings (`{}` when every call passes).
- `PermissionRequest`: `{"kind":"no-result"}` on allow, or `{"kind":"reject","feedback":"..."}` on block.
- `Stop` (or `agentStop`): `{}` on allow, or `{"decision":"block","reason":"..."}` on block (same contract across Copilot, Claude Code, and Codex CLI).
- Hooks do not read or write the scan cache. Clean stateless tool events do not write state or logs. When an event denies several laws, the hook saves their denial counters together. `SessionStart` resets the session. Approvals are checked only on a deny or ask. Shadow and audit logs are written only for their configured events and findings.
- Hooks store one `sessions/<session-hash>.json` file per session and a shared `shadow.jsonl` under `~/.lawgiver/state/<worktree-hash>/`. A session without its own file continues from the `session-state.json` of versions before 1.2.2, which hooks never write. The hash identifies the canonical workspace root, so directory junctions and symbolic links share state. When the stream needs a workspace for state, Git facts, or approvals, it resolves the payload directory against `.git` or `.sd/meta.json`. It does not do this lookup for each event. State must stay outside checkouts. A non-checkout user home can use its own state directory, but cannot redirect state into a checkout. Hooks do not read, change, or delete legacy checkout logs.
- Laws can check a marker with `ancestor_has`. This checks existence, not file contents. The stream keeps results in memory for the life of the child process. Hook extraction can also inspect file-backed tool arguments. These are not scan cache reads.
- Lifecycle tracking: `SessionStart` resets only the current session. `PostToolUse` records edited file paths (`session_edited`) and shell command outcomes (`session_test_run`). `PostToolUseFailure` records failed runs. `@severity shadow` laws log matches and never block.

```powershell
'{"toolName":"powershell","toolArgs":{"command":"git push --force origin main"}}' | lawgiver hook -p "C:\absolute\path\laws"
# {"permissionDecision":"deny","permissionDecisionReason":"[hooks/no-force-push] Force push commands are blocked by hook policy. Fix: Push without --force or -f, or confirm with the operator first.","additionalContext":"Push without --force or -f, or confirm with the operator first."}
```

Pass `-f json` in tests or wrapper scripts to receive `ok`, `data.decision` (`allow`, `ask`, `warn`, or `block`), and `data.findings` with exit code `2` on block. Repository policy cannot change any hook law. A hook law marked `@locked true` uses only global approvals. See the dedicated host guides in [docs/agents/copilot-cli.md](agents/copilot-cli.md), [docs/agents/claude-code.md](agents/claude-code.md), and [docs/agents/codex-cli.md](agents/codex-cli.md).

### Optional resident worker for command hooks

Install `lawgiver-hook` from the separate worker archive in [GitHub Releases](https://github.com/supermem613/lawgiver/releases) (`v1.2.0` or later), or build it from this checkout. The standard installers still install only `lawgiver`. Installing the worker does not replace the CLI, register a hook, or start a background process.

```powershell
cargo install --path crates\lawgiver-hook --locked
lawgiver-hook -V
lawgiver-hook serve personal -p "C:\absolute\path\laws" -f claude
```

On Windows, `personal` is a local pipe name for your user account. On Unix, replace it with an absolute socket path in a directory that you own and that only you can access. Use a short path such as `/run/user/<uid>/lawgiver/hook.sock`. Create the directory with mode `0700` before starting the worker.

Start the worker with `-f codex` for Codex, and use a separate endpoint for each host. Codex cannot ask for confirmation in `PreToolUse`, so that format denies instead.

After the worker prints `ready`, set the Claude Code or Codex command hook to `lawgiver-hook request personal` (use the same socket path on Unix). The relay reads one event from stdin and returns the normal host response. It uses the invocation directory for relative paths and session state. If it cannot get a valid response, it exits `2` without retrying evaluation. Hosts treat this as a block for `PreToolUse`, not for events whose actions already ran. The launcher must be installed and on `PATH` before you configure it.

The worker watches the explicit directory. It applies detected additions, edits, and removals on the next event. Use Ctrl+C to stop the worker. Restart it if you change the policy directory or the watcher reports a failure. Windows removes the pipe when the worker exits. On Unix, Ctrl+C removes the socket. If a forced termination leaves a socket, confirm the worker stopped before you remove it. Do not register the relay and the one-shot Lawgiver command for the same hook event.

## Scenario 4: Roll out safely, approve exceptions, and guard CI

Use the rollout and CI commands to adopt laws incrementally without weakening protection:

```powershell
lawgiver init -p core -g -w                                 # Scaffold config, starter laws/tests, CI workflow, and wrapper
lawgiver baseline -o .lawgiver/baseline.json                # Capture line-independent finding counts
lawgiver approve -l hooks/no-destructive-rm -c rm -t 900 -u 1 # Grant one scoped 900-second approval
lawgiver approve -L                                         # List active approvals
lawgiver approve -x <id>                                    # Revoke an approval early
lawgiver diff -r origin/main                                # Fail (exit 1) if laws were weakened vs ref
lawgiver hook-install -a all                                # Generate or merge Copilot, Claude, and Codex hook configs
lawgiver hook-install -a claude -n                          # Dry-run hook-install preview
```

## Scenario 5: Profile a slow run

Default output omits timing breakdowns to keep `stdout` small. Add `-z` to see per-phase durations, cache hit/miss counts, fact counts, and `perf.slowestLaws`, or `-Z` to add `perf.allLaws`:

```powershell
lawgiver enforce -z
lawgiver enforce -Z -N    # Force full re-extraction without cache
```

## Scenario 6: Unit test and benchmark laws with `test`

Run optional `*.test.toml` suites under `.lawgiver/tests/` (or pass explicit files and directories) to verify exact lines, violation counts, hook decisions, and corpus precision/recall:

```powershell
lawgiver test                     # Run *.test.toml suites for active workspace laws
lawgiver test examples            # Run all sibling *.test.toml suites in examples/
lawgiver test -l perf/no-await-in-loop examples/performance.test.toml
```

Exit codes for `test`: `0` when all suites pass (including when no `*.test.toml` suites exist), `1` when any assertion or precision/recall threshold fails, `2` on invalid flags, bad syntax, or I/O error.

## Scenario 8: Reproduce exact test mismatches

Use Matrix v5 single-letter flags:

```powershell
lawgiver test -n 3 suite.test.toml
lawgiver test -n 3 -m suite.test.toml
lawgiver test -l security/no-secret-prefix suite.test.toml
```

`-n` selects one exact case. `-n <case> -m` mutates violation heads for exactly that case. `-l` filters one exact law. A mismatch returns exit `1` and includes `reproArgs` as the exact argument vector for reproduction. Invalid setup or law filtering returns exit `2`. Filtered cases report `notRun`.

Corpus suites should be preceded by suite scalar fields and place all scalar `[[case]]` fields before `[case.files]`, `[case.fixtures]`, or `[case.hook]` sub-tables. Include at least 15 diverse hard negatives for heuristic rules.

## Scenario 9: Use baseline v2 and shadow evidence

Baseline v2 is the only supported baseline format:

```powershell
lawgiver baseline -o .lawgiver/baseline.json
lawgiver enforce -b .lawgiver/baseline.json
```

Baseline keys use exact severity. A severity change requires a reviewed baseline decision. `@severity shadow` records observations and emits reports but never promotes automatically.

`process_spawn` is static evidence from source or hook parsing. It does not prove runtime execution or an expanded shell result.

## Scenario 7: Inspect active laws, conflicts, and cache

```powershell
lawgiver laws           # Active repository laws, lock status, AST hashes, and dedup events
lawgiver doctor -X      # Verify extractors, guidance-vs-hook conflicts (W110), laws, config, and cache
lawgiver update -n      # Preview self-update mode (local checkout pull+install vs GitHub Release)
lawgiver cache          # Inspect repo cache buckets and backlink status under ~/.lawgiver/cache
lawgiver clean -n       # Preview deleted-repo buckets and entries older than 30 days
lawgiver clean -a 14    # Delete orphaned buckets and entries older than 14 days
lawgiver clean -A       # Wipe all cache buckets
```
