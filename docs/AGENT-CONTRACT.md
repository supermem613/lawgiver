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

Run `lawgiver enforce` to scan files against laws in `~/.lawgiver/laws/` and `<repo>/.lawgiver/laws/` and read findings from `stdout`:

```powershell
lawgiver enforce
lawgiver -C C:\repos\my-app enforce -l security/no-unsafe-code
lawgiver enforce -U -q                         # CI: skip ~/.lawgiver/laws, omit info findings
lawgiver enforce -U -b .lawgiver/baseline.json # CI: suppress pre-existing findings by (law, file, symbol, count)
lawgiver enforce -U -f sarif                   # CI: emit OASIS SARIF 2.1.0
lawgiver enforce -U -f github                  # CI: emit GitHub Actions ::error/::warning annotations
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

## Scenario 3: Gate agent CLI tool calls with `hook`

Place hook `.dl` laws (such as `examples/hooks.dl`) in `~/.lawgiver/laws/` or `<repo>/.lawgiver/laws/`, then connect `lawgiver hook` to your agent CLI:

1. **Copilot CLI one-shot (`lawgiver hook`)**: Wire `lawgiver hook` into `~/.copilot/hooks/lawgiver.json` or `.github/hooks/lawgiver.json` under `preToolUse`. It reads hook JSON from `stdin` (supporting `tool_input`, `toolInput`, `toolArgs` as an object or JSON string, batched `toolCalls` arrays, and `PermissionRequest` payloads) or from `-i <file>`.
2. **Copilot CLI persistent NDJSON stream (`lawgiver hook -S`)**: Run `lawgiver hook -S` from a long-lived host adapter such as `integrations/copilot-extension/extension.mjs` (using `copilot-lawgiver-bridge.mjs`). It loads `.dl` laws once, reuses one `ancestor_has` and regex cache across lines, evaluates one JSON event per stdin line, writes one JSON decision line to stdout, and exits `0` on stdin EOF. The bundled Copilot extension auto-closes the child after 30 seconds of inactivity so edited laws and new workspace markers reload on the next burst.
3. **Claude Code and OpenAI Codex CLI (`lawgiver hook -f claude` / `-f codex`)**: Wire `lawgiver hook -f claude` into `~/.claude/settings.json` or `lawgiver hook -f codex` into `~/.codex/hooks.json` or `config.toml`. Both formats emit `hookSpecificOutput` JSON with exit `0` on denials (`PreToolUse` and `PermissionRequest`) and `{}` on allow so normal operator confirmation prompts are never bypassed.

In default `-f copilot` host mode, `lawgiver hook` exits `0` and writes the exact decision JSON Copilot CLI expects:

- Single `PreToolUse` allow: `{"permissionDecision":"allow"}` (or with `additionalContext` for `@decision warn`).
- Single `PreToolUse` ask: `{"permissionDecision":"ask","permissionDecisionReason":"...","additionalContext":"..."}` when a law sets `@decision ask`.
- Single `PreToolUse` deny: `{"permissionDecision":"deny","permissionDecisionReason":"...","additionalContext":"..."}` (`additionalContext` carries `@context` or falls back to `@fix`). Repeating the same denied `(session_id, law_id)` three or more times appends repeat-denial guidance instructing the agent to stop retrying and consult the operator.
- Batched `toolCalls`: a JSON map of denied call IDs to reason strings (`{}` when every call passes).
- `PermissionRequest`: `{"kind":"no-result"}` on allow, or `{"kind":"reject","feedback":"..."}` on block.
- `Stop` (or `agentStop`): `{}` on allow, or `{"decision":"block","reason":"..."}` on block (same contract across Copilot, Claude Code, and Codex CLI).
- Hooks store `session-state.json` and `shadow.jsonl` under `~/.lawgiver/state/<worktree-hash>/`. The hash identifies the canonical workspace root, so directory junctions and symbolic links share state. State must stay outside checkouts. A non-checkout user home can use its own global state directory, but cannot redirect state into a checkout. Workspace discovery stops at the user home unless that home has a checkout or project config marker. For `.sd` workspaces, the checkout marker is `.sd/meta.json`, not the global `~/.sd` directory. Checked-in laws and configuration stay in place. Hooks do not read, change, or delete legacy checkout logs.
- Lifecycle tracking: `SessionStart` resets only the current session. `PostToolUse` records edited file paths (`session_edited`) and shell command outcomes (`session_test_run`). `PostToolUseFailure` records failed runs. `@severity shadow` laws log matches and never block.

```powershell
'{"toolName":"powershell","toolArgs":{"command":"git push --force origin main"}}' | lawgiver hook
# {"permissionDecision":"deny","permissionDecisionReason":"[hooks/no-force-push] Force push commands are blocked by hook policy. Fix: Push without --force or -f, or confirm with the operator first.","additionalContext":"Push without --force or -f, or confirm with the operator first."}
```

Pass `-f json` in tests or wrapper scripts to receive `ok`, `data.decision` (`allow`, `ask`, `warn`, or `block`), and `data.findings` with exit code `2` on block. Laws marked `@locked true` in `~/.lawgiver/laws/` cannot be weakened or disabled by a repository. See the dedicated host guides in [docs/agents/copilot-cli.md](agents/copilot-cli.md), [docs/agents/claude-code.md](agents/claude-code.md), and [docs/agents/codex-cli.md](agents/codex-cli.md).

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
lawgiver enforce -U -b .lawgiver/baseline.json
```

Baseline keys use exact severity. A severity change requires a reviewed baseline decision. `@severity shadow` records observations and emits reports but never promotes automatically.

`process_spawn` is static evidence from source or hook parsing. It does not prove runtime execution or an expanded shell result.

## Scenario 7: Inspect active laws, conflicts, and cache

```powershell
lawgiver laws           # Active personal and repo laws, lock status, AST hashes, and dedup events
lawgiver doctor -X      # Verify extractors, guidance-vs-hook conflicts (W110), laws, config, and cache
lawgiver update -n      # Preview self-update mode (local checkout pull+install vs GitHub Release)
lawgiver cache          # Inspect repo cache buckets and backlink status under ~/.lawgiver/cache
lawgiver clean -n       # Preview deleted-repo buckets and entries older than 30 days
lawgiver clean -a 14    # Delete orphaned buckets and entries older than 14 days
lawgiver clean -A       # Wipe all cache buckets
```
