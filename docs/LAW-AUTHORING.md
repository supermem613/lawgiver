# Law Authoring

Lawgiver laws are written in Datalog inside `.dl` files. One file can contain one law or a full set of related laws.

## Law Directives

Each law starts with `@law <id>` followed by optional metadata directives and one or more Horn clauses:

```prolog
@law repo/no-direct-process-command
@severity error
@message "Direct std::process::Command calls outside the process runner are prohibited."
@fix "Route external commands through the canonical process helper."
@lang rust

violation(File, Line, Col, Callee) :-
    call(File, Line, Col, Callee, false),
    contains(Callee, "Command::new"),
    !contains(File, "process_runner").
```

Supported directives:

- `@schema <N>`: Optional positive integer law schema version (current: `1`). Place at the top of a `.dl` file to apply to all `@law` blocks in that file, or inside a `@law` block to override the file default. Omitted `@schema` defaults to `1`. Unsupported versions (`0` or greater than the supported maximum) fail parsing.
- `@law <id>`: Required unique identifier (convention: `<namespace>/<kebab-name>`).
- `@severity error|warning|info|shadow`: Default is `error`. Only `error` findings cause non-zero exit codes in `enforce`. `shadow` runs in observe-only mode: `enforce` reports counts without failing, and `hook` logs matches to `~/.lawgiver/state/<worktree-hash>/shadow.jsonl` while allowing the call.
- `@decision deny|ask|warn|allow`: Optional hook decision override (default inferred from `@severity`: `error` -> `deny`, `warning` -> `warn`, `info`/`shadow` -> `allow`). Use `@decision ask` to route a risky action to an operator confirmation prompt instead of a hard block. Codex cannot prompt from `PreToolUse`, so `-f codex` denies there until the user grants `lawgiver approve`.
- `@message "<text>"`: Default diagnostic message when the `violation` head has four arguments.
- `@fix "<text>"`: Fix guidance attached to each finding.
- `@context "<text>"`: Optional extra guidance emitted as `additionalContext` when a `PreToolUse` hook denies or warns on a call. When omitted, `additionalContext` falls back to `@fix`. Does not affect the law's semantic AST hash.
- `@lang <tag>`: Set one language tag for the reported file. Omit it or use `@lang any` for no language restriction. The full CLI supports `rust`, `ts`, `c`, `cpp`, `csharp`, `scala`, `text`, `json`, `yaml`, `toml`, and `hook`. Shared `.h` headers match both `c` and `cpp`.
- `@file "<glob>" [nocase]`: Select the reported file by name or repository-relative path. Repeat the directive to allow any of the patterns.
- `@locked true|false`: Limits a hook law to global approvals. Repository policy cannot change any hook law, locked or unlocked.

### Select files without a regular expression

Use `lawgiver schema -r` to check the built-in tags and extensions for your build. An unsupported tag is a load error even in an empty repository. A supported tag with no matching files is valid. External extractors add their configured language tags. If a scan needs a tag available only from a repository command, review that command before you enable it with `-X`.

For Markdown only, use both directives. `text` also covers `.mdx`, `.txt`, and `.rst`. `md` is an extension, not a built-in language tag.

```prolog
@law docs/no-draft-marker
@severity warning
@lang text
@file "*.md" nocase
violation(File, Line, 1, "DRAFT") :-
    text_line(File, Line, "prose", Text),
    contains(Text, "DRAFT").
```

| Selector | Matches |
| --- | --- |
| `@file "Makefile"` | The entire basename at any depth, not `NotMakefile` or `makefile` |
| `@file "./Makefile"` | Only the root `Makefile` |
| `@file "tools/makefile.inc"` | Only that path from the repository root |
| `@file "docs/*.md"` | Direct children of `docs` with a lowercase `.md` extension |
| `@file "docs/**/*.md" nocase` | Markdown at any depth under `docs`, including `docs/Guide.MD` |

Write `/` between path components. Without `/`, the glob matches the whole basename. With `/`, it matches the whole relative path. Matching is case-sensitive unless you add `nocase`, which ignores ASCII case in the entire pattern. `*` stays within one component. Use `**/` for zero or more directories. Character classes, `?`, and alternatives such as `*.{md,mdx}` are also supported.

Use `repo_file` for name checks that do not require an extractor:

```prolog
@law repo/review-makefiles
@severity info
@file "Makefile"
@file "makefile.inc"
violation(File, 1, 1, File) :- repo_file(File).
```

`@file` does not enable an extractor or override scan exclusions. To inspect file contents, use a relation from an extractor that handles the file. If you set `@lang` and `@file`, both must match the first argument of `violation`. Other files can still supply evidence for joins and negation. Keep conditions on those files in the clause body. Use `glob_match` there for dynamic patterns.

### Measure a scope change

Lawgiver can use a path check in a rule body before it reads file contents. Replacing that check with `@file` might not save a read. Another law or a cross-file dependency can also require the same input.

1. Start with two copies of the same revision, A and B. Use the same binary, sources, and configuration. Change the law only in B.
2. If laws use Git facts, match the changed paths and statuses in both copies. The law edit itself changes a path. For example, add the same `//` comment to the affected `.dl` files in both copies so Git reports them as modified in both. If laws inspect changed lines, also check that the lines they depend on match.
3. Run these commands from the root of A. Repeat from the root of B with `b` instead of `a` in the cache and report names. Start with empty cache directories. Keep caches and reports outside both copies. Use a new report name for each run.

   ```powershell
   lawgiver test .lawgiver
   lawgiver enforce -N -z > ..\a-uncached.json
   lawgiver enforce -z -d ..\cache-a > ..\a-first.json
   lawgiver enforce -z -d ..\cache-a > ..\a-repeat.json
   ```

   `-z` adds timings and counts to the JSON output. `-N` bypasses Lawgiver's cache for one run. `-d` selects a cache directory. An `enforce` exit code of 1 means the report contains error findings. If `enforce` exits with code 2, exclude the run from the comparison even if it produced findings.

4. Check `perf.phases` on each repeat. A `findings_cache` entry whose `detail` starts with `hit` means Lawgiver reused the results and skipped `evaluate_laws`. Zero `cacheMisses` alone does not prove this. Lawgiver does not save findings if an input changed in the second the scan started or the previous second. After recent edits, rerun the last command without further edits and check the phase again.
5. Make the same one-file edit in both copies and run the last command again with each copy's cache. Restore the file and run the command again before the next trial.
6. Compare the complete `data.findings` arrays for each pair, not just the counts. Test a violation, a similar file that must not match, and any required evidence from another file. Two empty scans alone do not establish equal coverage.
7. Repeat the comparison, alternating which copy runs first. Compare findings cache hits with hits. For runs that evaluated the laws, separate file cache hits from misses. For each pair, subtract A's `perf.totalMs` from B's. Check the median difference separately for uncached scans, unchanged repeats, and scans after the edit. A negative difference means B was faster. If the direction changes with run order or between batches, report the result as inconclusive.

On uncached scans, compare `perf.counts.filesScanned` and `perf.counts.totalFacts`. These counts describe the inputs, not the time saved. A findings cache hit reports the saved counts.

To isolate one law, append `-l <law-id>` to each `enforce` command. Repeat without `-l` to measure the effect on the full pack. For individual law timings, replace `-z` with `-Z`. This bypasses the findings cache, so do not use it to time normal repeats.

## Law Unit Tests and Precision Suites (`lawgiver test`)

`.dl` files stay pure policy with zero test-parsing overhead during `enforce` or `hook`. Optional unit tests and corpus benchmarks live in `*.test.toml` files under `.lawgiver/tests/` (or alongside `.dl` files) and run against the real built-in extractors and Datalog engine via `lawgiver test`.

Plain unit tests need no precision fields, no `laws` path when a sibling `<stem>.dl` or workspace law exists, and no `file` when the law sets a single `@lang` tag (`@lang rust` defaults to `src/case.rs`, `@lang ts` to `src/case.ts`, `@lang text` to `docs/case.md`, `@lang json` to `data/case.json`, and external extractors use their first declared extension). When `min_precision` and `min_recall` are omitted, every case must pass while `lawgiver test` still reports `tp`, `fp`, `fnCount`, `precision`, and `recall`:

```toml
law = "perf/no-await-in-loop"

[[case]]
code = """
export async function run(xs: string[]) {
  for (const x of xs) {
    await fetch(x);
  }
}
"""
expect_lines = [3]

[[case]]
code = "export async function run(xs: string[]) { await Promise.all(xs.map(fetch)); }"
expect = "pass"
```

Top-level suite fields (all optional except `[[case]]`):

- `schema_version = 1`: optional positive integer test suite schema version (default `1`). Unsupported versions fail validation.
- `laws = ["..."]`: relative `.dl` file or directory paths. Omit to load workspace laws or auto-discover sibling `<stem>.dl` or `../laws/<stem>.dl`.
- `law = "..."`: default law ID inherited by cases that omit `law`.
- `file = "..."`: default virtual file path inherited by cases that omit `file` (useful for multi-case suites testing one target path, or laws using `@lang any`).
- `min_precision` / `min_recall` (`0.0..=1.0`): enable suite-level corpus gating instead of failing on individual metric mismatches. When a threshold fails, `failures` reports both the suite threshold failure and each offending case.

Supported `[[case]]` input shapes:

- `code` (with optional `file`): single virtual source file with inline code. Laws using `@lang any` require `file` on the case or suite.
- `repeat = { prefix?, text, count, suffix? }` (with optional `file`): generated repeated lines for threshold laws (capped at 1 MiB).
- `fixture = "rel/path"` (with optional `file` virtual path): external fixture file on disk relative to the `.test.toml` file.
- `files = { ... }` / `[case.files]` or `[case.fixtures]`: multi-file virtual workspace for cross-file import-cycle, dead-code, or manifest laws. Place all scalar `[[case]]` fields before `[case.files]` or `[case.fixtures]` sub-table headers.
- `hook = '''{...}'''` (with optional `markers = [".vcs-wrapper/meta.json"]`): hook event JSON payload evaluated with an isolated temporary marker directory for `ancestor_has(...)`.

Supported `[[case]]` assertions (declare at least one of the first five):

- `expect = "fail" | "pass"`: checks for at least one violation or zero violations.
- `expect_lines = [3, 7]`: checks the set of 1-based line numbers across all files.
- `expect_sites = [{ file = "src/api.rs", line = 3, column = 5, symbol = "handler" }]`: checks every finding against all four fields. Order does not matter. Duplicate occurrences count separately. Use `[]` for no findings. When present, sites determine TP, FP, and FN counts. Line and count assertions still apply.
- `expect_count = 2`: checks exact violation count.
- `expect_decision = "deny" | "allow"`: verifies hook blocking behavior (`deny` for `error`-severity violations, `allow` otherwise).
- `expect_contains = "substr"`: requires at least one violation message or symbol to contain `"substr"`.
- `expect_context_contains = "substr"`: verifies the rendered hook `additionalContext` (`@context` or fallback `@fix`) contains `"substr"`.

Add `min_precision` or `min_recall` at the top of a `.test.toml` file when calibrating a labeled corpus benchmark. Lawgiver aggregates `tp`, `fp`, `fnCount`, `precision`, and `recall` across all cases in the suite and passes if both metrics meet their configured thresholds:

```toml
laws = ["../laws/security.dl"]
law = "security/no-hardcoded-secret-prefix"
min_precision = 0.95
min_recall = 0.90

[[case]]
name = "real credential fixtures"
file = "src/config.ts"
fixture = "fixtures/credentials.ts"
expect_lines = [4, 19]

[[case]]
name = "clean config corpus"
file = "src/safe.ts"
fixture = "fixtures/safe_config.ts"
expect = "pass"
```

Run `lawgiver test` against workspace suites or explicit paths:

```powershell
lawgiver test
lawgiver test examples
lawgiver test -l perf/no-await-in-loop examples/performance.test.toml
```

Browse [Law Examples](LAW-EXAMPLES.md) by category or open the [starter laws and test suites](../examples/).

## Violation Head Shapes

The engine collects findings from the `violation` predicate:

- `violation(File, Line, Col, Symbol)`: Uses the law's `@message`.
- `violation(File, Line, Col, Symbol, CustomMessage)`: Overrides `@message` per match.

## Supported Datalog Features

- **Stratified negation**: `!predicate(...)` (or `not predicate(...)`) and negated string predicates (`!contains(...)`, `!matches(...)`, `!glob_match(...)`). Negative recursion cycles fail during stratification before evaluation.
- **Recursive clauses**: Transitive reachability over `call_edge` or `import` converges via semi-naive delta tracking.
- **Comparisons**: `=`, `==`, `!=`, `<`, `<=`, `>`, `>=` on integers, strings, and booleans.
- **Built-in predicates**: `contains(S, Sub)`, `contains_ci(S, Sub)`, `starts_with(S, Prefix)`, `ends_with(S, Suffix)`, `matches(S, Regex)`, `glob_match(Path, Pattern)` (supports `*`, `**`, `?`, `{a,b}`, and leading `!` negation on `/`-normalized paths), `concat(Part1, Part2, ..., Out)` (joins 2 or more bound string/scalar parts and binds `Out` or verifies equality when `Out` is already bound; disallowed inside recursive clauses to guarantee termination), `resolve_path(BaseFile, RelPath, Out)` (resolves `RelPath` relative to the parent directory of `BaseFile`, collapsing `.` and `..` segments into `/`-normalized repo-relative paths while preserving absolute prefixes and leading `../` segments that escape the repository root so they never alias an in-repo `repo_file`; disallowed inside recursive clauses), and `ancestor_has(Dir, RelMarker)` (walks `Dir` and its parent directories to test whether `RelMarker` exists, rejecting empty, absolute, or `..` markers and caching lookups across evaluations in stream mode).
- **Diff-scoped and stateful hook relations**: Join `git_changed_file(File, Status)` and `git_changed_line(File, Line)` to restrict checks to modified lines. `session_edited` and `session_test_run` summarize a session but do not establish event order.
- **Ordered hooks**: Join `session_event` to `session_event_path` or `session_event_command` on session and sequence. Sequence numbers order recorded observations, not all host requests or wall time. The CLI retains up to 1,024 recent observations per session only while a law requests ordered facts. Events without paths or commands need a matching `session_event` reference. Use a variable or wildcard for all event names. The same session and worktree retain history across process restarts. `SessionStart` resets history. Missing, older, or discarded observations cannot prove that an action occurred.
- **Test freshness**: The optional `hooks/require-tests-before-stop` example requires both `PreToolUse` and a successful `PostToolUse` for the same tool, command, and nonempty host call ID. A source edit after the start invalidates the run. Enable both hooks and `Stop` only on hosts that supply these fields. This policy does not run tests or apply to source scans.

## Layering, Locks, and Deduplication

No laws are active by default. Normal builds, tests, scans, and `lawgiver enforce` use repository laws from `.lawgiver/laws/*.dl` and repository `lawgiver.toml` or `.lawgiver/lawgiver.toml`.

Hook evaluation is separate: `lawgiver hook -p <laws-dir>` loads `.dl` files directly from the selected directory and reads its optional `lawgiver.toml`. The directory is not discovered implicitly. It does not merge repository laws or home laws.

Lawgiver deduplicates laws and findings at three levels:

1. **Law ID (Level 1)**: Within the selected repository or hook law directory, laws use directory-local precedence. A repository cannot replace or override the explicit hook directory.
2. **Semantic AST hash (Level 2)**: Every law is alpha-renamed into canonical variable order (`_v0`, `_v1`, ...) and hashed with BLAKE3. Distinct law IDs with identical Datalog logic collapse so the engine evaluates the query once.
3. **Finding site (Level 3)**: Duplicate findings at the same `(file, line, column, symbol)` site from the same law or with the same message collapse before output, keeping the highest severity.

Run `lawgiver laws` to inspect active laws, layers, lock status, semantic hashes, and deduplication events.

## Matrix v5 Test Contract

All public CLI switches are single-letter Matrix v5 switches. Use `-n` for exact case selection and `-m` for exact mutation selection. Use `-l` for exact law filtering.

```powershell
lawgiver test -n 3 examples/security.test.toml
lawgiver test -n 3 -m examples/security.test.toml
lawgiver test -l security/no-hardcoded-secret-prefix examples/security.test.toml
```

Mismatch output carries `reproArgs`, the exact argument vector needed to reproduce the mismatch. Assertion or metric mismatch returns exit `1`. Invalid setup, TOML or I/O failure, and law-filter failure return exit `2`. Filtered suites report `notRun`.

Heuristic laws use at least 15 diverse hard-negative fixtures or virtual files. Put suite scalars before sub-table headers. Do not place `[case.files]`, `[case.fixtures]`, or `[case.hook]` before the remaining scalar fields of a `[[case]]`.

## Baseline v2

Baseline v2 is the only supported format:

```powershell
lawgiver baseline -o .lawgiver/baseline.json
lawgiver enforce -b .lawgiver/baseline.json
```

Keys include exact severity. A severity change is a distinct policy decision and must be reviewed before baselining. Shadow findings are reported separately and never auto-promote.

## Static Process Spawn Facts

`process_spawn` facts describe static source or hook evidence. They do not prove a runtime process ran, arguments were expanded as parsed, shell expansion succeeded, or the process exited successfully.

Do not use `process_spawn` as an execution trace. Combine it with shell AST facts only where the static limitation is clear.

## Golden Registry

At repository root, `golden_paths.json` may contain `paths` and `guard_paths` arrays:

```json
{
  "paths": [],
  "guard_paths": []
}
```

Native JSON extractors and `.dl` laws remain authoritative. The registry routes golden coverage and does not weaken missing-file, parse, or self-registration guards.
