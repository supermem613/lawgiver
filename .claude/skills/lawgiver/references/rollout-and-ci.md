# Rollout and CI Gates

## Shadow

Tag uncertain laws `@severity shadow`. Hook findings append to `~/.lawgiver/state/<worktree-hash>/shadow.jsonl`; scan findings append to `.lawgiver/shadow-scan.jsonl`. Shadow reports show observations and do not fail `enforce` or block hooks.

Run real repositories and agent sessions, review false positives, and add every false positive to the sibling corpus. Promotion is a manual decision. Shadow mode never auto-promotes a law.

## Baseline v2

Baseline v2 is the only supported baseline format:

```powershell
lawgiver baseline -o .lawgiver/baseline.json
lawgiver enforce -U -b .lawgiver/baseline.json
```

Baseline v2 keys exact findings and exact severity. Severity changes, not severity aliases, require a separate reviewed baseline decision. Commit the baseline file and suppress only debt represented by the exact v2 key.

## CI Gates

Use single-letter flags and machine-readable output:

```powershell
lawgiver test -n 1
lawgiver enforce -U -b .lawgiver/baseline.json -f sarif
lawgiver enforce -U -b .lawgiver/baseline.json -f github
lawgiver diff -r origin/main
lawgiver enforce -U -z
```

CI gates should:

- Run corpus tests and reject assertion or metric mismatch.
- Reject invalid law syntax or setup with status `2`.
- Enforce baseline v2 without weakening exact severity.
- Use repeatable `-l <law-id>` flags for scoped npm/CI scripts (`lawgiver enforce -U -l <id1> -l <id2> -z`); `enforce` does not support a `-L <file>` flag.
- Run `lawgiver diff -r origin/main` to reject law deletion, disablement, severity weakening, or policy relaxation.
- Profile recursive, graph, or regex-heavy laws with `-z` or `-Z` and inspect `slowestLaws`.
