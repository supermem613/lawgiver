# Authoring Datalog Laws

Discover live fact relations and exact command switches before drafting rules:

```powershell
lawgiver schema -r
lawgiver schema enforce
```

## Matrix v5 CLI

Every public flag uses one hyphen and one ASCII letter, for example `-l`, `-n`, `-m`, `-U`, `-z`, `-b`, `-r`, and `-f`. Long flags and multi-character flags are invalid.

Use `lawgiver test -n <index>` for exact case selection, `lawgiver test -n <index> -m` for exact mutation proof, and `lawgiver test -l <law-id>` for law filtering.

Mismatch output must include `reproArgs`, the exact argument vector for reproducing it. A mismatch is exit `1`. Invalid setup or law-filter failure is exit `2`, and a filtered case is `notRun`.

## Directives

| Directive | Purpose |
|-----------|---------|
| `@law <namespace/name>` | Stable law ID |
| `@severity error\|warning\|info\|shadow` | Severity and enforcement behavior |
| `@decision deny\|ask\|warn\|allow` | Hook decision override |
| `@message "..."` | Default diagnostic |
| `@fix "..."` | Resolution guidance |
| `@context "..."` | Hook recovery guidance |
| `@lang <tag>` | Language or format scope |
| `@locked true` | Personal guard cannot be weakened |

## Static Process Facts

`process_spawn` facts report static source or payload evidence. They do not prove runtime execution, arguments after expansion, shell outcome, or process exit status.

Use hook shell facts and source call facts together only when the law can state that limitation explicitly. A dynamic binary, opaque shell pipe, or expanded argument may be absent or unresolved. Treat `process_spawn` as an evidence fact, not a runtime trace.

## Baselines

Baseline v2 is the only supported format. It records exact severity keying; changing severity is not the same key. Create and enforce with:

```powershell
lawgiver baseline -o .lawgiver/baseline.json
lawgiver enforce -U -b .lawgiver/baseline.json
```

Do not describe or support older baseline formats.

## Golden Registries

Root `golden_paths.json` may use Gort-style `paths` and `guard_paths` arrays. Keep native `.dl` laws and extractors authoritative. The registry is an orchestration aid and may not replace validation or enforcement.

Register files that native guards cannot or should not infer. When adding a golden registry entry, ensure the native law can prove or audit the file and add a regression case.

## Precision

- Prefer AST relations over raw text.
- Tag `@lang` whenever possible.
- Scope test and boundary exceptions in `.dl`.
- Put exact `expect_lines` in sibling tests.
- Heuristic laws require 15 or more diverse hard negatives.
- Shadow findings require manual review. There is no auto-promotion.
