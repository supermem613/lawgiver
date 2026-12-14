# Unit Tests and Statistical Corpus Calibration

Place unit and corpus tests in `<stem>.test.toml` beside `<stem>.dl` unless the suite intentionally lists workspace law paths.

## Matrix v5 Test Selection

Use exact single-letter public flags:

```powershell
lawgiver test -n 3 suite.test.toml
lawgiver test -n 3 -m suite.test.toml
lawgiver test -l security/no-secret-prefix suite.test.toml
```

- `-n <index>` selects exactly one case by one-based index.
- `-n <index> -m` runs one exact case and mutates violation heads for proof.
- `-l <law-id>` filters to exactly one law.
- `reproArgs` records the exact CLI argument vector that reproduces a mismatch.

Exit and status rules:

- `0`: every selected suite passes.
- `1`: assertion or precision/recall mismatch.
- `2`: invalid flags, TOML setup error, I/O error, or no matching law filter.
- A law-filtered suite reports `notRun` rather than mismatch.

## TOML Ordering

Suite-level scalar fields come first:

```toml
laws = ["security.dl"]
law = "security/no-secret-prefix"
min_precision = 0.98
min_recall = 0.95

[[case]]
name = "real positive"
file = "src/config.ts"
fixture = "fixtures/config.ts"
expect_lines = [4, 19]

[[case]]
name = "hard negative"
file = "src/calc.test.ts"
code = "export function evaluate(s: string) { return s.length; }"
expect = "pass"
```

All scalar `[[case]]` fields must precede sub-tables such as `[case.files]`, `[case.fixtures]`, or `[case.hook]`. Do not put a sub-table before later scalar case fields.

Supported assertions include `expect`, `expect_lines`, `expect_count`, `expect_decision`, `expect_contains`, and `expect_context_contains`.

## Corpus Design

For exact structural laws, use 1 to 3 positive cases with exact `expect_lines`, negative carve-outs, and boundary syntax.

For heuristic, secret, prose, shell, or security laws:

- Include real positive samples and realistic evasion variants.
- Include at least 15 diverse hard-negative fixture files or virtual files.
- Make hard negatives look close to positives, such as comments, identifiers, test files, benign URLs, or escaped shell text.
- Keep hard negatives independent, visible, and permanent.
- Target thresholds only after live calibration.

Run exact reproduction, inspect `tp`, `fp`, `fnCount`, `precision`, and `recall`, then add each field false positive as a hard-negative case.
