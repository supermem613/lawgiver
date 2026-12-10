# Unit Tests and Statistical Precision/Recall Calibration (`*.test.toml`)

Every `.dl` file should ship with a sibling `<stem>.test.toml` suite verified by `lawgiver test <path>`.

## Step 1: Decide Unit Tests vs Statistical Corpus

Match test design to the rule's false-positive risk:

| Rule Profile | Strategy | Required Gates |
|--------------|----------|----------------|
| Exact structural AST, graph, JSON, or frontmatter invariant (zero ambiguity) | **Unit suite:** 1-3 clear TPs with `expect_lines`, 1-3 carve-out TNs (`expect = "pass"`), plus edge syntax | `expect_lines` on every positive case; default `min_precision = 1.0`, `min_recall = 1.0` |
| Heuristic, regex, prose, secret-scanning, broad code-smell, or shell-evasion law | **Statistical corpus + adversarial suite:** real repo samples + hard-negative FP traps + bypass variants | Explicit `min_precision` and `min_recall` calibrated to blast radius, plus field shadow calibration |

## Step 2: Structure `<stem>.test.toml` Correctly

Use suite-level defaults to cut boilerplate:

```toml
laws = ["security.dl"]      # optional; auto-loads sibling <stem>.dl by default
min_precision = 0.98
min_recall = 0.95

[[case]]
name = "flags eval and window.eval while ignoring evaluate()"
law = "security/no-dynamic-eval"
file = "src/calc.ts"
code = """
export function evaluate(s: string) { return s.length; }
export function run(s: string) {
  return evaluate(s) + eval(s) + window.eval(s);
}
"""
expect_lines = [3]

[[case]]
name = "allows eval inside test files"
law = "security/no-dynamic-eval"
file = "src/calc.test.ts"
code = "export const r = eval('1 + 1');\n"
expect = "pass"
```

Key test primitives:
- **Exact line scoring:** Prefer `expect_lines = [L1, L2]` over `expect = "fail"`. `lawgiver test` computes true positives (expected lines hit), false positives (unexpected lines flagged), and false negatives (expected lines missed) across the whole suite.
- **Multi-file and fixture cases:** Use `fixture = "fixtures/real_sample.rs"` or `[case.files]` / `[case.fixtures]` for real repository files and cross-file graph tests (`import` cycles, dead exports).
- **Hook cases:** Set `hook = { event = "PreToolUse", tool = "Bash", command = "..." }`, optional `markers = [".sd"]`, `cwd = "/repo/sub"`, `sessionEdited = [...]`, `sessionTestRun = true`, and assert `expect_decision`, `expect_contains`, and `expect_context_contains`.
- **Scaling cases:** Use `repeat = { text = "...\n", count = N }` when testing line-count thresholds without pasting hundreds of lines.

## Step 3: Build a High-Signal Statistical Corpus

When a law is heuristic or high-impact, avoid synthetic-only tautologies that restate the regex:

1. **Real positive set (TPs):** Pull actual historical violations from git history or the live repo, plus boundary encodings (multiline calls, spacing, quoting, case variations, evasion forms).
2. **Hard-negative set (FP traps):** Sample the trickiest benign code or prose from the target repo: lookalike identifiers (`evaluate` vs `eval`), comments, string literals, code fences, FFI/test carve-outs, and near-miss tokens.
3. **Sample sizing:** Zero false positives on 3 toy cases proves very little. For heuristic rules, include at least 15-30 diverse hard negatives (or real `fixture` files) so a single FP visibly moves measured precision below target.
4. **Thresholds by blast radius:**
   - Blocking `PreToolUse` hooks or CI `error` laws: target `min_precision >= 0.98` (ideally `1.0`) and `min_recall >= 0.90`.
   - Advisory `warning` laws: target `min_precision >= 0.90` and `min_recall >= 0.85`.
   - Security or safety-critical rules in `shadow` calibration: measure real FP rate across the live repo and `.lawgiver/shadow.jsonl` before tightening to `error`.

## Step 4: Calibrate Without Overfitting

1. Run `lawgiver test <suite>.test.toml` and inspect `precision`, `recall`, `fp`, and `fnCount`.
2. Fix FPs by replacing coarse regexes with structural facts (`shell_cmd`, `call`, `md_prose_line`, `fn_in_test`) rather than adding brittle single-case exclusion strings.
3. Run `lawgiver enforce -U -l <law-id> -z` across the real target repo and audit every emitted finding. Feed every real FP discovered in the field back into `<stem>.test.toml` as a permanent hard-negative regression case.
