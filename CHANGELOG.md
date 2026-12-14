# Changelog

## 0.3.0

Breaking:

- Baseline v2 is the only supported baseline format. Baseline keys include exact severity.

Added:

- Matrix v5 single-letter CLI flags.
- Exact test case selection with `-n`, mutation selection with `-m`, and `reproArgs` mismatch reproduction.
- Shadow reports and `.lawgiver/shadow.jsonl` capture without automatic promotion.
- Gort-style root `golden_paths.json` routing with native guards authoritative.
- Release dispatch requires `approved_sha`, `tag`, and `expected_checksums`; publication checks immutable SHA and exact checksums.
