# Golden Registry

Gort-style repositories may keep a root `golden_paths.json`:

```json
{
  "paths": [],
  "guard_paths": []
}
```

`paths` records golden or generated paths that need coverage. `guard_paths` records native guard entry points that cover those paths. The registry is routing metadata.

The JSON must parse, registered files must exist, and the registry must self-register guard files that depend on it. Native Lawgiver JSON extractors and `.dl` laws enforce these rules. The registry never bypasses a native guard or weakens a finding.

Use the registry alongside, not instead of, sibling `*.test.toml` cases and exact native law tests. For heuristic registries, require hard-negative cases and review shadow data before any manual promotion.
