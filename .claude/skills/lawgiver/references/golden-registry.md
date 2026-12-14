# Golden Registry Routing

For Gort-style repositories, the root `golden_paths.json` registry is a routing and integrity convention.

```json
{
  "paths": [],
  "guard_paths": []
}
```

- `paths` lists repository paths managed by a Gort workflow.
- `guard_paths` lists native guard entry points or oracle surfaces that cover those paths.
- The file must be valid JSON.
- The registry must self-register: guard files that depend on the registry must appear under `guard_paths`.
- Native Lawgiver extractors and `.dl` laws remain authoritative.

Do not treat the registry as an allowlist that weakens native guards. Missing registered files, malformed JSON, and missing self-registration are native Lawgiver findings. Keep Gort-specific integration thin and keep policy in `.dl`.
