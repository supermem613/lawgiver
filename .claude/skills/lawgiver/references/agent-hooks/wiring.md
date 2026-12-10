# Wiring Hooks Across Copilot CLI, Claude Code, and Codex CLI

One `.dl` law set enforces all three agent hosts via `lawgiver hook-install` and `lawgiver hook`.

## Automated Wiring with `lawgiver hook-install`

Run `lawgiver schema hook-install` first to verify flags, then generate or refresh host hook configs:

```bash
lawgiver hook-install -a copilot   # writes .github/hooks/lawgiver.json
lawgiver hook-install -a claude    # merges hooks into .claude/settings.json
lawgiver hook-install -a codex     # writes .codex/hooks.json
lawgiver hook-install -a all       # installs hook configs for all three hosts at once
```

Pass `-n` (`lawgiver hook-install -a all -n`) for a dry run that reports target files without writing. For user-global `@locked true` guardrails across every repository, place `.dl` laws in `~/.lawgiver/laws/` and add the `lawgiver hook` entry to your user-level host config (`~/.claude/settings.json`, etc.).

## Host-Specific Notes

| Host | Invocation Flag | Config Location | Key Behavior |
|------|-----------------|-----------------|--------------|
| **Copilot CLI** | `lawgiver hook -f copilot` (or persistent `lawgiver hook -S` via SDK extension) | `.github/hooks/lawgiver.json` or `.github/extensions/lawgiver/extension.mjs` | Use persistent `-S` bridge extension when sub-millisecond hot-path latency matters; returns `{}` on allow so other hooks keep running |
| **Claude Code** | `lawgiver hook -f claude` | `.claude/settings.json` (repo) or `~/.claude/settings.json` (global) | Supports `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `SessionStart`, and `Stop` (`{"decision":"block","reason":...}`) |
| **Codex CLI** | `lawgiver hook -f codex` | `.codex/hooks.json` (plus `codex_hooks = true` in `~/.codex/config.toml`) | Intercepts shell (`Bash`) and lifecycle events; fail-closed on malformed payloads |

## Live Verification Protocol

Test both an allowed payload and a denied payload directly against the CLI before finishing setup:

```bash
# Verify clean allow returns empty JSON object {}
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}' \
  | lawgiver hook -f claude

# Verify blocked command returns deny decision + recovery context
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' \
  | lawgiver hook -f claude
```

Also run `lawgiver doctor` after wiring hooks to verify `W110` detects zero contradictions between your agent guidance files and active hook denials.
