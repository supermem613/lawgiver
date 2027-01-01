# Wiring Hooks Across Copilot CLI, Claude Code, and Codex CLI

Use `lawgiver hook-install` to wire each host to its own laws directory, or name that directory with `lawgiver hook -p <laws-dir>`. The directory directly contains `.dl` files and an optional `lawgiver.toml`. The hook does not look for repository or home policy.

## Automated Wiring with `lawgiver hook-install`

Run `lawgiver schema hook-install` first to verify flags, then generate or refresh host hook configs:

```bash
lawgiver hook-install -a copilot   # writes .github/hooks/lawgiver.json
lawgiver hook-install -a claude    # merges hooks into .claude/settings.json
lawgiver hook-install -a codex     # writes .codex/hooks.json
lawgiver hook-install -a all       # installs hook configs for all three hosts at once
```

Pass `-n` (`lawgiver hook-install -a all -n`) for a dry run that reports target files without writing. Put `.dl` files in the selected directory before using the hook. Installer-generated commands include explicit `-p`. Copilot SDK `laws/` is beside the installed extension; global Copilot JSON defaults to `~/.copilot/hooks/lawgiver-laws`, repository Copilot JSON to `.github/hooks/lawgiver-laws`, Claude to `.claude/hooks/lawgiver/laws`, and Codex to `.codex/hooks/lawgiver/laws`. Existing hook-install flags remain.

## Host-Specific Notes

| Host | Invocation Flag | Config Location | Key Behavior |
|------|-----------------|-----------------|--------------|
| **Copilot CLI** | `lawgiver hook -p <laws-dir> -f copilot` (or persistent `lawgiver hook -S -p <laws-dir>` via SDK extension) | `.github/hooks/lawgiver.json` or `.github/extensions/lawgiver/extension.mjs` | JSON installer uses an explicit `-p`; Copilot SDK uses `laws/` beside the extension |
| **Claude Code** | `lawgiver hook -p <laws-dir> -f claude` | `.claude/settings.json` (repo) or absolute manual `-p` path | Supports `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `SessionStart`, and `Stop` |
| **Codex CLI** | `lawgiver hook -p <laws-dir> -f codex` | `.codex/hooks.json` (plus `codex_hooks = true` in `~/.codex/config.toml`) | Uses the explicit Codex directory and absolute manual paths |

## Live Verification Protocol

Test both an allowed payload and a denied payload directly against the CLI before finishing setup:

```bash
# Verify clean allow returns empty JSON object {}
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}' \
  | lawgiver hook -p "/absolute/path/laws" -f claude

# Verify blocked command returns deny decision + recovery context
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' \
  | lawgiver hook -p "/absolute/path/laws" -f claude
```

Run `lawgiver doctor` to check repository policy and guidance. It does not load the selected host laws, so use the direct payload checks above to verify hook behavior.
