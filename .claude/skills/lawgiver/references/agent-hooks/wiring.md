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

Pass `-n` for a dry run that reports target files without writing. Put `.dl` files in the selected directory before using the hook. Installer-generated commands include explicit `-p`. To apply personal policy across repositories, use a user-level hook and name an absolute laws directory outside the repositories. The generated repository commands deliberately point to the following directories:

```text
Copilot JSON: .github/hooks/lawgiver-laws
Claude Code:  .claude/hooks/lawgiver/laws
Codex CLI:    .codex/hooks/lawgiver/laws
```

## Host-Specific Notes

| Host | One-shot mode | Resident mode |
|------|---------------|---------------|
| **Copilot CLI** | `lawgiver hook -p <laws-dir> -f copilot` | `lawgiver hook-install -a copilot -g` installs the SDK extension. Run Copilot in experimental mode and approve the extension launch. It starts `lawgiver-hook stream` with `laws/` beside the extension. Use `-g -j` for personal one-shot JSON instead. |
| **Claude Code** | `lawgiver hook -p <laws-dir> -f claude` | Set the command hook to `lawgiver-hook request <endpoint>`. |
| **Codex CLI** | `lawgiver hook -p <laws-dir> -f codex`; review the definition in `/hooks`. | Set the command hook to `lawgiver-hook request <endpoint>` and review it again. |

Install the worker from the separate `lawgiver-hook-*` archive (`v1.2.0` or later) or run `cargo install --path crates/lawgiver-hook --locked` from the Lawgiver checkout. The standard CLI installers do not install it. For a command relay, start `lawgiver-hook serve <endpoint> -p <laws-dir>` first, with `-f codex` and a separate endpoint for Codex. Use a local pipe name on Windows or an absolute Unix socket path in a private directory. Wait for `ready` before testing the relay.

The resident worker keeps the selected policy in memory. It applies detected additions, edits, and removals on the next event. The older `lawgiver hook -S -p <laws-dir>` stream remains available. Do not register both the one-shot and resident modes for the same event.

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
