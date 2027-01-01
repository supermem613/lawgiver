# OpenAI Codex CLI Guide

Lawgiver integrates directly with OpenAI Codex CLI lifecycle hooks through `lawgiver hook -p <laws-dir> -f codex`. Codex CLI runs command hooks on `PreToolUse` and `PermissionRequest` with JSON on `stdin` and reads `hookSpecificOutput` JSON from `stdout`. The selected directory directly contains `.dl` laws and an optional `lawgiver.toml`.

To reuse loaded policy across calls, use the [optional resident worker](../AGENT-CONTRACT.md#optional-resident-worker-for-command-hooks).

## Setup

1. Build and install `lawgiver` onto `PATH`:
   ```powershell
   cargo install --path crates/lawgiver-cli --locked --bin lawgiver --force
   ```
2. Copy starter hook laws into `.codex/hooks/lawgiver/laws`, the Codex hook default:
   ```powershell
   New-Item -ItemType Directory -Force "$PWD\.codex\hooks\lawgiver\laws" | Out-Null
   Copy-Item examples\hooks.dl "$PWD\.codex\hooks\lawgiver\laws\"
   ```
3. Configure hooks with absolute laws paths. `lawgiver hook-install -a codex` generates `.codex/hooks.json` with explicit `-p`. It includes a `PostToolUseFailure` entry, which the [Codex hook reference](https://learn.chatgpt.com/docs/hooks) does not list. Omit that entry on hosts that do not support it. Codex sends shell commands that exit nonzero to `PostToolUse`.
4. Review and trust the definitions in Codex with `/hooks`. Use one config format per layer to avoid duplicate calls.

### Option A: `~/.codex/hooks.json` or `<repo>/.codex/hooks.json`

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "^(Bash|apply_patch)$",
        "hooks": [
          {
            "type": "command",
            "command": "lawgiver hook -p '/absolute/path/laws' -f codex",
            "commandWindows": "lawgiver hook -p 'C:\\absolute\\path\\laws' -f codex",
            "timeout": 10,
            "statusMessage": "Checking Lawgiver policy"
          }
        ]
      }
    ],
    "PermissionRequest": [
      {
        "matcher": "^Bash$",
        "hooks": [
          {
            "type": "command",
            "command": "lawgiver hook -p '/absolute/path/laws' -f codex",
            "commandWindows": "lawgiver hook -p 'C:\\absolute\\path\\laws' -f codex",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

### Option B: `~/.codex/config.toml` or `<repo>/.codex/config.toml`

```toml
[[hooks.PreToolUse]]
matcher = "^(Bash|apply_patch)$"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "lawgiver hook -p '/absolute/path/laws' -f codex"
command_windows = "lawgiver hook -p 'C:\\absolute\\path\\laws' -f codex"
timeout = 10
statusMessage = "Checking Lawgiver policy"

[[hooks.PermissionRequest]]
matcher = "^Bash$"

[[hooks.PermissionRequest.hooks]]
type = "command"
command = "lawgiver hook -p '/absolute/path/laws' -f codex"
command_windows = "lawgiver hook -p 'C:\\absolute\\path\\laws' -f codex"
timeout = 10
```

## Supported Capabilities and Host Protocol

`lawgiver hook -p <laws-dir> -f codex` emits the `hookSpecificOutput` JSON contract supported by Codex CLI and exits `0`:

- **`PreToolUse` allow**: `{}` (empty JSON object so Lawgiver never bypasses Codex approval prompts or emits unsupported top-level fields such as `continue` or `stopReason`).
- **`PreToolUse` deny**:
  ```json
  {
    "hookSpecificOutput": {
      "hookEventName": "PreToolUse",
      "permissionDecision": "deny",
      "permissionDecisionReason": "[hooks/no-force-push] Force push commands are blocked by hook policy. Fix: Push without --force or -f, or confirm with the operator first.",
      "additionalContext": "Push without --force or -f, or confirm with the operator first."
    }
  }
  ```
- **`PreToolUse` with `@decision ask`**: the same `deny` output. Codex does not support `ask`: it reports an error and runs the command. The reason tells the agent to ask the user, who can allow the action with `lawgiver approve`.
- **`PermissionRequest` allow**: `{}`. A law with `@decision ask` also returns `{}` because Codex already prompts the user.
- **Other events, such as `PostToolUse`**: `hookSpecificOutput` with the name of the event and `additionalContext` only. The action already ran, so a law with `@decision ask` returns `{}`.
- **`PermissionRequest` deny**:
  ```json
  {
    "hookSpecificOutput": {
      "hookEventName": "PermissionRequest",
      "decision": {
        "behavior": "deny",
        "message": "[hooks/no-raw-vcs-in-managed-repo] Direct git commands are blocked inside wrapper-managed repositories."
      }
    }
  }
  ```
- **`Stop` allow / block**: `{}` on allow, or `{"decision":"block","reason":"..."}` on block (driven by `session_edited` and `session_test_run` tracked across `SessionStart` and `PostToolUse`).
- **`@decision ask|warn`, `@severity shadow`, and `lawgiver approve`**: Laws can warn, block until the user approves, log silently to `~/.lawgiver/state/<worktree-hash>/shadow.jsonl`, or honor time-boxed approvals granted with `lawgiver approve`.
- **Fail-closed safety**: Syntax errors or unreadable `.dl` files produce a `deny` `hookSpecificOutput` response with exit `0` rather than allowing execution.

## Writing Portable Laws Across Codex, Claude, and Copilot

Write hook laws against the neutral hook, shell lexer, and session relations so one explicitly selected `.dl` directory can serve every agent CLI you use:

- `shell_cmd`, `shell_arg`, `shell_io`, `shell_opaque`: Bypass-resistant shell command analysis that defeats quote/backslash evasion, wrappers (`sudo`, `env`), nested `bash -c`/`pwsh -c`, pipe-to-shell, and opaque `eval`.
- `hook_command(ToolName, Command)`: Raw shell command text (works for Codex `Bash`, Claude `Bash`, and Copilot `powershell` or `bash`).
- `hook_path(ToolName, Path)`: Target file paths normalized with `/`.
- `hook_arg(ToolName, Key, Value)`: Flattened tool arguments for MCP tools and custom wrappers.
- `hook_target_dir(ToolName, Dir)` + `ancestor_has(Dir, RelMarker)`: Workspace-aware rules that follow `cwd`, `cd`, and `-C <dir>` without hardcoded repo paths.
- `@context "..."`: Emits `additionalContext` on `PreToolUse` denials so the model knows how to retry cleanly.
- `@locked true`: Prevents a repository from disabling or weakening a law in the explicit hook directory. Locked laws use global approvals.

### Example: block `Co-authored-by` trailers in commit commands

```prolog
@law hooks/no-coauthored-by-trailer
@severity error
@message "Commit commands must not add Co-authored-by trailers."
@fix "Remove the Co-authored-by trailer from the commit message."
@context "Retry the commit command with the Co-authored-by trailer removed."
@lang hook
@locked true

violation("<hook>", 1, 1, Cmd) :-
    hook_command(_, Cmd),
    contains_ci(Cmd, "co-authored-by:").
```

## Verification

Test Codex CLI payloads directly from your terminal:

```powershell
'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}' | lawgiver hook -p "C:\absolute\path\laws" -f codex
'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}' | lawgiver hook -p "C:\absolute\path\laws" -f codex
lawgiver test examples/hooks.test.toml
```

- **Examples**: See [`examples/hooks.dl`](../../examples/hooks.dl) and [`examples/hooks.test.toml`](../../examples/hooks.test.toml) for 10 starter laws and 31 unit, adversarial shell bypass, and Stop lifecycle test cases.
- **Full hook contract**: See [Agent Contract](../AGENT-CONTRACT.md) and [Fact Schema](../FACT-SCHEMA.md).
