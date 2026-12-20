# Claude Code Guide

Lawgiver integrates directly with Claude Code command hooks through `lawgiver hook -f claude`. No Node wrapper or plugin is required because Claude Code invokes command hooks directly with JSON on `stdin` and reads `hookSpecificOutput` JSON from `stdout`.

## Setup

1. Build and install `lawgiver` onto `PATH`:
   ```powershell
   cargo install --path crates/lawgiver-cli --locked --bin lawgiver --force
   ```
2. Copy starter hook laws into your personal `~/.lawgiver/laws/` directory (or `<repo>/.lawgiver/laws/` for repository-local rules):
   ```powershell
   New-Item -ItemType Directory -Force $HOME\.lawgiver\laws | Out-Null
   Copy-Item examples\hooks.dl $HOME\.lawgiver\laws\
   ```
3. Run `lawgiver hook-install -a claude` to merge Lawgiver hooks into `.claude/settings.json` while preserving existing keys, or wire `lawgiver hook -f claude` manually into `~/.claude/settings.json` (global) or `.claude/settings.json` (project):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Edit|Write|MultiEdit",
        "hooks": [
          {
            "type": "command",
            "command": "lawgiver hook -f claude"
          }
        ]
      }
    ],
    "PermissionRequest": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "lawgiver hook -f claude"
          }
        ]
      }
    ]
  }
}
```

## Supported Capabilities and Host Protocol

`lawgiver-extract` natively parses Claude Code hook payloads (`hook_event_name`, `tool_name`, `tool_input`, `cwd`) into the same eleven hook, shell lexer, and session relations (`hook_*`, `shell_*`, `session_edited`, `session_test_run`) used by Copilot CLI and Codex CLI.

In `-f claude` mode, `lawgiver hook` exits `0` and emits the exact `hookSpecificOutput` JSON contract Claude Code expects:

- **`PreToolUse` allow / warn**: `{}` on clean allow (never bypassing normal operator confirmation prompts), or `additionalContext` without denial for `@decision warn`.
- **`PreToolUse` ask**: `hookSpecificOutput` with `"permissionDecision": "ask"` when a law sets `@decision ask`.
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
- **`PermissionRequest` allow**: `{}` (lets Claude Code show its normal confirmation dialog).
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
- **`Stop` allow / block**: `{}` on allow, or `{"decision":"block","reason":"..."}` when a Stop law fires (for example `hooks/require-tests-before-stop` after `PostToolUse` recorded edited files without a passing test run).
- **Shadow mode, scoped approvals, and repeat-deny escalation**: `@severity shadow` logs to `~/.lawgiver/state/<worktree-hash>/shadow.jsonl` without blocking, `lawgiver approve` grants time-boxed single-use or multi-use overrides, and three or more consecutive denials for the same `(session_id, law_id)` append stop-retrying guidance.
- **Fail-closed safety**: If a `.dl` file has a syntax error or fails to load, `-f claude` emits a `deny` `hookSpecificOutput` decision with exit code `0` instead of silently allowing the tool call.

## Writing Shared Laws for Claude Code

Because tool names differ slightly across agents (`Bash` in Claude Code vs `bash` or `powershell` in Copilot CLI), prefer matching `hook_command(_, Cmd)`, `hook_path(_, Path)`, and `hook_target_dir(Tool, Dir)` rather than hardcoding one host's tool name. That lets one `.dl` file under `~/.lawgiver/laws/` guard Claude Code, Copilot CLI, and Codex CLI together.

### Example: block edits to protected files

```prolog
@law hooks/no-protected-guard-edit
@severity error
@message "Edits to protected guard or CI policy paths are blocked."
@fix "Ask the operator to review and apply policy changes explicitly."
@context "Do not modify guard or workflow files directly. Propose the diff to the operator instead."
@lang hook
@locked true

violation("<hook>", 1, 1, Path) :-
    hook_path(_, Path),
    matches(Path, "(^|/)(\\.github/workflows/|\\.lawgiver/laws/)").
```

### Example: block raw `git` inside wrapper-managed repositories

Use `hook_target_dir` and `ancestor_has` so commands running inside a managed repository (`cwd`, `cd <dir>`, or `git -C <dir>`) are blocked while plain repositories keep working. See `hooks/no-raw-vcs-in-managed-repo` in [`examples/hooks.dl`](../../examples/hooks.dl).

## Verification

Test Claude Code payloads directly from your terminal:

```powershell
'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force origin main"}}' | lawgiver hook -f claude
'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}' | lawgiver hook -f claude
lawgiver test examples/hooks.test.toml
```

- **Personal locks**: Set `@locked true` on laws in `~/.lawgiver/laws/` so project `.lawgiver/laws/` files cannot disable them.
- **Examples**: See [`examples/hooks.dl`](../../examples/hooks.dl) and [`examples/hooks.test.toml`](../../examples/hooks.test.toml) for 10 starter laws and 31 unit, adversarial shell bypass, and Stop lifecycle test cases.
