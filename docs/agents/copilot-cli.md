# Copilot CLI Guide

Lawgiver enforces Datalog hook laws inside GitHub Copilot CLI with a persistent SDK extension or a one-shot JSON hook command. Both modes require an explicit directory that directly contains `.dl` laws and an optional `lawgiver.toml`. Neither mode searches the repository or home directory for laws.

## Integration Modes

| Mode | Events | Best For |
|---|---|---|
| **Thin SDK extension (`integrations/copilot-extension/`)** | `PreToolUse`, `PostToolUse`, `SessionStart`, `PermissionRequest` | Reuse policy across calls. Use this mode for permission requests. |
| **One-shot command (`lawgiver hook -p <laws-dir>`)** | Installer wires `preToolUse`, `postToolUse`, `sessionStart`, `agentStop` | Use without an extension. `PreToolUse` accepts single calls and batched `toolCalls`. |

## Mode 1: Persistent SDK Extension (Recommended)

The repository ships a zero-dependency Copilot CLI SDK extension under [`integrations/copilot-extension/`](../../integrations/copilot-extension/):

- `extension.mjs`: Registers `onPreToolUse`, `onPostToolUse`, `onSessionStart`, and `onPermissionRequest` with `@github/copilot-sdk/extension`.
- `copilot-lawgiver-bridge.mjs`: Starts `lawgiver-hook stream -p <laws-dir>` on the first tool call and routes NDJSON events to one child process. The child keeps policy in memory and applies detected directory changes on the next event. It routes each event to its workspace and preserves `additionalContext` on `@decision warn`. The extension fails closed if the stream stops or times out. It closes the child after inactivity.
- Global installation: Run `lawgiver hook-install -a copilot -g` to install the embedded extension under `$COPILOT_HOME/extensions/lawgiver/` (`~/.copilot` by default). Use `-g -j` for the separate one-shot JSON mode. Do not register both modes for the same calls.

### Install steps

1. Install `lawgiver` and the separate `lawgiver-hook` archive from the same [GitHub release](https://github.com/supermem613/lawgiver/releases) (`v1.2.0` or later), or install both from this checkout:
   ```powershell
   cargo install --path crates\lawgiver-cli --locked --bin lawgiver --force
   cargo install --path crates\lawgiver-hook --locked
   ```
2. Install the global Copilot CLI extension:
   ```powershell
   lawgiver hook-install -a copilot -g
   ```
3. Copy starter hook laws beside the installed extension. Put `.dl` files and an optional `lawgiver.toml` directly in `laws/`:
   ```powershell
   $copilotHome = if ($env:COPILOT_HOME) { $env:COPILOT_HOME } else { "$HOME\.copilot" }
   $laws = Join-Path $copilotHome 'extensions\lawgiver\laws'
   New-Item -ItemType Directory -Force $laws | Out-Null
   Copy-Item examples\hooks.dl $laws
   ```
4. Start Copilot CLI with `--experimental` or turn on experimental mode with `/settings experimental on`. Approve the extension launch. The extension logs `Lawgiver hook stream configured` and starts the worker on the first hook call.

## Mode 2: One-Shot JSON Hook Command (or `lawgiver hook-install`)

Run `lawgiver hook-install -a copilot` to create or update `.github/hooks/lawgiver.json` (wiring `preToolUse`, `postToolUse`, `sessionStart`, and `agentStop`). The installer updates Lawgiver entries and keeps other hooks. JSON commands receive explicit `-p`. Repository JSON defaults to `.github/hooks/lawgiver-laws`; global JSON defaults to `~/.copilot/hooks/lawgiver-laws`. Copy `.dl` files into the selected directory before use. Manual JSON must use absolute laws paths and host quoting:

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "lawgiver hook -p \"/absolute/path/laws\"",
        "powershell": "lawgiver hook -p \"C:\\absolute\\path\\laws\"",
        "matcher": "bash|powershell|edit|create|atrium-run"
      }
    ]
  }
}
```

## Supported Capabilities and Host Protocol

`lawgiver hook -p <laws-dir>` defaults to `-f copilot`, exits `0`, and returns the exact JSON contract Copilot CLI expects:

- **Single `PreToolUse` allow**: `{"permissionDecision":"allow"}` (or with `additionalContext` for `@decision warn`, mapped to `undefined` by `copilot-lawgiver-bridge.mjs` when clean).
- **Single `PreToolUse` ask**: `{"permissionDecision":"ask","permissionDecisionReason":"...","additionalContext":"..."}` when a law sets `@decision ask`.
- **Single `PreToolUse` deny**: `{"permissionDecision":"deny","permissionDecisionReason":"[<law_id>] <message> Fix: <fix>","additionalContext":"<@context or @fix>"}`. Repeating the same `(session_id, law_id)` denial three or more times appends repeat-denial escalation guidance.
- **Batched `toolCalls`**: JSON map `{ "<deniedCallId>": "<reason>" }` (`{}` when every call passes).
- **`PermissionRequest` allow**: `{"kind":"no-result"}` (passes control back to the normal operator confirmation prompt).
- **`PermissionRequest` deny**: `{"kind":"reject","feedback":"..."}`.
- **`Stop` (`agentStop`)**: `{}` on allow, or `{"decision":"block","reason":"..."}` on block (for example when `session_edited` has source edits without a passing `session_test_run`).
- **Shadow mode and scoped approvals**: Laws marked `@severity shadow` log matches to `~/.lawgiver/state/<worktree-hash>/shadow.jsonl` and never block. Use `lawgiver approve -l <law> -c <cmd> -t <secs> -u <uses>` to grant a time-boxed temporary bypass without disabling the law.

### Hook, Shell Lexer, and Session Relations

Every hook payload is extracted into eleven neutral relations:

- `hook_event(EventName, ToolName)`, `hook_command(ToolName, Command)`, `hook_path(ToolName, Path)`, `hook_arg(ToolName, Key, Value)`, `hook_target_dir(ToolName, Dir)`: Tracks tool-level `cwd` overrides, outer `workingDirectory`, `possiblePaths`, and lexical shell segments (`cd`, `chdir`, `sl`, `pushd`, `Set-Location`, `-C <dir>`).
- `shell_cmd(ToolName, SegmentId, Binary, Depth, Wrapper)`, `shell_arg(ToolName, SegmentId, Index, Value)`, `shell_io(ToolName, SegmentId, Kind, Target)`, `shell_opaque(ToolName, Reason, Snippet)`: Bypass-resistant shell lexer that normalizes quotes, backslashes, ANSI-C strings, path-qualified binaries, wrappers (`sudo`, `env`, `timeout`, `xargs`), nested `sh -c`/`bash -lc`/`pwsh -c`, subshells, pipes, and opaque constructs (`eval`, base64-to-shell pipes, dynamic binaries).
- `session_edited(SessionId, File)` and `session_test_run(SessionId, Command, Status)`: Tracked in `~/.lawgiver/state/<worktree-hash>/sessions/<session-hash>.json` when a selected law uses session history. The hook does not open the session store for clean tool calls that need no session facts.

Combine `hook_target_dir` with `ancestor_has(Dir, RelMarker)` and `@context` to write repository-marker guardrails that work identically across `PreToolUse`, `atrium-run`, and `PermissionRequest` while staying fast via `EvalCache`:

```prolog
@law hooks/no-raw-vcs-in-managed-repo
@severity error
@message "Direct git commands are blocked inside wrapper-managed repositories."
@fix "Use the repository wrapper VCS CLI instead of invoking raw git."
@context "This repository uses a wrapper VCS CLI (detected via .vcs-wrapper/meta.json). Retry using the wrapper CLI instead of raw git."
@lang hook
@locked true

raw_vcs_call(Tool, Cmd) :-
    hook_command(Tool, Cmd),
    matches(Cmd, "(?i)(^|[;&|(){}\\n`]\\s*)git(\\.exe)?(\\s|$)").

violation("<hook>", 1, 1, Detail) :-
    raw_vcs_call(Tool, Detail),
    hook_target_dir(Tool, Dir),
    ancestor_has(Dir, ".vcs-wrapper/meta.json").
```

Mark a law in the explicit hook directory with `@locked true` if it must not be weakened or disabled by a repository. Locked hook laws use global approvals. No repository can override the explicit directory. This documentation keeps the current Copilot user profile unchanged.

## Verification and Troubleshooting

Test one-shot evaluation and the Copilot bridge locally:

```powershell
'{"toolName":"powershell","toolArgs":{"command":"git push --force origin main"}}' | lawgiver hook -p "C:\absolute\path\laws"
lawgiver test examples/hooks.test.toml
node --test integrations\copilot-extension\tests\copilot-lawgiver-bridge.test.mjs
```

- **Windows `.exe` rebuilds**: Before running `cargo install`, close the active hook process or let `copilot-lawgiver-bridge.mjs` release it after its idle timeout.
- **Inspecting full findings**: Pass `-p <laws-dir> -f json` (`lawgiver hook -p "C:\absolute\path\laws" -f json`) to inspect raw findings and exit code `2` on block.
- **Examples**: See [`examples/hooks.dl`](../../examples/hooks.dl) and [`examples/hooks.test.toml`](../../examples/hooks.test.toml) for 10 starter hook laws and 31 unit, adversarial shell bypass, and Stop lifecycle test cases.
