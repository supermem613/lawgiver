# Copilot CLI Guide

Lawgiver enforces Datalog hook laws inside GitHub Copilot CLI across two integration modes: a persistent SDK extension for sub-millisecond warm decisions (`PreToolUse` and `PermissionRequest`), and a zero-extension one-shot JSON hook command. Both modes run the exact same `.dl` laws from `~/.lawgiver/laws/` and `<repo>/.lawgiver/laws/`.

## Integration Modes

| Mode | Events | Cold Call | Warm Call | Best For |
|---|---|---|---|---|
| **Thin SDK extension (`integrations/copilot-extension/`)** | `PreToolUse`, `PermissionRequest` | ~55 ms (once per burst) | **0.21 ms median** (0.42 ms p95) | Daily use, `PermissionRequest` gating, marker-gated repo rules |
| **One-shot command (`lawgiver hook`)** | `PreToolUse` (single and batched `toolCalls`) | ~55 ms per call | ~55 ms per call | Zero-extension setups or repository-checked `.github/hooks/lawgiver.json` |

## Mode 1: Persistent SDK Extension (Recommended)

The repository ships a zero-dependency Copilot CLI SDK extension under [`integrations/copilot-extension/`](../../integrations/copilot-extension/):

- `extension.mjs`: Registers `onPreToolUse` and `onPermissionRequest` with `@github/copilot-sdk/extension`.
- `copilot-lawgiver-bridge.mjs`: Spawns `lawgiver hook -S` lazily on the first tool call, streams NDJSON events over one persistent child process, fails closed if the stream stops or times out, and closes the child after **30 seconds of inactivity** so edited `.dl` laws reload automatically and Windows does not keep `lawgiver.exe` locked between turns.
- `install.cmd`: Copies the extension into `%USERPROFILE%\.copilot\extensions\lawgiver`.

### Install steps

1. Build and install `lawgiver.exe` onto `PATH`:
   ```powershell
   .\build-install.cmd
   ```
2. Copy starter hook laws into your personal `~/.lawgiver/laws/` directory:
   ```powershell
   New-Item -ItemType Directory -Force $HOME\.lawgiver\laws | Out-Null
   Copy-Item examples\hooks.dl $HOME\.lawgiver\laws\
   ```
3. Install the Copilot CLI extension:
   ```powershell
   .\integrations\copilot-extension\install.cmd
   ```
4. Reload extensions in Copilot CLI (or start a new session). The extension logs `Lawgiver hook stream active (lawgiver hook -S)`.

## Mode 2: One-Shot JSON Hook Command

If you prefer file-based hooks without installing an extension, save this file to `~/.copilot/hooks/lawgiver.json` (all repositories) or `.github/hooks/lawgiver.json` (one repository):

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "lawgiver hook",
        "powershell": "lawgiver hook",
        "matcher": "bash|powershell|edit|create|atrium-run"
      }
    ]
  }
}
```

## Supported Capabilities and Host Protocol

`lawgiver hook` defaults to `-f copilot`, exits `0`, and returns the exact JSON contract Copilot CLI expects:

- **Single `PreToolUse` allow**: `{"permissionDecision":"allow"}` (mapped to `undefined` by `copilot-lawgiver-bridge.mjs` so Copilot proceeds silently).
- **Single `PreToolUse` deny**: `{"permissionDecision":"deny","permissionDecisionReason":"[<law_id>] <message> Fix: <fix>","additionalContext":"<@context or @fix>"}`.
- **Batched `toolCalls`**: JSON map `{ "<deniedCallId>": "<reason>" }` (`{}` when every call passes).
- **`PermissionRequest` allow**: `{"kind":"no-result"}` (passes control back to the normal operator confirmation prompt).
- **`PermissionRequest` deny**: `{"kind":"reject","feedback":"..."}`.

### Hook Relations and `ancestor_has`

Every hook payload is extracted into five relations:

- `hook_event(EventName, ToolName)`
- `hook_command(ToolName, Command)`
- `hook_path(ToolName, Path)`
- `hook_arg(ToolName, Key, Value)`
- `hook_target_dir(ToolName, Dir)`: Tracks tool-level `cwd` overrides (such as `atrium-run`), outer `workingDirectory`, `possiblePaths`, and lexical shell segments (`cd`, `chdir`, `sl`, `pushd`, `Set-Location`, `-C <dir>`).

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

Mark personal laws under `~/.lawgiver/laws/` with `@locked true` so no repository `lawgiver.toml` or `.lawgiver/laws/` file can disable or weaken them.

## Verification and Troubleshooting

Test one-shot evaluation and the Copilot bridge locally:

```powershell
'{"toolName":"powershell","toolArgs":{"command":"git push --force origin main"}}' | lawgiver hook
lawgiver test examples/hooks.test.toml
node --test integrations\copilot-extension\tests\copilot-lawgiver-bridge.test.mjs
```

- **Windows `.exe` rebuilds**: Because `copilot-lawgiver-bridge.mjs` closes `lawgiver.exe` after 30 seconds of idle time, wait 30 seconds after the last tool call before running `.\build-install.cmd` in an active Copilot session.
- **Inspecting full findings**: Pass `-f json` (`lawgiver hook -f json`) to inspect raw findings and exit code `2` on block.
- **Examples**: See [`examples/hooks.dl`](../../examples/hooks.dl) and [`examples/hooks.test.toml`](../../examples/hooks.test.toml) for 7 starter hook laws and 23 unit and false-positive test cases.
