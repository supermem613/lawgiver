# Authoring Portable, Bypass-Resistant Hook Laws

Hook laws run on normalized agent events with `@lang hook`. Query `lawgiver schema -r` for exact arities.

## Match Parsed Shell AST, Not Raw Command Strings

Lawgiver parses shell commands (Bash, sh, PowerShell, cmd, pipelines, subshells, wrappers, quotes, and ANSI-C escapes) into four structured relations:

- `shell_cmd(Idx, Name, Raw)` - every normalized executable name across pipelines, subshells, `sudo`/`env`/`xargs` wrappers, and nested `bash -c` / `pwsh -Command` invocations.
- `shell_arg(Idx, Pos, Value, Flag)` - unquoted arguments and parsed flags for command `Idx`.
- `shell_io(Idx, Kind, Target)` - redirects and pipe-to-shell patterns (such as `pipe_to_shell`).
- `shell_opaque(Idx, Reason)` - dynamically constructed commands (`eval`, `$(...)`, dynamic `Invoke-Expression`, `base64 | sh`) that static analysis cannot unpack.

Matching `shell_cmd` + `shell_arg` defeats quoting (`"g""i""t"`), path prefixes (`/usr/bin/git`), wrappers (`env git`), and nested shell strings automatically. Pair security rules with a `shell_opaque` clause when dynamic execution must fail closed or ask for confirmation.

## Host-Neutral Patterns

- **Avoid tool-name coupling:** Match `shell_cmd` or `hook_tool_kind` (`"shell"`, `"file_write"`, `"file_read"`) rather than checking `hook_tool(T), T = "Bash"`, so one law works identically across Copilot CLI, Claude Code, and Codex CLI.
- **Marker-gated rules:** Use `hook_target_dir(Dir), ancestor_has(Dir, ".vcs-marker")` so VCS or framework rules fire only inside repositories containing that marker directory.
- **Decisions and retry guidance:** Set `@decision deny`, `@decision ask`, or `@decision warn`, and add `@context "..."` telling the agent the exact safe command or next step so it self-corrects on the next turn.
- **Explicit locked laws:** Mark a law in the selected hook directory with `@locked true` if it must not be weakened or disabled by a repository. Locked laws use global approvals; a repository cannot override the explicit directory.

## Stateful Session and `Stop` Gates

Lawgiver tracks per-session state across normalized lifecycle events (`SessionStart`, `PostToolUse`, `PostToolUseFailure`, `Stop`):

- `session_edited(File)` - files modified during the active session.
- `session_test_run(Cmd, ExitCode)` - test commands run during the active session.

Example pattern (`Stop` gate): require a passing test run before allowing the agent to stop whenever source files were edited in the session:

```prolog
@law hooks/require-tests-before-stop
@severity error
@decision deny
@message "Source files were edited in this session without a passing test run."
@context "Run the project's test suite and verify it exits 0 before finishing."
@lang hook

has_passing_test() :- session_test_run(_, 0).

violation(File, 1, 1, File) :-
    hook_event("Stop"),
    session_edited(File),
    matches(File, "\\.(rs|ts|tsx|js|py|go|cs)$"),
    !has_passing_test().
```

## Red-Team Hook Test Matrix

For every blocking hook law in `<stem>.test.toml`, test at least:

1. Direct violation (`git push --force`) -> `expect_decision = "deny"`.
2. Obfuscated bypasses: quoted binary (`"g""i""t"`), full path (`/usr/bin/git`), wrapper (`env git`), nested shell (`bash -c "git push --force"`), and PowerShell form (`pwsh -Command "..."`).
3. Benign lookalikes: commit message or echo text mentioning the banned token (`echo "git push --force"`), or allowed subcommand (`git status`) -> `expect = "pass"`.
4. Marker scoping: verify the rule fires with `markers = [".sd"]` and passes when `markers = []`.
