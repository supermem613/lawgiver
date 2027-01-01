# Agent Hooks (Copilot CLI, Claude Code, Codex CLI)

Choose the hook reference matching the task:

Every hook must receive an explicit plain laws directory through `lawgiver hook -p <laws-dir>`. The directory directly contains `.dl` files and may contain `lawgiver.toml`. Lawgiver does not infer repository or home hook laws. Installer-generated Copilot JSON, Claude, and Codex commands include `-p`; existing hook-install flags remain.

| Need | Reference | Focus |
|------|-----------|-------|
| Author portable, bypass-resistant hook laws | [authoring.md](authoring.md) | `shell_*` AST relations, marker-gated rules, `@decision`, `@context`, stateful `Stop` gates, and red-team test checklists |
| Wire and test hooks across agent hosts | [wiring.md](wiring.md) | `lawgiver hook-install`, Copilot SDK extension (`hook -S`), Claude Code and Codex CLI configs, and live payload verification |
