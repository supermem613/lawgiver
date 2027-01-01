# Agent Hooks (Copilot CLI, Claude Code, Codex CLI)

Choose the hook reference matching the task:

Select a plain laws directory with `-p` on `lawgiver hook`, `lawgiver-hook stream`, or `lawgiver-hook serve`. The directory directly contains `.dl` files and may contain `lawgiver.toml`. Lawgiver does not infer repository or home hook laws. Installer-generated one-shot commands include `-p`.

Hooks do not use the scan cache. Clean stateless tool events write no state or logs. Lifecycle tracking, approvals, denied laws, and enabled shadow or audit logging can use disk state.

| Need | Reference | Focus |
|------|-----------|-------|
| Author portable, bypass-resistant hook laws | [authoring.md](authoring.md) | `shell_*` AST relations, marker-gated rules, `@decision`, `@context`, stateful `Stop` gates, and red-team test checklists |
| Wire and test hooks across agent hosts | [wiring.md](wiring.md) | `lawgiver hook-install`, Copilot SDK extension (`lawgiver-hook stream`), Claude Code and Codex CLI configs, and live payload verification |
