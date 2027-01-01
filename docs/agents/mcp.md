# Prose MCP

Use `lawgiver-mcp` to check each Markdown draft as text over stdio. It links the
Lawgiver engine directly and does not need `lawgiver` on `PATH`.

1. Extract the `lawgiver-mcp-*` archive for your platform from [GitHub Releases](https://github.com/supermem613/lawgiver/releases) and check its SHA-256 against `checksums.txt`. To build it locally, run `cargo install --path crates\lawgiver-mcp --locked`.
2. Put the prose `.dl` files directly in a dedicated directory. Configure your MCP client with the executable path and one `-p <laws-dir>` argument pair. For example:

   ```json
   {
     "command": "C:\\tools\\lawgiver-mcp.exe",
     "args": ["-p", "C:\\policy\\prose"]
   }
   ```

3. Call `check_prose` with `{"text": "The full Markdown draft."}`. The result's `structuredContent` has `lawsEvaluated` and `findings`. Each finding has the normal Lawgiver fields, including `law_id`, `severity`, `line`, `column`, and `message`. The virtual filename is `draft.md`. The result includes warnings and errors, not informational or shadow findings.

The server loads laws on the first check. It keeps parsed laws in memory and
applies detected file additions, edits, and removals on later checks. When
files define the same law ID, the last file in filename order wins. The server
ignores symlinks, subdirectories, and `lawgiver.toml`. It does not discover repo
or home policy, use the scan cache, or write a draft file.

An invalid or empty policy returns a tool error until you fix it. Restart the
server if you select a different directory or it reports a listener failure.

## Gort

In **Extensions > MCP Servers**, add a command server named `lawgiver`. Use the
absolute path to the binary as the command. Pass `-p` and the absolute path to
the prose law directory as two separate arguments. No Node runtime is required.

The equivalent entry in `gort-mcp-servers.json` is:

```json
{
  "servers": {
    "lawgiver": {
      "builtin": false,
      "config": {
        "name": "lawgiver",
        "type": "command",
        "command": "C:\\tools\\lawgiver-mcp.exe",
        "args": ["-p", "C:\\policy\\prose"]
      }
    }
  }
}
```

Merge the `lawgiver` entry into `servers` without replacing other entries.
For `write-as-me`, pass the prepared Markdown text to `check_prose`. Keep the
existing draft preparation and mode checks. Use `structuredContent.findings`
for prose findings and treat tool errors separately.
