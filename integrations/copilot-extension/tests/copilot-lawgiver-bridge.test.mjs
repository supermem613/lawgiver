import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { createLawgiverBridge } from "../copilot-lawgiver-bridge.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..", "..", "..");

function resolveLawgiverBinary() {
  const binary = process.platform === "win32" ? "lawgiver-hook.exe" : "lawgiver-hook";
  const candidates = [
    path.join(repoRoot, "target", "debug", binary),
    path.join(repoRoot, "target", "release", binary),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return binary;
}

function createFixtureWorkspace() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lawgiver-ext-test-"));
  const managedDir = path.join(root, "managed", "crates", "app");
  const plainDir = path.join(root, "plain", "src");
  const lawsDir = path.join(root, ".lawgiver", "laws");

  fs.mkdirSync(path.join(root, "managed", ".vcs-wrapper"), { recursive: true });
  fs.writeFileSync(path.join(root, "managed", ".vcs-wrapper", "meta.json"), "{}");
  fs.mkdirSync(managedDir, { recursive: true });
  fs.mkdirSync(plainDir, { recursive: true });
  fs.mkdirSync(lawsDir, { recursive: true });

  const hooksLaw = fs.readFileSync(path.join(repoRoot, "examples", "hooks.dl"), "utf8");
  fs.writeFileSync(path.join(lawsDir, "hooks.dl"), hooksLaw);

  return { root, managedDir, plainDir };
}

test("ignores invalid repo laws and enforces the explicit hook laws", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lawgiver-ext-isolation-"));
  const home = path.join(root, "home");
  const repo = path.join(root, "repo");
  const lawsDir = path.join(root, "laws");
  const bridge = createLawgiverBridge({ binary: resolveLawgiverBinary(), cwd: repo, lawsDir });
  const previousHome = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };
  t.after(async () => {
    await bridge.close();
    for (const [key, value] of Object.entries(previousHome)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    fs.rmSync(root, { recursive: true, force: true });
  });
  process.env.HOME = home;
  process.env.USERPROFILE = home;

  const repoLaws = path.join(repo, ".lawgiver", "laws");
  fs.mkdirSync(path.join(repo, ".git"), { recursive: true });
  fs.mkdirSync(repoLaws, { recursive: true });
  fs.writeFileSync(path.join(repoLaws, "contracts.dl"), `@law repo/conflict-side-names
@severity error
@message "Use the conflict side names."
violation(File, Line, 1, "module") :- rust_mod(File, Line, _, _, true, true).
`);
  fs.writeFileSync(path.join(repo, "lawgiver.toml"), "[invalid");
  fs.mkdirSync(lawsDir);
  fs.mkdirSync(path.join(lawsDir, "nested"));
  fs.writeFileSync(path.join(lawsDir, "nested", "invalid.dl"), "not a law\n");
  fs.writeFileSync(path.join(lawsDir, "guardrails.dl"), `@law user/block-guard-test
@severity error
@lang hook
@message "Blocked by the personal test guard."
violation("<hook>", 1, 1, Cmd) :- hook_command(_, Cmd), contains(Cmd, "user-guard-test").
`);

  const read = await bridge.preToolUse({
    toolName: "read",
    toolArgs: { path: "README.md" },
    cwd: repo,
  });
  const blocked = await bridge.preToolUse({
    toolName: "powershell",
    toolArgs: { command: "echo user-guard-test" },
    cwd: repo,
  });

  assert.deepEqual(
    [read, blocked?.permissionDecisionReason?.includes("user/block-guard-test") && blocked.permissionDecision],
    [undefined, "deny"],
    JSON.stringify({ read, blocked }),
  );
});

test("streams PreToolUse and PermissionRequest decisions over one persistent lawgiver process", async () => {
  const binary = resolveLawgiverBinary();
  const { root, managedDir, plainDir } = createFixtureWorkspace();
  const bridge = createLawgiverBridge({
    binary,
    cwd: root,
    lawsDir: path.join(root, ".lawgiver", "laws"),
  });

  try {
    // 1. PreToolUse inside managed repo -> denied with additionalContext
    const denied = await bridge.preToolUse({
      toolName: "powershell",
      workingDirectory: managedDir,
      toolArgs: { command: "git status" },
    });
    assert.equal(denied?.permissionDecision, "deny");
    assert.match(denied?.permissionDecisionReason ?? "", /hooks\/no-raw-vcs-in-managed-repo/);
    assert.match(denied?.additionalContext ?? "", /wrapper VCS CLI/i);

    // 2. PreToolUse inside plain repo -> allowed (undefined)
    const allowed = await bridge.preToolUse({
      toolName: "powershell",
      workingDirectory: plainDir,
      toolArgs: { command: "git status" },
    });
    assert.equal(allowed, undefined);

    // 3. Shell `cd` out of managed repo into plain repo -> allowed
    const cdPlain = await bridge.preToolUse({
      toolName: "powershell",
      workingDirectory: managedDir,
      toolArgs: { command: `cd "${plainDir}" && git status` },
    });
    assert.equal(cdPlain, undefined);

    // 4. atrium-run explicit cwd overrides outer workingDirectory
    const atriumPlain = await bridge.preToolUse({
      toolName: "atrium-run",
      workingDirectory: managedDir,
      toolArgs: { tool: "git", cwd: plainDir, args: ["status"] },
    });
    assert.equal(atriumPlain, undefined);

    const atriumManaged = await bridge.preToolUse({
      toolName: "atrium-run",
      workingDirectory: plainDir,
      toolArgs: { tool: "git", cwd: managedDir, args: ["status"] },
    });
    assert.equal(atriumManaged?.permissionDecision, "deny");

    // 5. PermissionRequest inside managed repo -> reject with feedback
    const permReject = await bridge.permissionRequest({
      kind: "shell",
      fullCommandText: "git status",
      possiblePaths: [path.join(managedDir, "lib.rs")],
    });
    assert.equal(permReject.kind, "reject");
    assert.match(permReject.feedback ?? "", /hooks\/no-raw-vcs-in-managed-repo/);

    // 6. PermissionRequest in plain repo -> no-result
    const permAllow = await bridge.permissionRequest({
      kind: "shell",
      fullCommandText: "git status",
      possiblePaths: [path.join(plainDir, "main.rs")],
    });
    assert.deepEqual(permAllow, { kind: "no-result" });

    // 7. Sustained warm calls stay fast over the single persistent stream
    const started = performance.now();
    for (let i = 0; i < 20; i += 1) {
      const res = await bridge.preToolUse({
        toolName: "powershell",
        workingDirectory: plainDir,
        toolArgs: { command: "cargo test" },
      });
      assert.equal(res, undefined);
    }
    const elapsedMs = performance.now() - started;
    assert.ok(elapsedMs < 2000, `20 warm stream calls took too long: ${elapsedMs.toFixed(1)} ms`);
  } finally {
    await bridge.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("fails closed when the lawgiver binary cannot be spawned", async () => {
  const bridge = createLawgiverBridge({
    binary: path.join(repoRoot, "does-not-exist-lawgiver-binary"),
    cwd: repoRoot,
  });

  try {
    const pre = await bridge.preToolUse({
      toolName: "powershell",
      toolArgs: { command: "echo hi" },
    });
    assert.equal(pre?.permissionDecision, "deny");
    assert.match(pre?.permissionDecisionReason ?? "", /fail-closed/i);

    const perm = await bridge.permissionRequest({
      kind: "shell",
      fullCommandText: "echo hi",
    });
    assert.equal(perm.kind, "reject");
    assert.match(perm.feedback ?? "", /fail-closed/i);
  } finally {
    await bridge.close();
  }
});

test("closes child after idle timeout and reloads updated laws on next call", async () => {
  const binary = resolveLawgiverBinary();
  const { root, plainDir } = createFixtureWorkspace();
  const bridge = createLawgiverBridge({
    binary,
    cwd: root,
    lawsDir: path.join(root, ".lawgiver", "laws"),
    idleTimeoutMs: 120,
  });

  try {
    // First call allows `echo hello` and leaves stream warm.
    const before = await bridge.preToolUse({
      toolName: "powershell",
      workingDirectory: plainDir,
      toolArgs: { command: "echo hello" },
    });
    assert.equal(before, undefined);
    assert.equal(bridge.isRunning(), true);

    // Poll until the idle timeout releases the child process.
    const deadline = Date.now() + 3000;
    while (bridge.isRunning() && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 25));
    }
    assert.equal(bridge.isRunning(), false, "child must exit after idleTimeoutMs");

    // Add a new law while idle; the next call must respawn and enforce it.
    fs.writeFileSync(
      path.join(root, ".lawgiver", "laws", "extra.dl"),
      [
        "@law hooks/no-echo-hello",
        "@severity error",
        '@message "echo hello is blocked."',
        "@lang hook",
        'violation("<hook>", 1, 1, Cmd) :- hook_command(_, Cmd), contains(Cmd, "echo hello").',
        "",
      ].join("\n"),
    );

    const after = await bridge.preToolUse({
      toolName: "powershell",
      workingDirectory: plainDir,
      toolArgs: { command: "echo hello" },
    });
    assert.equal(after?.permissionDecision, "deny");
    assert.match(after?.permissionDecisionReason ?? "", /hooks\/no-echo-hello/);
  } finally {
    await bridge.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("preserves warn additionalContext and reloads policy while warm", async () => {
  const binary = resolveLawgiverBinary();
  const { root, plainDir } = createFixtureWorkspace();
  const bridge = createLawgiverBridge({
    binary,
    cwd: root,
    lawsDir: path.join(root, ".lawgiver", "laws"),
    idleTimeoutMs: 30_000,
  });

  try {
    fs.writeFileSync(
      path.join(root, ".lawgiver", "laws", "warn.dl"),
      [
        "@law hooks/warn-echo",
        "@severity warning",
        "@decision warn",
        '@message "Consider avoiding echo warn-me."',
        '@context "Use structured output instead."',
        "@lang hook",
        'violation("<hook>", 1, 1, Cmd) :- hook_command(_, Cmd), contains(Cmd, "warn-me").',
        "",
      ].join("\n"),
    );

    const warned = await bridge.preToolUse({
      toolName: "powershell",
      workingDirectory: plainDir,
      toolArgs: { command: "echo warn-me" },
    });
    assert.equal(warned?.permissionDecision, "allow");
    assert.match(warned?.additionalContext ?? "", /hooks\/warn-echo/);
    assert.match(warned?.additionalContext ?? "", /Use structured output instead/);
    assert.equal(bridge.isRunning(), true);

    fs.writeFileSync(
      path.join(root, ".lawgiver", "laws", "hot.dl"),
      [
        "@law hooks/hot-deny",
        "@severity error",
        '@message "The updated policy denies this command."',
        "@lang hook",
        'violation("<hook>", 1, 1, Cmd) :- hook_command(_, Cmd), contains(Cmd, "hot-trigger").',
        "",
      ].join("\n"),
    );

    const payload = {
      toolName: "powershell",
      workingDirectory: plainDir,
      toolArgs: { command: "echo hot-trigger" },
    };
    const deadline = Date.now() + 5_000;
    let updated = await bridge.preToolUse(payload);
    while (updated === undefined && Date.now() < deadline) {
      await delay(20);
      updated = await bridge.preToolUse(payload);
    }
    assert.equal(updated?.permissionDecision, "deny");
    assert.match(updated?.permissionDecisionReason ?? "", /hooks\/hot-deny/);
    assert.equal(bridge.isRunning(), true);

    const post = await bridge.postToolUse({
      toolName: "powershell",
      workingDirectory: plainDir,
      toolArgs: { command: "cargo test" },
    });
    assert.equal(post, undefined);
  } finally {
    await bridge.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("retires a timed-out child before sending the next request", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "lawgiver-ext-timeout-"));
  const stateFile = path.join(root, "runs.txt");
  const mockServer = path.join(root, "mock-lawgiver.mjs");
  fs.writeFileSync(
    mockServer,
    `
import fs from "node:fs";
import readline from "node:readline";
const stateFile = ${JSON.stringify(stateFile)};
const runIdx = fs.existsSync(stateFile) ? fs.readFileSync(stateFile, "utf8").trim().split("\\n").filter(Boolean).length : 0;
fs.appendFileSync(stateFile, "run\\n");
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const req = JSON.parse(line);
  if (req.toolArgs?.command === "ready") {
    process.stdout.write(JSON.stringify({ permissionDecision: "allow" }) + "\\n");
    return;
  }
  if (runIdx !== 0) {
    const decision = req.toolArgs?.command === "must-deny"
      ? { permissionDecision: "deny", permissionDecisionReason: "fresh-child-deny" }
      : { permissionDecision: "allow" };
    process.stdout.write(JSON.stringify(decision) + "\\n");
  }
});
`,
  );

  const bridge = createLawgiverBridge({
    binary: process.execPath,
    spawnArgs: [mockServer],
    cwd: os.tmpdir(),
    idleTimeoutMs: 0,
  });

  try {
    const warmup = await bridge.preToolUse({
      toolName: "powershell",
      toolArgs: { command: "ready" },
    });
    assert.equal(warmup, undefined);
    assert.equal(bridge.isRunning(), true);

    t.mock.timers.enable({ apis: ["setTimeout"] });
    const pending = bridge.preToolUse({
      toolName: "powershell",
      toolArgs: { command: "hang-once" },
    });
    t.mock.timers.runAll();
    t.mock.timers.reset();
    const timedOut = await pending;
    assert.equal(timedOut?.permissionDecision, "deny");
    assert.match(timedOut?.permissionDecisionReason ?? "", /timed out/i);
    assert.equal(bridge.isRunning(), false);

    const second = await bridge.preToolUse({
      toolName: "powershell",
      toolArgs: { command: "must-deny" },
    });
    assert.equal(second?.permissionDecision, "deny");
    assert.equal(second?.permissionDecisionReason, "fresh-child-deny");
  } finally {
    await bridge.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});
