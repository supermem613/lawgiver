import { spawn } from "node:child_process";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

// Measured on Windows (release binary, 7 hook laws + ancestor_has):
// cold first call ~55 ms, warm p50 0.21 ms, warm p95 0.42 ms.
// 10_000 ms leaves generous headroom for cold startup or heavy disk I/O
// while still failing closed if the child hangs.
const DEFAULT_TIMEOUT_MS = 10_000;

// 30_000 ms spans active agent tool bursts at 0.2 ms warm speed, then exits
// cleanly between turns to release the Windows .exe lock and pick up edited
// .dl laws or new workspace marker files on the next burst.
const DEFAULT_IDLE_TIMEOUT_MS = 30_000;

function failClosedResponse(eventName, reason) {
  if (eventName === "PermissionRequest") {
    return { kind: "reject", feedback: reason };
  }
  if (eventName === "PostToolUse" || eventName === "SessionStart") {
    return { additionalContext: reason };
  }
  return {
    permissionDecision: "deny",
    permissionDecisionReason: reason,
  };
}

/**
 * Creates a persistent NDJSON stream bridge backed by `lawgiver hook -S -p <laws-dir>`.
 *
 * The child process starts lazily on the first request, retains parsed `.dl`
 * laws and `ancestor_has` filesystem probe caches across the session, and
 * exits cleanly when `close()` closes stdin.
 */
export function createLawgiverBridge(options = {}) {
  const binary = options.binary ?? "lawgiver";
  const cwd = options.cwd ?? process.cwd();
  const lawsDir = options.lawsDir ?? fileURLToPath(new URL("./laws", import.meta.url));
  const extraArgs = Array.isArray(options.extraArgs) ? options.extraArgs : [];
  const spawnArgs = Array.isArray(options.spawnArgs) ? options.spawnArgs : null;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;

  let child = null;
  let rl = null;
  let idleTimer = null;
  let stderrTail = "";
  const pending = [];

  function clearIdleTimer() {
    if (idleTimer !== null) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  }

  function scheduleIdleClose() {
    clearIdleTimer();
    if (idleTimeoutMs <= 0 || !child || pending.length > 0) {
      return;
    }
    idleTimer = setTimeout(() => {
      idleTimer = null;
      if (!child || pending.length > 0) {
        return;
      }
      // Detach before ending stdin so any concurrent request spawns a fresh child
      // instead of writing to a closing pipe.
      const proc = child;
      cleanupChild();
      try {
        proc.stdin.end();
      } catch {
        proc.kill();
      }
    }, idleTimeoutMs);
    idleTimer.unref?.();
  }

  function rejectAllPending(reason) {
    while (pending.length > 0) {
      const entry = pending.shift();
      clearTimeout(entry.timer);
      entry.resolve(failClosedResponse(entry.eventName, reason));
    }
  }

  function cleanupChild() {
    clearIdleTimer();
    if (rl) {
      rl.close();
      rl = null;
    }
    child = null;
  }

  function ensureChild() {
    if (child && !child.killed && child.exitCode === null) {
      return true;
    }

    stderrTail = "";
    const args = spawnArgs ?? ["-C", cwd, "hook", "-S", ...extraArgs, "-p", lawsDir];
    let proc;
    try {
      proc = spawn(binary, args, {
        cwd,
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      });
    } catch (err) {
      cleanupChild();
      rejectAllPending(`Lawgiver hook stream spawn failed (fail-closed): ${err.message}`);
      return false;
    }

    child = proc;
    proc.stdin.on("error", (err) => {
      if (child !== proc) {
        return;
      }
      retireChild(`Lawgiver hook stream stdin error (fail-closed): ${err.message}`);
    });
    proc.stderr.setEncoding("utf8");
    proc.stderr.on("data", (chunk) => {
      if (child === proc) {
        stderrTail = (stderrTail + chunk).slice(-1024);
      }
    });

    const procRl = readline.createInterface({ input: proc.stdout, crlfDelay: Infinity });
    rl = procRl;
    procRl.on("line", (line) => {
      if (child !== proc) {
        return;
      }
      const trimmed = line.trim();
      if (!trimmed) {
        return;
      }
      const entry = pending.shift();
      if (!entry) {
        return;
      }
      clearTimeout(entry.timer);
      try {
        entry.resolve(JSON.parse(trimmed));
      } catch (err) {
        entry.resolve(
          failClosedResponse(
            entry.eventName,
            `Lawgiver hook stream emitted invalid JSON (fail-closed): ${err.message}`,
          ),
        );
      }
      if (pending.length === 0) {
        scheduleIdleClose();
      }
    });

    proc.on("error", (err) => {
      if (child !== proc) {
        return;
      }
      cleanupChild();
      rejectAllPending(`Lawgiver hook stream error (fail-closed): ${err.message}`);
    });

    proc.on("exit", (code, signal) => {
      if (child !== proc) {
        return;
      }
      cleanupChild();
      if (pending.length > 0) {
        const detail = stderrTail.trim() ? ` (${stderrTail.trim()})` : "";
        rejectAllPending(
          `Lawgiver hook stream exited unexpectedly with code=${code} signal=${signal} (fail-closed)${detail}`,
        );
      }
    });

    return true;
  }

  function retireChild(reason) {
    const proc = child;
    cleanupChild();
    try {
      proc?.kill();
    } catch {
      // Child already exited.
    }
    rejectAllPending(reason);
  }

  function evaluate(payload, eventName) {
    return new Promise((resolve) => {
      clearIdleTimer();
      if (!ensureChild() || !child || !child.stdin.writable) {
        resolve(
          failClosedResponse(
            eventName,
            "Lawgiver hook stream is unavailable (fail-closed).",
          ),
        );
        return;
      }

      const envelope = { ...payload };
      if (!envelope.hookEventName && !envelope.hook_event_name && !envelope.event) {
        envelope.hookEventName = eventName;
      }

      const entry = {
        eventName,
        resolve,
        timer: setTimeout(() => {
          retireChild(
            `Lawgiver hook stream timed out after ${timeoutMs} ms (fail-closed).`,
          );
        }, timeoutMs),
      };
      pending.push(entry);

      try {
        child.stdin.write(`${JSON.stringify(envelope)}\n`);
      } catch (err) {
        retireChild(
          `Lawgiver hook stream write failed (fail-closed): ${err.message}`,
        );
      }
    });
  }

  async function preToolUse(input) {
    const decision = await evaluate(input ?? {}, "PreToolUse");
    if (decision?.permissionDecision === "allow") {
      if (decision?.additionalContext) {
        return {
          permissionDecision: "allow",
          additionalContext: decision.additionalContext,
        };
      }
      return undefined;
    }
    const out = {
      permissionDecision: decision?.permissionDecision ?? "deny",
      permissionDecisionReason:
        decision?.permissionDecisionReason ?? "Blocked by lawgiver hook law.",
    };
    if (decision?.additionalContext) {
      out.additionalContext = decision.additionalContext;
    }
    return out;
  }

  async function postToolUse(input) {
    const decision = await evaluate(input ?? {}, "PostToolUse");
    if (decision?.additionalContext) {
      return { additionalContext: decision.additionalContext };
    }
    return undefined;
  }

  async function sessionStart(input) {
    const decision = await evaluate(input ?? {}, "SessionStart");
    if (decision?.additionalContext) {
      return { additionalContext: decision.additionalContext };
    }
    return undefined;
  }

  async function permissionRequest(request) {
    const decision = await evaluate(request ?? {}, "PermissionRequest");
    if (decision?.kind === "no-result" || decision?.kind === "reject") {
      return decision;
    }
    if (decision?.permissionDecision === "allow") {
      return { kind: "no-result" };
    }
    return {
      kind: "reject",
      feedback:
        decision?.feedback
        ?? decision?.permissionDecisionReason
        ?? "Blocked by lawgiver hook law.",
    };
  }

  function close() {
    clearIdleTimer();
    return new Promise((resolve) => {
      if (!child) {
        resolve();
        return;
      }
      const proc = child;
      cleanupChild();
      proc.once("exit", () => resolve());
      try {
        proc.stdin.end();
      } catch {
        proc.kill();
        resolve();
      }
    });
  }

  function isRunning() {
    return Boolean(child && !child.killed && child.exitCode === null);
  }

  return {
    preToolUse,
    postToolUse,
    sessionStart,
    permissionRequest,
    isRunning,
    close,
  };
}
