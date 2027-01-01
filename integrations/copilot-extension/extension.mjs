import { joinSession } from "@github/copilot-sdk/extension";
import { createLawgiverBridge } from "./copilot-lawgiver-bridge.mjs";

const bridge = createLawgiverBridge({
  binary: "lawgiver",
  cwd: process.cwd(),
});

const shutdown = () => {
  void bridge.close();
};
process.once("exit", shutdown);
process.once("SIGINT", shutdown);
process.once("SIGTERM", shutdown);

const session = await joinSession({
  tools: [],
  onPermissionRequest: async (request) => bridge.permissionRequest(request),
  hooks: {
    onPreToolUse: async (input) => bridge.preToolUse(input),
    onPostToolUse: async (input) => bridge.postToolUse(input),
    onSessionStart: async (input) => bridge.sessionStart(input),
  },
});

await session.log("Lawgiver hook stream active (`lawgiver hook -S -p <laws-dir>`)", { ephemeral: true });
