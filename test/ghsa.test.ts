import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";

import type {
  BeforeAgentStartEventResult,
  ExtensionAPI,
  ExtensionContext,
} from "@earendil-works/pi-coding-agent";

import ghsaExtension from "../extensions/ghsa.ts";

const GHSA = "GHSA-2345-6789-CFGH";
const cwd = process.cwd();
const baseEvent = {
  type: "before_agent_start",
  systemPrompt: "",
  systemPromptOptions: { cwd },
};

function setup(t: TestContext) {
  // Accept both runtime event shapes; the dev dependency only types the legacy one.
  type StartHandler = (event: unknown, ctx: ExtensionContext) => Promise<BeforeAgentStartEventResult | void>;
  const on = t.mock.fn<(name: string, handler: StartHandler) => void>();
  const exec = t.mock.fn<ExtensionAPI["exec"]>(async () => ({
    stdout: JSON.stringify({ ghsa_id: GHSA, summary: "Example advisory" }),
    stderr: "",
    code: 0,
    killed: false,
  }));

  ghsaExtension({
    on,
    exec,
    registerCommand() {},
    registerMessageRenderer() {},
    registerTool() {},
  } as unknown as ExtensionAPI);

  const handler = on.mock.calls.find(({ arguments: [name] }) => name === "before_agent_start")?.arguments[1];
  assert.ok(handler);
  return { exec, start: (event: object) => handler({ ...baseEvent, ...event }, { cwd } as ExtensionContext) };
}

test("skips advisory auto-loading on custom-message turns without a prompt", async (t) => {
  const { exec, start } = setup(t);
  const result = await start({
    messageType: "custom",
    message: { role: "custom", customType: "example", content: GHSA, display: true, timestamp: 0 },
  });

  assert.equal(result, undefined);
  assert.equal(exec.mock.callCount(), 0);
});

for (const event of [{ prompt: GHSA }, { messageType: "user", prompt: GHSA }]) {
  test(`auto-loads advisories from ${event.messageType ? "tagged" : "legacy"} user prompts`, async (t) => {
    const { exec, start } = setup(t);
    const result = await start(event);

    assert.equal(exec.mock.callCount(), 1);
    const [command, args] = exec.mock.calls[0]!.arguments;
    assert.equal(command, "gh");
    assert.equal(args.at(-1), `advisories/${GHSA}`);
    assert.equal(result?.message?.customType, "ghsa-advisory");
  });
}
