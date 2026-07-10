import { describe, expect, it } from "vitest";

import { discoverSshTargets } from "../src/discovery.js";

const policy = { allowedTag: "codex:ssh", requireTag: true };
const privateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----";

describe("SSH target discovery", () => {
  it("syncs and reports ready and blocked targets together", async () => {
    const result = await discoverSshTargets(
      {
        sync: async () => ({ status: "synced", message: "ok" }),
        listItems: async () => [
          {
            id: "ready",
            name: "Ready VPS",
            notes: "codex:ssh",
            sshKey: { privateKey }
          },
          {
            id: "blocked",
            name: "Blocked VPS",
            notes: "personal",
            sshKey: { privateKey }
          },
          { id: "login", name: "Not SSH", login: { username: "user" } }
        ]
      },
      policy,
      { query: "VPS" }
    );

    expect(result.sync).toEqual({ attempted: true, ok: true, message: "ok" });
    expect(result.targets).toHaveLength(2);
    expect(result.readyCount).toBe(1);
    expect(result.blockedCount).toBe(1);
    expect(result.targets[1]).toMatchObject({
      name: "Blocked VPS",
      allowed: false,
      blockedReason: expect.stringContaining("codex:ssh")
    });
  });

  it("continues with the local cache when sync fails", async () => {
    const result = await discoverSshTargets(
      {
        sync: async () => {
          throw new Error("network unavailable");
        },
        listItems: async () => []
      },
      policy
    );

    expect(result.sync).toEqual({
      attempted: true,
      ok: false,
      message: "network unavailable"
    });
    expect(result.guidance).toContain("No SSH key items matched");
  });
});
