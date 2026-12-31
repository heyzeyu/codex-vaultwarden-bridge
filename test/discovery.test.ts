import { describe, expect, it } from "vitest";

import { discoverSshTargets } from "../src/discovery.js";

const privateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----";

describe("SSH target discovery", () => {
  it("syncs and reports all SSH targets as ready", async () => {
    const result = await discoverSshTargets(
      {
        sync: async () => ({ status: "synced", message: "ok" }),
        listItems: async () => [
          {
            id: "ready",
            name: "Ready VPS",
            notes: "production server",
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
      { query: "VPS" }
    );

    expect(result.sync).toEqual({ attempted: true, ok: true, message: "ok" });
    expect(result.targets).toHaveLength(2);
    expect(result.readyCount).toBe(2);
    expect(result.blockedCount).toBe(0);
    expect(result.targets[1]).toMatchObject({
      name: "Blocked VPS",
      allowed: true
    });
  });

  it("continues with the local cache when sync fails", async () => {
    const result = await discoverSshTargets(
      {
        sync: async () => {
          throw new Error("network unavailable");
        },
        listItems: async () => []
      }
    );

    expect(result.sync).toEqual({
      attempted: true,
      ok: false,
      message: "network unavailable"
    });
    expect(result.guidance).toContain("No SSH key items matched");
    expect(result.guidance).toContain("stale");
  });
});
