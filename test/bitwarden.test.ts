import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../src/cli.js", () => ({
  binaryStatus: vi.fn(),
  runCommand: vi.fn()
}));

import { BitwardenCli } from "../src/bitwarden.js";
import { runCommand } from "../src/cli.js";

describe("Bitwarden CLI synchronization", () => {
  beforeEach(() => {
    vi.mocked(runCommand).mockReset();
  });

  it("reports a sync conflict without starting a retry", async () => {
    vi.mocked(runCommand).mockResolvedValue({ exitCode: 1, stdout: "", stderr: "409 conflict" });
    await expect(new BitwardenCli().sync()).rejects.toThrow(/sync conflict.*stale/);
    expect(runCommand).toHaveBeenCalledTimes(1);
  });

  it("syncs the local vault cache without returning secrets", async () => {
    vi.mocked(runCommand).mockResolvedValue({
      exitCode: 0,
      stdout: "Syncing complete.",
      stderr: ""
    });

    await expect(new BitwardenCli({ BW_SESSION: "hidden" }).sync()).resolves.toEqual({
      status: "synced",
      message: "Syncing complete."
    });
    expect(runCommand).toHaveBeenCalledWith("bw", ["sync"], expect.objectContaining({
      timeoutMs: 30000
    }));
  });

  it("passes item writes through stdin and does not return CLI errors containing input", async () => {
    const data = { login: { password: "synthetic-private-value" } };
    vi.mocked(runCommand).mockResolvedValue({ exitCode: 1, stdout: JSON.stringify(data), stderr: "error" });
    await expect(new BitwardenCli().createObject("item", data)).rejects.toThrow(/^bw create item failed\./);
    expect(runCommand).toHaveBeenCalledWith("bw", ["create", "item"], expect.objectContaining({
      input: Buffer.from(JSON.stringify(data)).toString("base64")
    }));
  });

  it("lists both ordinary and archived items in Trash", async () => {
    vi.mocked(runCommand)
      .mockResolvedValueOnce({ exitCode: 0, stderr: "", stdout: '[{"id":"simple"}]' })
      .mockResolvedValueOnce({ exitCode: 0, stderr: "", stdout: '[{"id":"archived"},{"id":"simple"}]' });
    await expect(new BitwardenCli().list("items", { state: "trash" })).resolves.toEqual([{ id: "simple" }, { id: "archived" }]);
    expect(runCommand).toHaveBeenNthCalledWith(2, "bw", ["list", "items", "--trash", "--archived"], expect.anything());
  });

  it("rejects a CLI profile configured for a different server", async () => {
    vi.mocked(runCommand).mockResolvedValue({ exitCode: 0, stderr: "", stdout: JSON.stringify({ serverUrl: "https://other.example", status: "unlocked" }) });
    const bw = new BitwardenCli({ VAULTWARDEN_BRIDGE_PROFILE_SERVER: "https://vault.example" });
    await expect(bw.verifySelectedProfile()).rejects.toThrow("does not match");
    expect(runCommand).toHaveBeenCalledTimes(1);
  });
});
