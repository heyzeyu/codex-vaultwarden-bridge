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
});
