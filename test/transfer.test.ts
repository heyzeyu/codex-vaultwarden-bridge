import { mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import { uploadFiles, validateRemotePath } from "../src/transfer.js";

const target = {
  alias: "US VPS",
  host: "example.com",
  user: "root",
  port: 22,
  privateKey: "temporary-test-key"
};
const tempDirectories: string[] = [];

afterEach(async () => {
  await Promise.all(tempDirectories.splice(0).map((path) => rm(path, { recursive: true, force: true })));
});

describe("secure file transfer", () => {
  it("uploads with a temporary identity and deletes it afterwards", async () => {
    const directory = await mkdtemp(join(tmpdir(), "vault-transfer-test-"));
    tempDirectories.push(directory);
    const localPath = join(directory, "artifact.bin");
    await writeFile(localPath, "artifact");
    const calls: Array<{ command: string; args: string[] }> = [];

    const result = await uploadFiles(
      target,
      [localPath],
      "/tmp/releases",
      {},
      async (command, args = []) => {
        calls.push({ command, args });
        return { exitCode: 0, stdout: "", stderr: "" };
      }
    );

    expect(calls.map((call) => call.command)).toEqual(["ssh", "scp"]);
    expect(result).toMatchObject({
      direction: "upload",
      files: ["artifact.bin"],
      destination: "/tmp/releases"
    });
    const identityIndex = calls[1]!.args.indexOf("-i");
    const identityPath = calls[1]!.args[identityIndex + 1]!;
    await expect(stat(identityPath)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("rejects shell metacharacters and parent traversal in remote paths", () => {
    expect(() => validateRemotePath("/tmp/releases;reboot", "remote path")).toThrow(/absolute path/);
    expect(() => validateRemotePath("/tmp/../root", "remote path")).toThrow(/must not contain/);
  });
});
