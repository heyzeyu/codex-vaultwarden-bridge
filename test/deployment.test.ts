import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import {
  buildDeploymentScript,
  createDeploymentPlan,
  deploymentConfirmation
} from "../src/deployment.js";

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

describe("atomic deployment planning", () => {
  it("binds confirmation to the artifact checksum and builds rollback steps", async () => {
    const directory = await mkdtemp(join(tmpdir(), "vault-deploy-test-"));
    tempDirectories.push(directory);
    const localPath = join(directory, "sub2api");
    await writeFile(localPath, "version-one");

    const firstPlan = await createDeploymentPlan(target, {
      localPath,
      remotePath: "/opt/sub2api/sub2api",
      service: "sub2api.service",
      healthcheckUrl: "http://127.0.0.1:18080/sub2api/health",
      owner: "sub2api",
      group: "sub2api"
    });
    const firstConfirmation = deploymentConfirmation(firstPlan);
    const script = buildDeploymentScript(firstPlan);

    expect(firstConfirmation).toMatch(/^deploy:US VPS:[a-f0-9]{12}$/);
    expect(script).toContain("sha256sum");
    expect(script).toContain("rollback=completed");
    expect(script).toContain("systemctl restart 'sub2api.service'");
    expect(script).toContain("curl -fsS");
    expect(script).toContain("mv -f \"$next\" \"$target\"");

    await writeFile(localPath, "version-two");
    const secondPlan = await createDeploymentPlan(target, {
      localPath,
      remotePath: "/opt/sub2api/sub2api",
      service: "sub2api.service"
    });
    expect(secondPlan.artifactSha256).not.toBe(firstPlan.artifactSha256);
    expect(deploymentConfirmation(secondPlan)).not.toBe(firstConfirmation);
  });

  it("rejects unsafe deployment paths and healthcheck credentials", async () => {
    const directory = await mkdtemp(join(tmpdir(), "vault-deploy-test-"));
    tempDirectories.push(directory);
    const localPath = join(directory, "artifact");
    await writeFile(localPath, "artifact");

    await expect(createDeploymentPlan(target, {
      localPath,
      remotePath: "/opt/app;reboot"
    })).rejects.toThrow(/absolute path/);
    await expect(createDeploymentPlan(target, {
      localPath,
      remotePath: "/opt/app",
      healthcheckUrl: "https://user:password@example.com/health"
    })).rejects.toThrow(/must not contain credentials/);
  });
});
