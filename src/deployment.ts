import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";
import { basename, dirname, resolve } from "node:path";

import { commandConfirmation, runSshCommand } from "./ssh.js";
import { shellQuote, uploadFileToPath, validateRemotePath } from "./transfer.js";
import { redact } from "./redact.js";
import type { SshTarget } from "./vault.js";

export interface DeploymentRequest {
  localPath: string;
  remotePath: string;
  backupDirectory?: string;
  service?: string;
  healthcheckUrl?: string;
  owner?: string;
  group?: string;
  mode?: string;
}

export interface DeploymentPlan {
  alias: string;
  host: string;
  localPath: string;
  artifactName: string;
  artifactBytes: number;
  artifactSha256: string;
  remotePath: string;
  stagingPath: string;
  backupDirectory: string;
  service?: string;
  healthcheckUrl?: string;
  owner?: string;
  group?: string;
  mode: string;
}

export interface DeploymentResult {
  plan: DeploymentPlan;
  exitCode: number | null;
  stdout: string;
  stderr: string;
}

export async function createDeploymentPlan(
  target: SshTarget,
  request: DeploymentRequest
): Promise<DeploymentPlan> {
  const localPath = resolve(request.localPath);
  const details = await stat(localPath);
  if (!details.isFile()) {
    throw new Error(`Deployment artifact is not a regular file: ${localPath}`);
  }
  const artifactName = basename(localPath);
  if (!/^[A-Za-z0-9._-]+$/.test(artifactName)) {
    throw new Error(`Deployment artifact has an unsafe file name: ${artifactName}`);
  }
  const remotePath = validateRemotePath(request.remotePath, "remote path");
  if (remotePath === "/") {
    throw new Error("remote path must point to a file, not '/'.");
  }
  const backupDirectory = validateRemotePath(
    request.backupDirectory ?? `${dirname(remotePath)}/backups`,
    "backup directory"
  );
  const service = validateOptionalName(request.service, "service");
  const owner = validateOptionalName(request.owner, "owner");
  const group = validateOptionalName(request.group, "group");
  const mode = request.mode ?? "0755";
  if (!/^0[0-7]{3}$/.test(mode)) {
    throw new Error("mode must be a four-digit octal value such as 0755 or 0644.");
  }
  const healthcheckUrl = validateHealthcheckUrl(request.healthcheckUrl);
  const artifactSha256 = await sha256File(localPath);
  const base = {
    alias: target.alias,
    host: target.host,
    localPath,
    artifactName,
    artifactBytes: details.size,
    artifactSha256,
    remotePath,
    backupDirectory,
    service,
    healthcheckUrl,
    owner,
    group,
    mode
  };
  const digest = createHash("sha256").update(JSON.stringify(base)).digest("hex").slice(0, 12);
  return {
    ...base,
    stagingPath: `/tmp/codex-vaultwarden-bridge-${digest}-${basename(remotePath)}`
  };
}

export function deploymentConfirmation(plan: DeploymentPlan): string {
  const digest = createHash("sha256").update(JSON.stringify(plan)).digest("hex").slice(0, 12);
  return `deploy:${plan.alias}:${digest}`;
}

export function buildDeploymentScript(plan: DeploymentPlan): string {
  const nextPath = `${plan.remotePath}.next-${plan.artifactSha256.slice(0, 12)}`;
  const installArgs = ["install", "-m", plan.mode];
  if (plan.owner) installArgs.push("-o", plan.owner);
  if (plan.group) installArgs.push("-g", plan.group);
  installArgs.push(plan.stagingPath, nextPath);
  const serviceRestart = plan.service
    ? `systemctl restart ${shellQuote(plan.service)}`
    : ":";
  const rollbackRestart = plan.service
    ? `systemctl restart ${shellQuote(plan.service)} || true`
    : ":";
  const healthcheck = plan.healthcheckUrl
    ? [
        "healthy=0",
        "attempt=1",
        "while [ \"$attempt\" -le 15 ]; do",
        `  if curl -fsS --max-time 5 -o /dev/null ${shellQuote(plan.healthcheckUrl)}; then healthy=1; break; fi`,
        "  sleep 2",
        "  attempt=$((attempt + 1))",
        "done",
        "[ \"$healthy\" -eq 1 ] || { echo 'healthcheck=failed'; exit 95; }"
      ].join("\n")
    : "healthcheck_skipped=1";

  return [
    "set -eu",
    `target=${shellQuote(plan.remotePath)}`,
    `staging=${shellQuote(plan.stagingPath)}`,
    `next=${shellQuote(nextPath)}`,
    `backup_dir=${shellQuote(plan.backupDirectory)}`,
    `expected_sha=${shellQuote(plan.artifactSha256)}`,
    "backup=''",
    "had_target=0",
    "deployed=0",
    "cleanup() { rm -f \"$staging\" \"$next\"; }",
    "rollback() {",
    "  if [ \"$deployed\" -eq 1 ]; then",
    "    if [ \"$had_target\" -eq 1 ]; then cp -p \"$backup\" \"$target\"; else rm -f \"$target\"; fi",
    `    ${rollbackRestart}`,
    "    echo 'rollback=completed'",
    "  fi",
    "}",
    "on_exit() { code=$?; if [ \"$code\" -ne 0 ]; then rollback; fi; cleanup; exit \"$code\"; }",
    "trap on_exit EXIT",
    "trap 'exit 129' HUP",
    "trap 'exit 130' INT",
    "trap 'exit 143' TERM",
    "actual_sha=$(sha256sum \"$staging\" | awk '{print $1}')",
    "[ \"$actual_sha\" = \"$expected_sha\" ] || { echo 'sha256=mismatch'; exit 91; }",
    "mkdir -p \"$backup_dir\"",
    "if [ -e \"$target\" ]; then",
    "  had_target=1",
    "  timestamp=$(date -u +%Y%m%dT%H%M%SZ)",
    "  backup=\"$backup_dir/$(basename \"$target\").$timestamp.bak\"",
    "  cp -p \"$target\" \"$backup\"",
    "fi",
    installArgs.map(shellQuote).join(" "),
    "mv -f \"$next\" \"$target\"",
    "deployed=1",
    serviceRestart,
    healthcheck,
    "deployed=0",
    "cleanup",
    "trap - EXIT HUP INT TERM",
    "echo 'deployment=completed'",
    "echo \"sha256=$actual_sha\"",
    "if [ -n \"$backup\" ]; then echo \"backup=$backup\"; fi"
  ].join("\n");
}

export async function deployArtifact(
  target: SshTarget,
  request: DeploymentRequest,
  confirm: string,
  timeoutMs = 300000
): Promise<DeploymentResult> {
  const plan = await createDeploymentPlan(target, request);
  const expected = deploymentConfirmation(plan);
  if (confirm !== expected) {
    throw new Error(`Deployment confirmation required. Expected: ${expected}`);
  }

  await uploadFileToPath(target, plan.localPath, plan.stagingPath, { timeoutMs });
  const command = buildDeploymentScript(plan);
  const result = await runSshCommand(target, command, {
    timeoutMs,
    confirm: commandConfirmation(target.alias, command)
  });
  if (result.exitCode !== 0) {
    const details = redact(result.stderr || result.stdout).trim();
    throw new Error(`Deployment failed after rollback handling: ${details || `exit code ${result.exitCode}`}`);
  }
  return {
    plan,
    exitCode: result.exitCode,
    stdout: result.stdout,
    stderr: result.stderr
  };
}

export async function sha256File(path: string): Promise<string> {
  return new Promise((resolveHash, reject) => {
    const hash = createHash("sha256");
    const stream = createReadStream(path);
    stream.on("error", reject);
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolveHash(hash.digest("hex")));
  });
}

function validateOptionalName(value: string | undefined, label: string): string | undefined {
  if (value === undefined) return undefined;
  if (!/^[A-Za-z0-9@_.-]+$/.test(value)) {
    throw new Error(`${label} contains unsupported characters.`);
  }
  return value;
}

function validateHealthcheckUrl(value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const url = new URL(value);
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("healthcheck URL must use http or https.");
  }
  if (url.username || url.password) {
    throw new Error("healthcheck URL must not contain credentials.");
  }
  return url.toString();
}
