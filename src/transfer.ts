import { access, rm, stat } from "node:fs/promises";
import { basename, resolve } from "node:path";

import { runCommand, type CommandResult, type RunCommandOptions } from "./cli.js";
import { redact } from "./redact.js";
import { writeTemporaryPrivateKey } from "./ssh.js";
import type { SshTarget } from "./vault.js";

type CommandRunner = (
  command: string,
  args?: string[],
  options?: RunCommandOptions
) => Promise<CommandResult>;

export interface TransferOptions {
  overwrite?: boolean;
  timeoutMs?: number;
}

export interface TransferResult {
  alias: string;
  host: string;
  direction: "upload" | "download";
  files: string[];
  destination: string;
  output: string;
}

export async function uploadFiles(
  target: SshTarget,
  localPaths: string[],
  remoteDirectory: string,
  options: TransferOptions = {},
  runner: CommandRunner = runCommand
): Promise<TransferResult> {
  validateTransferCount(localPaths);
  const directory = validateRemotePath(remoteDirectory, "remote directory");
  const absolutePaths: string[] = [];
  const fileNames: string[] = [];
  for (const localPath of localPaths) {
    const absolutePath = resolve(localPath);
    const details = await stat(absolutePath);
    if (!details.isFile()) {
      throw new Error(`Upload source is not a regular file: ${absolutePath}`);
    }
    const fileName = basename(absolutePath);
    validateSafeFileName(fileName);
    absolutePaths.push(absolutePath);
    fileNames.push(fileName);
  }

  const keyPath = await writeTemporaryPrivateKey(target.privateKey);
  try {
    if (!options.overwrite) {
      const remotePaths = fileNames.map((name) => joinRemote(directory, name));
      const check = remotePaths.map((path) => `[ ! -e ${shellQuote(path)} ]`).join(" && ");
      const result = await runner("ssh", [
        ...sshIdentityArgs(target, keyPath),
        `${target.user}@${target.host}`,
        check
      ], { timeoutMs: options.timeoutMs ?? 30000 });
      if (result.exitCode !== 0) {
        throw new Error("Upload destination already contains one or more files. Set overwrite=true to replace them.");
      }
    }

    const destination = `${target.user}@${target.host}:${ensureTrailingSlash(directory)}`;
    const result = await runner("scp", [
      ...scpIdentityArgs(target, keyPath),
      ...absolutePaths,
      destination
    ], { timeoutMs: options.timeoutMs ?? 300000 });
    assertTransferSuccess(result, "scp upload");
    return {
      alias: target.alias,
      host: target.host,
      direction: "upload",
      files: fileNames,
      destination: directory,
      output: redact(result.stdout || result.stderr).trim()
    };
  } finally {
    await rm(keyPath, { force: true });
  }
}

export async function uploadFileToPath(
  target: SshTarget,
  localPath: string,
  remotePath: string,
  options: Pick<TransferOptions, "timeoutMs"> = {},
  runner: CommandRunner = runCommand
): Promise<TransferResult> {
  const absolutePath = resolve(localPath);
  const details = await stat(absolutePath);
  if (!details.isFile()) {
    throw new Error(`Upload source is not a regular file: ${absolutePath}`);
  }
  const destinationPath = validateRemotePath(remotePath, "remote path");
  const keyPath = await writeTemporaryPrivateKey(target.privateKey);
  try {
    const result = await runner("scp", [
      ...scpIdentityArgs(target, keyPath),
      absolutePath,
      `${target.user}@${target.host}:${destinationPath}`
    ], { timeoutMs: options.timeoutMs ?? 300000 });
    assertTransferSuccess(result, "scp upload");
    return {
      alias: target.alias,
      host: target.host,
      direction: "upload",
      files: [basename(absolutePath)],
      destination: destinationPath,
      output: redact(result.stdout || result.stderr).trim()
    };
  } finally {
    await rm(keyPath, { force: true });
  }
}

export async function downloadFiles(
  target: SshTarget,
  remotePaths: string[],
  localDirectory: string,
  options: TransferOptions = {},
  runner: CommandRunner = runCommand
): Promise<TransferResult> {
  validateTransferCount(remotePaths);
  const destinationDirectory = resolve(localDirectory);
  const destinationDetails = await stat(destinationDirectory);
  if (!destinationDetails.isDirectory()) {
    throw new Error(`Download destination is not a directory: ${destinationDirectory}`);
  }
  const safeRemotePaths = remotePaths.map((path) => validateRemotePath(path, "remote path"));
  const fileNames = safeRemotePaths.map((path) => basename(path));
  fileNames.forEach(validateSafeFileName);
  if (!options.overwrite) {
    for (const fileName of fileNames) {
      try {
        await access(resolve(destinationDirectory, fileName));
        throw new Error(`Download destination already exists: ${fileName}`);
      } catch (error) {
        if (error instanceof Error && error.message.startsWith("Download destination already exists:")) {
          throw error;
        }
        if (!isMissingFileError(error)) {
          throw error;
        }
      }
    }
  }

  const keyPath = await writeTemporaryPrivateKey(target.privateKey);
  try {
    const sources = safeRemotePaths.map((path) => `${target.user}@${target.host}:${path}`);
    const result = await runner("scp", [
      ...scpIdentityArgs(target, keyPath),
      ...sources,
      destinationDirectory
    ], { timeoutMs: options.timeoutMs ?? 300000 });
    assertTransferSuccess(result, "scp download");
    return {
      alias: target.alias,
      host: target.host,
      direction: "download",
      files: fileNames,
      destination: destinationDirectory,
      output: redact(result.stdout || result.stderr).trim()
    };
  } finally {
    await rm(keyPath, { force: true });
  }
}

export function validateRemotePath(path: string, label: string): string {
  if (!path.startsWith("/") || !/^\/[A-Za-z0-9._~/-]+$/.test(path)) {
    throw new Error(`${label} must be an absolute path using only letters, numbers, '.', '_', '~', '-', and '/'.`);
  }
  if (path.split("/").includes("..")) {
    throw new Error(`${label} must not contain '..' path segments.`);
  }
  return path.replace(/\/$/, "") || "/";
}

export function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'"'"'`)}'`;
}

function validateTransferCount(paths: string[]): void {
  if (paths.length === 0 || paths.length > 20) {
    throw new Error("Provide between 1 and 20 files per transfer.");
  }
}

function validateSafeFileName(fileName: string): void {
  if (!/^[A-Za-z0-9._-]+$/.test(fileName) || fileName === "." || fileName === "..") {
    throw new Error(`File name is not safe for remote transfer: ${fileName}`);
  }
}

function sshIdentityArgs(target: SshTarget, keyPath: string): string[] {
  return [
    "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=accept-new",
    "-p", String(target.port),
    "-i", keyPath,
    "-o", "IdentitiesOnly=yes"
  ];
}

function scpIdentityArgs(target: SshTarget, keyPath: string): string[] {
  return [
    "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=accept-new",
    "-P", String(target.port),
    "-i", keyPath,
    "-o", "IdentitiesOnly=yes"
  ];
}

function joinRemote(directory: string, fileName: string): string {
  return directory === "/" ? `/${fileName}` : `${directory}/${fileName}`;
}

function ensureTrailingSlash(path: string): string {
  return path.endsWith("/") ? path : `${path}/`;
}

function assertTransferSuccess(result: CommandResult, label: string): void {
  if (result.exitCode !== 0) {
    throw new Error(`${label} failed: ${redact(result.stderr || result.stdout).trim()}`);
  }
}

function isMissingFileError(error: unknown): boolean {
  return Boolean(
    error &&
    typeof error === "object" &&
    "code" in error &&
    (error as { code?: string }).code === "ENOENT"
  );
}
