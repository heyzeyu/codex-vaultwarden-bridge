import { spawn } from "node:child_process";

export interface CommandResult {
  timedOut?: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
}

export interface RunCommandOptions {
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  input?: string;
  timeoutMs?: number;
}

export async function runCommand(
  command: string,
  args: string[] = [],
  options: RunCommandOptions = {}
): Promise<CommandResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: { ...process.env, ...options.env },
      stdio: ["pipe", "pipe", "pipe"]
    });

    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let timedOut = false;

    const timer =
      options.timeoutMs && options.timeoutMs > 0
        ? setTimeout(() => {
            timedOut = true;
            child.kill("SIGTERM");
          }, options.timeoutMs)
        : undefined;

    child.stdout.on("data", (chunk: Buffer) => stdout.push(chunk));
    child.stderr.on("data", (chunk: Buffer) => stderr.push(chunk));
    child.stdin.on("error", (error: NodeJS.ErrnoException) => {
      if (error.code !== "EPIPE") reject(error);
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (timer) clearTimeout(timer);
      const result = {
        timedOut,
        exitCode: timedOut ? null : code,
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr:
          Buffer.concat(stderr).toString("utf8") +
          (timedOut ? "\nCommand timed out." : "")
      };
      resolve(result);
    });

    child.stdin.end(options.input);
  });
}

export async function binaryStatus(binary: string, env?: NodeJS.ProcessEnv): Promise<{
  binary: string;
  available: boolean;
  path?: string;
  version?: string;
}> {
  const located = await runCommand("which", [binary], { env, timeoutMs: 3000 });
  if (located.exitCode !== 0) {
    return { binary, available: false };
  }

  const version = await runCommand(binary, ["--version"], { env, timeoutMs: 3000 });
  return {
    binary,
    available: true,
    path: located.stdout.trim(),
    version: version.exitCode === 0 ? version.stdout.trim() : undefined
  };
}

