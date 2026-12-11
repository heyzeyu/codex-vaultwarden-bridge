import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";
import { createInterface } from "node:readline/promises";

import { BitwardenCli } from "./bitwarden.js";
import { readKeychainSecret, saveKeychainSecrets } from "./keychain.js";
import { normalizeServer, profileEnvironment, profileRoot } from "./profile.js";

function readPassword(): string {
  const result = spawnSync("/bin/bash", ["-c", "printf '主密码（隐藏输入） › ' >/dev/tty; IFS= read -r -s password </dev/tty || exit 1; printf '\\n' >/dev/tty; printf '%s' \"$password\""], {
    stdio: ["inherit", "pipe", "inherit"],
    encoding: "utf8"
  });
  if (result.status !== 0 || !result.stdout) throw new Error("没有读到主密码，请从本机终端重新运行。");
  return result.stdout;
}

async function activate(root: string, server: string): Promise<void> {
  const temporary = await mkdtemp(join(root, ".activate-"));
  try {
    const candidate = join(temporary, "active.json");
    await writeFile(candidate, `${JSON.stringify({ server })}\n`, { mode: 0o600, flag: "wx" });
    await rename(candidate, join(root, "active.json"));
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

async function connect(): Promise<void> {
  const requested = process.argv[2];
  if (!requested) throw new Error("用法 node mcp/connect.mjs https://你的-vaultwarden-地址");
  if (!process.stdin.isTTY) throw new Error("请在本机终端运行连接程序。");
  if (process.platform !== "darwin") throw new Error("此连接程序使用 macOS 钥匙串，请在 Mac 上运行。");

  const server = normalizeServer(requested);
  const baseEnv = { ...process.env, PATH: `${process.env.PATH || ""}${delimiter}${join(homedir(), ".local", "bin")}` };
  const env = profileEnvironment(baseEnv, server);
  const root = profileRoot(baseEnv);
  await mkdir(env.BITWARDENCLI_APPDATA_DIR!, { recursive: true, mode: 0o700 });

  const savedSession = await readKeychainSecret("BW_SESSION", env);
  if (savedSession) {
    const cli = new BitwardenCli({ ...env, BW_SESSION: savedSession });
    try {
      const current = await cli.status();
      if (current.status === "unlocked" && current.server && normalizeServer(current.server) === server) {
        await cli.sync();
        await activate(root, server);
        console.log(`Vaultwarden Bridge 已连接 ${server}`);
        return;
      }
    } catch {
      // A stale session can be replaced using the regular local sign-in flow below.
    }
  }

  const cli = new BitwardenCli(env);
  const status = await cli.status();
  if (!status.available || !status.status) throw new Error("Bitwarden CLI 无法读取这个连接配置。");
  const firstLogin = status.status === "unauthenticated";
  if (firstLogin) {
    await cli.configureServer(server);
  } else if (!status.server || normalizeServer(status.server) !== server) {
    throw new Error("本机连接配置与目标 Vaultwarden 地址不一致。");
  }

  let email: string | undefined;
  if (firstLogin) {
    const prompt = createInterface({ input: process.stdin, output: process.stderr });
    try {
      email = (await prompt.question("新保险库邮箱 › ")).trim();
    } finally {
      prompt.close();
    }
    if (!email || email.startsWith("-") || /[\s\0]/.test(email)) throw new Error("请输入有效的邮箱地址。");
  }

  const password = readPassword();
  const passwordVariable = "VAULTWARDEN_BRIDGE_INTERACTIVE_PASSWORD";
  const auth = spawnSync("bw", [email ? "login" : "unlock", "--raw", "--passwordenv", passwordVariable, ...(email ? [email] : [])], {
    stdio: ["inherit", "pipe", "inherit"],
    encoding: "utf8",
    env: { ...env, [passwordVariable]: password }
  });
  const session = auth.stdout?.trim();
  if (auth.status !== 0 || !session || !/^[A-Za-z0-9+/_=-]{32,}$/.test(session)) {
    throw new Error("登录或解锁未完成，请检查新保险库的登录信息后重试。");
  }

  const connected = new BitwardenCli({ ...env, BW_SESSION: session });
  const confirmation = await connected.status();
  if (confirmation.status !== "unlocked" || !confirmation.server || normalizeServer(confirmation.server) !== server) {
    throw new Error("Bitwarden CLI 未能确认新保险库已解锁。");
  }
  await connected.sync();
  await saveKeychainSecrets({ BW_SESSION: session }, env);
  await activate(root, server);
  console.log(`Vaultwarden Bridge 已连接 ${server}`);
}

connect().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : "Vaultwarden 连接失败。");
  process.exitCode = 1;
});
