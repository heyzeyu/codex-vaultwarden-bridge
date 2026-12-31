#!/usr/bin/env node

// src/connect.ts
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { homedir as homedir2 } from "node:os";
import { delimiter, join as join2 } from "node:path";
import { createInterface } from "node:readline/promises";

// src/cli.ts
import { spawn } from "node:child_process";
async function runCommand(command, args = [], options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: { ...process.env, ...options.env },
      stdio: ["pipe", "pipe", "pipe"]
    });
    const stdout = [];
    const stderr = [];
    let timedOut = false;
    const timer = options.timeoutMs && options.timeoutMs > 0 ? setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
    }, options.timeoutMs) : void 0;
    child.stdout.on("data", (chunk) => stdout.push(chunk));
    child.stderr.on("data", (chunk) => stderr.push(chunk));
    child.stdin.on("error", (error) => {
      if (error.code !== "EPIPE") reject(error);
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (timer) clearTimeout(timer);
      const result = {
        timedOut,
        exitCode: timedOut ? null : code,
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8") + (timedOut ? "\nCommand timed out." : "")
      };
      resolve(result);
    });
    child.stdin.end(options.input);
  });
}
async function binaryStatus(binary, env) {
  const located = await runCommand("which", [binary], { env, timeoutMs: 3e3 });
  if (located.exitCode !== 0) {
    return { binary, available: false };
  }
  const version = await runCommand(binary, ["--version"], { env, timeoutMs: 3e3 });
  return {
    binary,
    available: true,
    path: located.stdout.trim(),
    version: version.exitCode === 0 ? version.stdout.trim() : void 0
  };
}

// src/profile.ts
import { createHash } from "node:crypto";
import { homedir } from "node:os";
import { join } from "node:path";
function profileRoot(env) {
  return env.VAULTWARDEN_BRIDGE_PROFILE_ROOT || join(homedir(), "Library", "Application Support", "Codex Vaultwarden Bridge");
}
function normalizeServer(value) {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new Error("The Vaultwarden profile requires an HTTPS server URL without credentials, query, or fragment.");
  }
  return url.href.replace(/\/+$/, "");
}
function profileEnvironment(env, url) {
  const server = normalizeServer(url);
  const profileId = createHash("sha256").update(server).digest("hex").slice(0, 20);
  return {
    ...env,
    BITWARDENCLI_APPDATA_DIR: join(profileRoot(env), "profiles", profileId),
    VAULTWARDEN_BRIDGE_KEYCHAIN_SERVICE: `${env.VAULTWARDEN_BRIDGE_KEYCHAIN_SERVICE || "codex-vaultwarden-bridge"}:${profileId}`,
    VAULTWARDEN_BRIDGE_PROFILE_SERVER: server,
    BW_SERVER: server,
    BW_SESSION: void 0,
    BW_CLIENTID: void 0,
    BW_CLIENTSECRET: void 0
  };
}

// src/redact.ts
var PRIVATE_KEY_BLOCK = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
var COMMON_TOKEN = /\b(?:sk-[A-Za-z0-9_-]{16,}|[A-Za-z0-9_=-]{32,}\.[A-Za-z0-9_=-]{16,}\.[A-Za-z0-9_=-]{16,})\b/g;
function redact(text) {
  return text.replace(PRIVATE_KEY_BLOCK, "[REDACTED_PRIVATE_KEY]").replace(COMMON_TOKEN, "[REDACTED_TOKEN]");
}

// src/bitwarden.ts
var BitwardenCli = class {
  constructor(env = process.env) {
    this.env = env;
  }
  env;
  async status() {
    const binary = await binaryStatus("bw", this.env);
    if (!binary.available) {
      return {
        available: false,
        message: "Bitwarden CLI (bw) is not installed or not in PATH. Install it before using vault tools."
      };
    }
    const result = await runCommand("bw", ["status"], {
      env: this.env,
      timeoutMs: 5e3
    });
    if (result.exitCode !== 0) {
      return {
        available: true,
        binary: binary.path,
        version: binary.version,
        message: redact(result.stderr || result.stdout)
      };
    }
    try {
      const parsed = JSON.parse(result.stdout);
      return {
        available: true,
        binary: binary.path,
        version: binary.version,
        server: parsed.serverUrl,
        status: parsed.status
      };
    } catch {
      return {
        available: true,
        binary: binary.path,
        version: binary.version,
        message: redact(result.stdout)
      };
    }
  }
  async verifySelectedProfile() {
    const expected = this.env.VAULTWARDEN_BRIDGE_PROFILE_SERVER;
    if (!expected) return;
    const status = await this.runJson(["status"], 5e3);
    if (typeof status.serverUrl !== "string" || normalizeServer(status.serverUrl) !== expected) {
      throw new Error("The CLI server does not match the local Vaultwarden profile. Run the local connection command.");
    }
    if (status.status !== "unlocked") {
      throw new Error("The Vaultwarden CLI needs a fresh sign-in or unlock. Run the local connection command.");
    }
  }
  async configureServer(serverUrl) {
    const expected = this.env.VAULTWARDEN_BRIDGE_PROFILE_SERVER;
    if (expected && normalizeServer(serverUrl) !== expected) {
      throw new Error("Use the local connection command to select a different Vaultwarden profile.");
    }
    const result = await runCommand("bw", ["config", "server", serverUrl], {
      env: this.env,
      timeoutMs: 1e4
    });
    assertSuccess(result, "bw config server");
    return { serverUrl, stderr: redact(result.stderr.trim()) };
  }
  async loginWithApiKey() {
    const result = await runCommand("bw", ["login", "--apikey"], {
      env: this.env,
      timeoutMs: 2e4
    });
    assertSuccess(result, "bw login --apikey");
    return {
      status: "login_invoked",
      message: "bw login --apikey completed. If the vault is locked, run bw unlock locally and expose BW_SESSION to Codex."
    };
  }
  async sync() {
    const result = await runCommand("bw", ["sync"], {
      env: this.env,
      timeoutMs: 3e4
    });
    assertSuccess(result, "bw sync");
    return {
      status: "synced",
      message: redact(result.stdout || result.stderr).trim() || "Vault synchronized."
    };
  }
  async listItems(search) {
    return this.list("items", { search });
  }
  async list(object, filters = {}) {
    const args = ["list", object];
    if (filters.search) args.push(`--search=${filters.search}`);
    if (filters.folderId) args.push("--folderid", filters.folderId);
    if (filters.collectionId) args.push("--collectionid", filters.collectionId);
    if (filters.organizationId) args.push("--organizationid", filters.organizationId);
    if (object === "items" && filters.state === "trash") {
      const ordinary = await this.runList([...args, "--trash"]);
      const archived = await this.runList([...args, "--trash", "--archived"]);
      const seen = new Set(ordinary.map((entry) => entry.id));
      return ordinary.concat(archived.filter((entry) => !seen.has(entry.id)));
    }
    if (filters.state === "archived") args.push("--archived");
    return this.runList(args);
  }
  async runList(args) {
    const result = await this.runJson(args, 3e4);
    if (!Array.isArray(result)) {
      throw new Error(`Bitwarden did not return a ${args[1]} list.`);
    }
    return result;
  }
  async getItem(itemId) {
    return this.runJson(["get", "item", itemId], 3e4);
  }
  async getObject(object, id, organizationId) {
    return this.runJson(["get", object, id, ...organizationOption(organizationId)], 3e4);
  }
  async getTemplate(object) {
    return this.runJson(["get", "template", object], 1e4);
  }
  async createObject(object, data, organizationId) {
    return this.runJson(["create", object, ...organizationOption(organizationId)], 3e4, encode(data));
  }
  async editObject(object, id, data, organizationId) {
    return this.runJson(["edit", object, id, ...organizationOption(organizationId)], 3e4, encode(data));
  }
  async setItemCollections(id, organizationId, collectionIds) {
    await this.run(["edit", "item-collections", id, "--organizationid", organizationId], 3e4, encode(collectionIds));
  }
  async moveItemToOrganization(id, organizationId, collectionIds) {
    await this.run(["move", id, organizationId], 3e4, encode(collectionIds));
  }
  async changeItemState(action, id, permanent = false) {
    await this.run([action, "item", id, ...permanent ? ["--permanent"] : []], 3e4);
  }
  async deleteObject(object, id, organizationId) {
    await this.run(["delete", object, id, ...organizationOption(organizationId)], 3e4);
  }
  async addAttachment(itemId, path) {
    await this.run(["create", "attachment", "--itemid", itemId, "--file", path], 12e4);
  }
  async saveAttachment(itemId, attachmentId, path) {
    await this.run(["get", "attachment", attachmentId, "--itemid", itemId, "--output", path], 12e4);
  }
  async deleteAttachment(itemId, attachmentId) {
    await this.run(["delete", "attachment", attachmentId, "--itemid", itemId], 3e4);
  }
  async runJson(args, timeoutMs, input) {
    const stdout = await this.run(args, timeoutMs, input);
    try {
      return JSON.parse(stdout);
    } catch {
      throw new Error("Bitwarden returned an unexpected response format.");
    }
  }
  async run(args, timeoutMs, input) {
    const result = await runCommand("bw", args, {
      env: this.env,
      timeoutMs,
      input
    });
    const label = args[0] === "move" ? "bw move" : `bw ${args.slice(0, 2).join(" ")}`;
    assertSuccess(result, label);
    return result.stdout;
  }
};
function encode(data) {
  return Buffer.from(JSON.stringify(data), "utf8").toString("base64");
}
function organizationOption(id) {
  return id ? ["--organizationid", id] : [];
}
function assertSuccess(result, label) {
  if (result.exitCode !== 0) {
    const message = `${result.stderr}
${result.stdout}`;
    if (/timed out|ETIMEDOUT|ECONNRESET/i.test(message)) {
      throw new Error(`${label} timed out. Sync and check the current vault state before retrying a write.`);
    }
    if (/unauthori[sz]ed|invalid_grant|\b401\b|not logged in|vault is locked|session key/i.test(message)) {
      throw new Error("The Vaultwarden CLI needs a fresh sign-in or unlock. Run the local connection command.");
    }
    if (/forbidden|\b403\b|read.only|permission/i.test(message)) {
      throw new Error("Vaultwarden denied this operation for the current account.");
    }
    if (/premium/i.test(message)) {
      throw new Error(`${label} requires a feature entitlement for this vault.`);
    }
    if (/\b404\b|not found|no item|no object/i.test(message)) {
      throw new Error(`${label} could not find the requested entry in the accessible vault.`);
    }
    if (/duplicate|conflict|\b409\b|out of date|revision|modified by/i.test(message)) {
      if (label === "bw sync") {
        throw new Error("Vault sync conflict. Check the selected profile and vault revision. Cached data may be stale. Do not retry writes.");
      }
      throw new Error(`${label} reported a conflict. Sync and compare the current item to the intended change before retrying.`);
    }
    throw new Error(`${label} failed. Check the selected profile and the account's permissions.`);
  }
}

// src/keychain.ts
var KEYCHAIN_SECRET_NAMES = [
  "BW_SERVER",
  "BW_CLIENTID",
  "BW_CLIENTSECRET",
  "BW_SESSION"
];
var DEFAULT_SERVICE = "codex-vaultwarden-bridge";
function keychainService(env = process.env) {
  return env.VAULTWARDEN_BRIDGE_KEYCHAIN_SERVICE || DEFAULT_SERVICE;
}
function isKeychainSupported(platform = process.platform) {
  return platform === "darwin";
}
async function readKeychainSecret(name, env = process.env) {
  const result = await runCommand(
    "security",
    ["find-generic-password", "-s", keychainService(env), "-a", name, "-w"],
    { timeoutMs: 5e3 }
  );
  if (result.exitCode === 0) {
    const value = result.stdout.replace(/\r?\n$/, "");
    return value || void 0;
  }
  if (isMissingKeychainItem(result)) {
    return void 0;
  }
  throw new Error(`Unable to read ${name} from macOS Keychain.`);
}
async function saveKeychainSecrets(values, env = process.env) {
  assertKeychainAvailable();
  const saved = [];
  for (const name of KEYCHAIN_SECRET_NAMES) {
    const value = values[name];
    if (!value) {
      continue;
    }
    const result = await runCommand(
      "security",
      ["add-generic-password", "-U", "-s", keychainService(env), "-a", name, "-w", value],
      { timeoutMs: 1e4 }
    );
    if (result.exitCode !== 0) {
      throw new Error(`Unable to save ${name} to macOS Keychain.`);
    }
    saved.push(name);
  }
  if (!saved.length) {
    throw new Error("No non-empty Keychain values were provided.");
  }
  return { service: keychainService(env), saved };
}
function isMissingKeychainItem(result) {
  const text = `${result.stderr}
${result.stdout}`.toLowerCase();
  return result.exitCode !== 0 && (text.includes("could not be found") || text.includes("the specified item could not be found") || text.includes("not found"));
}
function assertKeychainAvailable() {
  if (!isKeychainSupported()) {
    throw new Error("macOS Keychain is only available on Darwin/macOS hosts.");
  }
}

// src/connect.ts
function readPassword() {
  const result = spawnSync("/bin/bash", ["-c", `printf '\u4E3B\u5BC6\u7801\uFF08\u9690\u85CF\u8F93\u5165\uFF09 \u203A ' >/dev/tty; IFS= read -r -s password </dev/tty || exit 1; printf '\\n' >/dev/tty; printf '%s' "$password"`], {
    stdio: ["inherit", "pipe", "inherit"],
    encoding: "utf8"
  });
  if (result.status !== 0 || !result.stdout) throw new Error("\u6CA1\u6709\u8BFB\u5230\u4E3B\u5BC6\u7801\uFF0C\u8BF7\u4ECE\u672C\u673A\u7EC8\u7AEF\u91CD\u65B0\u8FD0\u884C\u3002");
  return result.stdout;
}
async function activate(root, server) {
  const temporary = await mkdtemp(join2(root, ".activate-"));
  try {
    const candidate = join2(temporary, "active.json");
    await writeFile(candidate, `${JSON.stringify({ server })}
`, { mode: 384, flag: "wx" });
    await rename(candidate, join2(root, "active.json"));
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}
async function connect() {
  const requested = process.argv[2];
  if (!requested) throw new Error("\u7528\u6CD5 node mcp/connect.mjs https://\u4F60\u7684-vaultwarden-\u5730\u5740");
  if (!process.stdin.isTTY) throw new Error("\u8BF7\u5728\u672C\u673A\u7EC8\u7AEF\u8FD0\u884C\u8FDE\u63A5\u7A0B\u5E8F\u3002");
  if (process.platform !== "darwin") throw new Error("\u6B64\u8FDE\u63A5\u7A0B\u5E8F\u4F7F\u7528 macOS \u94A5\u5319\u4E32\uFF0C\u8BF7\u5728 Mac \u4E0A\u8FD0\u884C\u3002");
  const server = normalizeServer(requested);
  const baseEnv = { ...process.env, PATH: `${process.env.PATH || ""}${delimiter}${join2(homedir2(), ".local", "bin")}` };
  const env = profileEnvironment(baseEnv, server);
  const root = profileRoot(baseEnv);
  await mkdir(env.BITWARDENCLI_APPDATA_DIR, { recursive: true, mode: 448 });
  const savedSession = await readKeychainSecret("BW_SESSION", env);
  if (savedSession) {
    const cli2 = new BitwardenCli({ ...env, BW_SESSION: savedSession });
    try {
      const current = await cli2.status();
      if (current.status === "unlocked" && current.server && normalizeServer(current.server) === server) {
        await cli2.sync();
        await activate(root, server);
        console.log(`Vaultwarden Bridge \u5DF2\u8FDE\u63A5 ${server}`);
        return;
      }
    } catch {
    }
  }
  const cli = new BitwardenCli(env);
  const status = await cli.status();
  if (!status.available || !status.status) throw new Error("Bitwarden CLI \u65E0\u6CD5\u8BFB\u53D6\u8FD9\u4E2A\u8FDE\u63A5\u914D\u7F6E\u3002");
  const firstLogin = status.status === "unauthenticated";
  if (firstLogin) {
    await cli.configureServer(server);
  } else if (!status.server || normalizeServer(status.server) !== server) {
    throw new Error("\u672C\u673A\u8FDE\u63A5\u914D\u7F6E\u4E0E\u76EE\u6807 Vaultwarden \u5730\u5740\u4E0D\u4E00\u81F4\u3002");
  }
  let email;
  if (firstLogin) {
    const prompt = createInterface({ input: process.stdin, output: process.stderr });
    try {
      email = (await prompt.question("\u65B0\u4FDD\u9669\u5E93\u90AE\u7BB1 \u203A ")).trim();
    } finally {
      prompt.close();
    }
    if (!email || email.startsWith("-") || /[\s\0]/.test(email)) throw new Error("\u8BF7\u8F93\u5165\u6709\u6548\u7684\u90AE\u7BB1\u5730\u5740\u3002");
  }
  const password = readPassword();
  const passwordVariable = "VAULTWARDEN_BRIDGE_INTERACTIVE_PASSWORD";
  const auth = spawnSync("bw", [email ? "login" : "unlock", "--raw", "--passwordenv", passwordVariable, ...email ? [email] : []], {
    stdio: ["inherit", "pipe", "inherit"],
    encoding: "utf8",
    env: { ...env, [passwordVariable]: password }
  });
  const session = auth.stdout?.trim();
  if (auth.status !== 0 || !session || !/^[A-Za-z0-9+/_=-]{32,}$/.test(session)) {
    throw new Error("\u767B\u5F55\u6216\u89E3\u9501\u672A\u5B8C\u6210\uFF0C\u8BF7\u68C0\u67E5\u65B0\u4FDD\u9669\u5E93\u7684\u767B\u5F55\u4FE1\u606F\u540E\u91CD\u8BD5\u3002");
  }
  const connected = new BitwardenCli({ ...env, BW_SESSION: session });
  const confirmation = await connected.status();
  if (confirmation.status !== "unlocked" || !confirmation.server || normalizeServer(confirmation.server) !== server) {
    throw new Error("Bitwarden CLI \u672A\u80FD\u786E\u8BA4\u65B0\u4FDD\u9669\u5E93\u5DF2\u89E3\u9501\u3002");
  }
  await connected.sync();
  await saveKeychainSecrets({ BW_SESSION: session }, env);
  await activate(root, server);
  console.log(`Vaultwarden Bridge \u5DF2\u8FDE\u63A5 ${server}`);
}
connect().catch((error) => {
  console.error(error instanceof Error ? error.message : "Vaultwarden \u8FDE\u63A5\u5931\u8D25\u3002");
  process.exitCode = 1;
});
