import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

export function profileRoot(env: NodeJS.ProcessEnv) {
  return env.VAULTWARDEN_BRIDGE_PROFILE_ROOT || join(homedir(), "Library", "Application Support", "Codex Vaultwarden Bridge");
}

export function normalizeServer(value: string): string {
  const url = new URL(value);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new Error("The Vaultwarden profile requires an HTTPS server URL without credentials, query, or fragment.");
  }
  return url.href.replace(/\/+$/, "");
}

export function profileEnvironment(env: NodeJS.ProcessEnv, url: string): NodeJS.ProcessEnv {
  const server = normalizeServer(url);
  const profileId = createHash("sha256").update(server).digest("hex").slice(0, 20);
  return {
    ...env,
    BITWARDENCLI_APPDATA_DIR: join(profileRoot(env), "profiles", profileId),
    VAULTWARDEN_BRIDGE_KEYCHAIN_SERVICE: `${env.VAULTWARDEN_BRIDGE_KEYCHAIN_SERVICE || "codex-vaultwarden-bridge"}:${profileId}`,
    VAULTWARDEN_BRIDGE_PROFILE_SERVER: server,
    BW_SERVER: server,
    BW_SESSION: undefined,
    BW_CLIENTID: undefined,
    BW_CLIENTSECRET: undefined
  };
}

export function loadProfileEnvironment(env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  let raw: string;
  try {
    raw = readFileSync(join(profileRoot(env), "active.json"), "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return env;
    throw error;
  }
  const profile = JSON.parse(raw);
  if (typeof profile.server !== "string") throw new Error("The Vaultwarden Bridge profile has no server URL.");
  return profileEnvironment(env, profile.server);
}
