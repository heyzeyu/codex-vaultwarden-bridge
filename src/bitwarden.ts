import { binaryStatus, runCommand } from "./cli.js";
import { normalizeServer } from "./profile.js";
import { redact } from "./redact.js";

export interface BwStatus {
  available: boolean;
  binary?: string;
  version?: string;
  server?: string;
  status?: "unauthenticated" | "locked" | "unlocked" | string;
  message?: string;
}

export interface BwSyncResult {
  status: "synced";
  message: string;
}

export interface VaultItemFilters {
  search?: string;
  folderId?: string;
  collectionId?: string;
  organizationId?: string;
  state?: "active" | "archived" | "trash";
}

export type VaultObject = "item" | "folder" | "org-collection";
export type VaultList = "items" | "folders" | "collections" | "organizations" | "org-collections" | "org-members";

export class BitwardenCli {
  constructor(private readonly env: NodeJS.ProcessEnv = process.env) {}

  async status(): Promise<BwStatus> {
    const binary = await binaryStatus("bw", this.env);
    if (!binary.available) {
      return {
        available: false,
        message:
          "Bitwarden CLI (bw) is not installed or not in PATH. Install it before using vault tools."
      };
    }

    const result = await runCommand("bw", ["status"], {
      env: this.env,
      timeoutMs: 5000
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

  async verifySelectedProfile(): Promise<void> {
    const expected = this.env.VAULTWARDEN_BRIDGE_PROFILE_SERVER;
    if (!expected) return;
    const status = await this.runJson(["status"], 5000) as { serverUrl?: string; status?: string };
    if (typeof status.serverUrl !== "string" || normalizeServer(status.serverUrl) !== expected) {
      throw new Error("The CLI server does not match the local Vaultwarden profile. Run the local connection command.");
    }
    if (status.status !== "unlocked") {
      throw new Error("The Vaultwarden CLI needs a fresh sign-in or unlock. Run the local connection command.");
    }
  }

  async configureServer(serverUrl: string): Promise<{ serverUrl: string; stderr: string }> {
    const expected = this.env.VAULTWARDEN_BRIDGE_PROFILE_SERVER;
    if (expected && normalizeServer(serverUrl) !== expected) {
      throw new Error("Use the local connection command to select a different Vaultwarden profile.");
    }
    const result = await runCommand("bw", ["config", "server", serverUrl], {
      env: this.env,
      timeoutMs: 10000
    });
    assertSuccess(result, "bw config server");
    return { serverUrl, stderr: redact(result.stderr.trim()) };
  }

  async loginWithApiKey(): Promise<{ status: string; message: string }> {
    const result = await runCommand("bw", ["login", "--apikey"], {
      env: this.env,
      timeoutMs: 20000
    });
    assertSuccess(result, "bw login --apikey");
    return {
      status: "login_invoked",
      message:
        "bw login --apikey completed. If the vault is locked, run bw unlock locally and expose BW_SESSION to Codex."
    };
  }

  async sync(): Promise<BwSyncResult> {
    const result = await runCommand("bw", ["sync"], {
      env: this.env,
      timeoutMs: 30000
    });
    assertSuccess(result, "bw sync");
    return {
      status: "synced",
      message: redact(result.stdout || result.stderr).trim() || "Vault synchronized."
    };
  }

  async listItems(search?: string): Promise<unknown[]> {
    return this.list("items", { search });
  }

  async list(object: VaultList, filters: VaultItemFilters = {}): Promise<unknown[]> {
    const args = ["list", object];
    if (filters.search) args.push(`--search=${filters.search}`);
    if (filters.folderId) args.push("--folderid", filters.folderId);
    if (filters.collectionId) args.push("--collectionid", filters.collectionId);
    if (filters.organizationId) args.push("--organizationid", filters.organizationId);
    if (object === "items" && filters.state === "trash") {
      const ordinary = await this.runList([...args, "--trash"]);
      const archived = await this.runList([...args, "--trash", "--archived"]);
      const seen = new Set(ordinary.map((entry) => (entry as { id?: unknown }).id));
      return ordinary.concat(archived.filter((entry) => !seen.has((entry as { id?: unknown }).id)));
    }
    if (filters.state === "archived") args.push("--archived");
    return this.runList(args);
  }

  private async runList(args: string[]): Promise<unknown[]> {
    const result = await this.runJson(args, 30000);
    if (!Array.isArray(result)) {
      throw new Error(`Bitwarden did not return a ${args[1]} list.`);
    }
    return result;
  }

  async getItem(itemId: string): Promise<unknown> {
    return this.runJson(["get", "item", itemId], 30000);
  }

  async getObject(object: VaultObject, id: string, organizationId?: string): Promise<unknown> {
    return this.runJson(["get", object, id, ...organizationOption(organizationId)], 30000);
  }

  async getTemplate(object: VaultObject): Promise<unknown> {
    return this.runJson(["get", "template", object], 10000);
  }

  async createObject(object: VaultObject, data: unknown, organizationId?: string): Promise<unknown> {
    return this.runJson(["create", object, ...organizationOption(organizationId)], 30000, encode(data));
  }

  async editObject(object: VaultObject, id: string, data: unknown, organizationId?: string): Promise<unknown> {
    return this.runJson(["edit", object, id, ...organizationOption(organizationId)], 30000, encode(data));
  }

  async setItemCollections(id: string, organizationId: string, collectionIds: string[]): Promise<void> {
    await this.run(["edit", "item-collections", id, "--organizationid", organizationId], 30000, encode(collectionIds));
  }

  async moveItemToOrganization(id: string, organizationId: string, collectionIds: string[]): Promise<void> {
    await this.run(["move", id, organizationId], 30000, encode(collectionIds));
  }

  async changeItemState(action: "delete" | "restore" | "archive", id: string, permanent = false): Promise<void> {
    await this.run([action, "item", id, ...(permanent ? ["--permanent"] : [])], 30000);
  }

  async deleteObject(object: "folder" | "org-collection", id: string, organizationId?: string): Promise<void> {
    await this.run(["delete", object, id, ...organizationOption(organizationId)], 30000);
  }

  async addAttachment(itemId: string, path: string): Promise<void> {
    await this.run(["create", "attachment", "--itemid", itemId, "--file", path], 120000);
  }

  async saveAttachment(itemId: string, attachmentId: string, path: string): Promise<void> {
    await this.run(["get", "attachment", attachmentId, "--itemid", itemId, "--output", path], 120000);
  }

  async deleteAttachment(itemId: string, attachmentId: string): Promise<void> {
    await this.run(["delete", "attachment", attachmentId, "--itemid", itemId], 30000);
  }

  private async runJson(args: string[], timeoutMs: number, input?: string): Promise<unknown> {
    const stdout = await this.run(args, timeoutMs, input);
    try {
      return JSON.parse(stdout);
    } catch {
      throw new Error("Bitwarden returned an unexpected response format.");
    }
  }

  private async run(args: string[], timeoutMs: number, input?: string): Promise<string> {
    const result = await runCommand("bw", args, {
      env: this.env,
      timeoutMs,
      input
    });
    const label = args[0] === "move" ? "bw move" : `bw ${args.slice(0, 2).join(" ")}`;
    assertSuccess(result, label);
    return result.stdout;
  }
}

function encode(data: unknown): string {
  return Buffer.from(JSON.stringify(data), "utf8").toString("base64");
}

function organizationOption(id?: string): string[] {
  return id ? ["--organizationid", id] : [];
}

function assertSuccess(
  result: { exitCode: number | null; stdout: string; stderr: string },
  label: string
): void {
  if (result.exitCode !== 0) {
    const message = `${result.stderr}\n${result.stdout}`;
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
