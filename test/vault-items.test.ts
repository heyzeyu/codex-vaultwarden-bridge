import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { profileEnvironment } from "../src/profile.js";
import { applyItemChanges, createItemTemplate, selectLocalValue, summarizeVaultItem } from "../src/vault-items.js";

describe("vault item maintenance", () => {
  it("preserves unsupplied login fields and excludes protected contents from tool summaries", async () => {
    const directory = await mkdtemp(join(tmpdir(), "vault-item-test-"));
    try {
      const path = join(directory, "changes.json");
      await writeFile(path, JSON.stringify({ notes: "synthetic note value", login: { username: "caller@example.invalid" } }));
      const original = {
        id: "example", type: 1, name: "Fixture", login: { password: "synthetic secret", fido2Credentials: [{ credentialId: "internal" }] },
        fields: [{ type: 1, name: "host", value: "hidden-credential" }]
      };
      const updated = await applyItemChanges(original, { data_file: path, favorite: true });
      expect(updated.login).toEqual({ ...original.login, username: "caller@example.invalid" });
      expect(updated.fields).toEqual(original.fields);
      const result = summarizeVaultItem(updated);
      expect(result).toMatchObject({ loginUsername: "[EMAIL]", loginCredentialConfigured: true, hasNotes: true, favorite: true });
      expect(result.sshHost).toBeUndefined();
      expect(JSON.stringify(result)).not.toMatch(/synthetic secret|synthetic note value|hidden-credential|caller@example|credentialId/);
      expect(selectLocalValue(updated, { field: "custom_field", name: "host" })).toBe("hidden-credential");
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

  it("sets the requested item type without keeping example template notes", () => {
    expect(createItemTemplate({ type: 1, notes: "Example notes" }, "secure_note", "Fixture")).toMatchObject({
      type: 2, name: "Fixture", notes: null, secureNote: { type: 0 }
    });
  });

  it("isolates selected profiles from the user's other CLI sessions", () => {
    const env = { BW_SESSION: "legacy", BW_CLIENTSECRET: "legacy", BITWARDENCLI_APPDATA_DIR: "/legacy" };
    const first = profileEnvironment(env, "https://vault.example/");
    const second = profileEnvironment(env, "https://other.example");
    expect(first).toMatchObject({ BW_SERVER: "https://vault.example", BW_SESSION: undefined, BW_CLIENTSECRET: undefined });
    expect(first.BITWARDENCLI_APPDATA_DIR).not.toBe(env.BITWARDENCLI_APPDATA_DIR);
    expect(first.VAULTWARDEN_BRIDGE_KEYCHAIN_SERVICE).not.toBe(second.VAULTWARDEN_BRIDGE_KEYCHAIN_SERVICE);
    expect(() => profileEnvironment(env, "http://vault.example/")).toThrow("requires an HTTPS server");
  });
});
