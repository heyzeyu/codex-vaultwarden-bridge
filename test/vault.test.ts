import { describe, expect, it } from "vitest";

import { extractSshTarget, summarizeItem } from "../src/vault.js";

describe("vault item helpers", () => {
  it("summarizes items without returning secret values", () => {
    const item = {
      id: "item-1",
      name: "HK VPS",
      notes: "production server",
      login: {
        username: "root",
        password: "never-return",
        uris: [{ uri: "ssh://203.0.113.37" }]
      },
      fields: [
        { name: "ssh_private_key", value: "secret-key" },
        { name: "port", value: "22" }
      ]
    };

    expect(summarizeItem(item)).toEqual({
      id: "item-1",
      name: "HK VPS",
      type: undefined,
      folderId: null,
      collectionIds: undefined,
      loginUsername: "root",
      uriHosts: ["203.0.113.37"],
      fieldNames: ["ssh_private_key", "port"],
      hasSshKey: true,
      allowed: true
    });
  });

  it("extracts SSH target details from custom fields", () => {
    const privateKey = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----";
    const target = extractSshTarget(
      {
        name: "HK VPS",
        notes: "production server",
        fields: [
          { name: "host", value: "203.0.113.37" },
          { name: "user", value: "root" },
          { name: "port", value: "22" },
          { name: "ssh_private_key", value: privateKey }
        ]
      }
    );

    expect(target).toMatchObject({
      alias: "HK VPS",
      host: "203.0.113.37",
      user: "root",
      port: 22,
      privateKey
    });
  });

  it("allows untagged SSH targets", () => {
    expect(
      summarizeItem({ id: "untagged", name: "Untagged VPS", sshKey: { privateKey: "secret" } })
    ).toMatchObject({ allowed: true, hasSshKey: true });
  });

  it("rejects SSH option injection through vault fields", () => {
    expect(() =>
      extractSshTarget(
        {
          name: "Unsafe VPS",
          notes: "production server",
          fields: [
            { name: "host", value: "-oProxyCommand=bad" },
            { name: "user", value: "root" },
            { name: "ssh_private_key", value: "secret" }
          ]
        }
      )
    ).toThrow(/unsafe SSH host/);
  });
});
