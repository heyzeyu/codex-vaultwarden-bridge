import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { afterEach, describe, expect, it, vi } from "vitest";

import { BitwardenCli } from "../src/bitwarden.js";
import { registerVaultTools } from "../src/vault-tools.js";

const organizationId = "49199ea3-7f24-436a-9296-12a0f5fc2a32";
const collectionId = "2e763c2c-07c1-4028-96e5-cc49c87863ae";
const memberId = "db43fe0f-bfaa-4652-949c-89d03e947bf1";
const groupId = "b0df59e6-1ec9-4fee-aa3c-5e737fa06cac";
const itemId = "8d81d83a-d01f-4fba-99b0-e1e4aa49b148";

async function openTools(bw: BitwardenCli) {
  const server = new McpServer({ name: "test", version: "1" });
  registerVaultTools(server, async () => bw, async (run) => {
    try {
      return { content: [{ type: "text", text: JSON.stringify(await run()) }] };
    } catch (error) {
      return { isError: true, content: [{ type: "text", text: error instanceof Error ? error.message : String(error) }] };
    }
  });
  const client = new Client({ name: "test", version: "1" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  return { client, server };
}

describe("vault MCP reads", () => {
  it("syncs first and exposes metadata without the raw CLI record", async () => {
    const bw = new BitwardenCli();
    const sync = vi.spyOn(bw, "sync").mockResolvedValue({ status: "synced", message: "complete" });
    const list = vi.spyOn(bw, "list").mockResolvedValue([{
      id: itemId, type: 1, name: "Lab login", notes: "fixture-notes",
      login: { username: "lab", password: "fixture-password", totp: "fixture-totp" },
      sshKey: { privateKey: "fixture-private" },
      fields: [{ name: "Other", value: "fixture-custom", type: 1 }]
    }]);
    const { client, server } = await openTools(bw);
    try {
      const result = await client.callTool({ name: "list_vault_items", arguments: { query: "Lab" } });
      expect(result.isError).not.toBe(true);
      expect(sync).toHaveBeenCalledBefore(list);
      expect(list).toHaveBeenCalledWith("items", { search: "Lab", state: "active" });
      const payload = JSON.stringify(result.content);
      expect(payload).toContain("Lab login");
      expect(payload).toContain("loginCredentialConfigured");
      expect(payload).not.toContain("fixture-");
    } finally {
      await client.close();
      await server.close();
      vi.restoreAllMocks();
    }
  });
});

describe("vault MCP mutations", () => {
  afterEach(() => vi.restoreAllMocks());

  it.each([
    { destination: "with omitted collections", requested: undefined, expected: [] },
    { destination: "with an empty collection list", requested: [], expected: [] },
    { destination: "with a selected collection", requested: [collectionId, collectionId], expected: [collectionId] }
  ])("creates an organization item $destination", async ({ requested, expected }) => {
    const bw = new BitwardenCli();
    vi.spyOn(bw, "sync").mockResolvedValue({ status: "synced", message: "complete" });
    vi.spyOn(bw, "getTemplate").mockResolvedValue({});
    const create = vi.spyOn(bw, "createObject").mockResolvedValue({ id: itemId });
    vi.spyOn(bw, "getItem").mockResolvedValue({ id: itemId, name: "Fixture", type: 2, organizationId, collectionIds: expected });
    const { client, server } = await openTools(bw);
    try {
      const args = { kind: "secure_note", name: "Fixture", organization_id: organizationId, collection_ids: requested };
      const rejected = await client.callTool({ name: "create_vault_item", arguments: args });
      expect(rejected.isError).toBe(true);
      expect(create).not.toHaveBeenCalled();

      const result = await client.callTool({ name: "create_vault_item", arguments: { ...args, confirm_sharing: true } });
      expect(result.isError).toBeUndefined();
      expect(create).toHaveBeenCalledOnce();
      expect(create).toHaveBeenCalledWith("item", expect.objectContaining({ organizationId, collectionIds: expected }));
    } finally {
      await client.close();
      await server.close();
    }
  });

  it("reports when an unassigned creation is returned in a collection", async () => {
    const bw = new BitwardenCli();
    vi.spyOn(bw, "sync").mockResolvedValue({ status: "synced", message: "complete" });
    vi.spyOn(bw, "getTemplate").mockResolvedValue({});
    const create = vi.spyOn(bw, "createObject").mockResolvedValue({ id: itemId });
    vi.spyOn(bw, "getItem").mockResolvedValue({ id: itemId, name: "Fixture", type: 2, organizationId, collectionIds: [collectionId] });
    const { client, server } = await openTools(bw);
    try {
      const result = await client.callTool({ name: "create_vault_item", arguments: {
        kind: "secure_note", name: "Fixture", organization_id: organizationId, confirm_sharing: true
      } });
      expect(result.isError).toBe(true);
      expect(create).toHaveBeenCalledOnce();
      expect(result.content).toEqual([{ type: "text", text: expect.stringContaining("differ from the requested destination") }]);
    } finally {
      await client.close();
      await server.close();
    }
  });

  it("updates just the chosen collection assignment and verifies the server response", async () => {
    const bw = new BitwardenCli();
    const group = { id: groupId, readOnly: false, hidePasswords: false, manage: true };
    const member = { id: memberId, readOnly: true, hidePasswords: true, manage: false };
    const collection = { id: collectionId, organizationId, name: "Fixture", externalId: "keep", users: [], groups: [group] };
    vi.spyOn(bw, "sync").mockResolvedValue({ status: "synced", message: "complete" });
    vi.spyOn(bw, "getObject").mockResolvedValueOnce(collection).mockResolvedValueOnce({ ...collection, users: [member] });
    const edit = vi.spyOn(bw, "editObject").mockResolvedValue({});
    const { client, server } = await openTools(bw);
    try {
      const request = {
        collection_id: collectionId, organization_id: organizationId,
        principal: "member", principal_id: memberId, access: "view_hidden"
      };
      const rejected = await client.callTool({ name: "set_vault_collection_access", arguments: request });
      expect(rejected.isError).toBe(true);
      expect(edit).not.toHaveBeenCalled();
      const result = await client.callTool({ name: "set_vault_collection_access", arguments: { ...request, confirm_access_change: true } });
      expect(result.isError).toBeUndefined();
      expect(edit).toHaveBeenCalledOnce();
      expect(edit).toHaveBeenCalledWith("org-collection", collectionId, { ...collection, users: [member] }, organizationId);
    } finally {
      await client.close();
      await server.close();
    }
  });
});
