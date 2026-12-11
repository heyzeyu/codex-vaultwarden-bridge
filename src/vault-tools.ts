import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { chmod, link, mkdtemp, rm, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, join } from "node:path";
import { z } from "zod";

import type { BitwardenCli } from "./bitwarden.js";
import {
  applyItemChanges, createItemTemplate, displayName, exactRecord, itemChanges, itemKind, localValue,
  record, records, requireLocalFile, selectLocalValue, summarizeVaultItem, vaultId, visibleText
} from "./vault-items.js";

type Wrap = (handler: () => Promise<unknown> | unknown) => Promise<CallToolResult>;
type Operation = "read" | "write" | "destructive";

const itemId = { item_id: vaultId };
const organizationId = { organization_id: vaultId };
const collectionId = { ...organizationId, collection_id: vaultId };
const attachmentId = { ...itemId, attachment_id: z.string().regex(/^[A-Za-z0-9_-]{4,128}$/) };
const collectionIds = z.array(vaultId).min(1).transform((ids) => [...new Set(ids)]);
const confirm = z.literal(true).describe("Set only after the user explicitly approves this exact target and action.");
const accessLevel = z.enum(["view", "view_hidden", "edit", "edit_hidden", "manage", "remove"]);
const accessRule = z.object({
  id: vaultId, readOnly: z.boolean(), hidePasswords: z.boolean(), manage: z.boolean().default(false)
});

function collectionAccess(entry: Record<string, unknown>) {
  if (entry.users === undefined || entry.groups === undefined) {
    throw new Error("Vaultwarden did not return the complete collection access rules.");
  }
  const rules = z.array(accessRule);
  return { users: rules.parse(entry.users ?? []), groups: rules.parse(entry.groups ?? []) };
}

function accessSummary(entry: Record<string, unknown>) {
  const rules = collectionAccess(entry);
  const summary = (rule: z.infer<typeof accessRule>) => ({
    id: rule.id, readOnly: rule.readOnly, protectedFieldsHidden: rule.hidePasswords, canManage: rule.manage
  });
  return { ...locationSummary(entry), users: rules.users.map(summary), groups: rules.groups.map(summary) };
}

function locationSummary(entry: unknown) {
  const data = record(entry);
  return {
    id: data.id,
    name: visibleText(data.name),
    organizationId: data.organizationId,
    readOnly: typeof data.readOnly === "boolean" ? data.readOnly : undefined,
    protectedFieldsHidden: typeof data.hidePasswords === "boolean" ? data.hidePasswords : undefined,
    canManage: typeof data.manage === "boolean" ? data.manage : undefined,
    role: typeof data.type === "number" ? data.type : undefined,
    status: typeof data.status === "number" ? data.status : undefined
  };
}

async function itemById(bw: BitwardenCli, id: string) {
  return exactRecord(await bw.getItem(id), id, "Vault item");
}

async function readBack(bw: BitwardenCli, id: string) {
  await bw.sync();
  return summarizeVaultItem(await itemById(bw, id));
}

function requireAttachment(item: Record<string, unknown>, id: string) {
  if (!records(item.attachments).some((file) => file.id === id)) {
    throw new Error("That attachment ID is not present on the requested item.");
  }
}

function requireNoReprompt(item: Record<string, unknown>) {
  if (item.reprompt === 1) throw new Error("This item requires the master-password prompt in the web vault.");
}

export async function requireProtectedAccess(bw: BitwardenCli, item: Record<string, unknown>) {
  requireNoReprompt(item);
  if (item.viewPassword === false) throw new Error("This account cannot view protected fields for the selected item.");
  if (!item.organizationId || item.viewPassword === true) return;

  // Older CLI releases omit viewPassword and clear both login secrets when they are hidden.
  const login = record(item.login);
  if (login.password || login.totp) return;
  const organization = (await bw.list("organizations")).map(record).find((entry) => entry.id === item.organizationId);
  if (organization?.type === 0 && organization.status === 2 && organization.enabled === true) return;
  throw new Error("The CLI did not confirm permission to view protected fields for this shared item. Use the web vault.");
}

async function collectionById(bw: BitwardenCli, organizationId: string, id: string) {
  const collection = exactRecord(await bw.getObject("org-collection", id, organizationId), id, "Vault collection");
  if (collection.organizationId !== organizationId) throw new Error("The collection did not match the requested organization.");
  return collection;
}

async function saveLocalFile(path: string, prepare: (temporaryFile: string) => Promise<void>): Promise<void> {
  if (!isAbsolute(path)) throw new Error("Use an absolute output path selected by the user.");
  let temporary: string | undefined;
  try {
    temporary = await mkdtemp(join(dirname(path), ".vaultwarden-"));
    const file = join(temporary, "data");
    await prepare(file);
    await chmod(file, 0o600);
    await link(file, path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") throw new Error("The selected output path already exists.");
    throw new Error("The file could not be saved to the selected path.");
  } finally {
    if (temporary) await rm(temporary, { recursive: true, force: true });
  }
}

export function registerVaultTools(server: McpServer, client: () => Promise<BitwardenCli>, wrap: Wrap): void {
  let pendingOperation: Promise<unknown> = Promise.resolve();

  function tool<T extends Record<string, z.ZodTypeAny>>(
    name: string,
    description: string,
    inputSchema: T,
    operation: Operation,
    handler: (bw: BitwardenCli, args: z.output<z.ZodObject<T>>) => Promise<unknown>
  ): void {
    server.registerTool(name, {
      title: name,
      description,
      inputSchema,
      annotations: {
        readOnlyHint: operation === "read",
        destructiveHint: operation === "destructive",
        idempotentHint: operation === "read",
        openWorldHint: true
      }
    }, (async (input: unknown) => wrap(async () => {
      const task = pendingOperation.then(async () => {
        const bw = await client();
        await bw.sync();
        return handler(bw, input as z.output<z.ZodObject<T>>);
      });
      pendingOperation = task.catch(() => undefined);
      return task;
    })) as never);
  }

  tool("list_vault_items", "Sync and list accessible items with metadata only. Use exact item IDs for mutations.", {
    query: z.string().trim().min(1).optional(),
    kind: itemKind.optional(),
    state: z.enum(["active", "archived", "trash"]).default("active"),
    folder_id: vaultId.nullable().optional(),
    collection_id: vaultId.optional(),
    organization_id: vaultId.optional(),
    favorite: z.boolean().optional(),
    offset: z.int().min(0).default(0),
    limit: z.int().min(1).max(200).default(50)
  }, "read", async (bw, args) => {
    // The CLI ORs resource-ID filters. Apply them here to support their intersection.
    const entries = (await bw.list("items", { search: args.query, state: args.state })).map(summarizeVaultItem).filter((item) => {
      if (args.state === "active" && (item.deletedDate || item.archivedDate)) return false;
      if (args.state === "archived" && (!item.archivedDate || item.deletedDate)) return false;
      if (args.state === "trash" && !item.deletedDate) return false;
      return (!args.kind || item.kind === args.kind)
        && (args.folder_id === undefined || item.folderId === args.folder_id)
        && (!args.organization_id || item.organizationId === args.organization_id)
        && (!args.collection_id || item.collectionIds.includes(args.collection_id))
        && (args.favorite === undefined || item.favorite === args.favorite);
    });
    return { total: entries.length, items: entries.slice(args.offset, args.offset + args.limit) };
  });

  tool("get_vault_item", "Get one item by ID, including safe metadata, attachments and effective access flags.", itemId, "read",
    async (bw, { item_id }) => summarizeVaultItem(await itemById(bw, item_id)));

  tool("get_vault_ssh_public_key", "Return the OpenSSH public key of one SSH item. Private key material is never returned.", itemId, "read", async (bw, { item_id }) => {
    const key = record((await itemById(bw, item_id)).sshKey);
    const match = typeof key.publicKey === "string"
      ? key.publicKey.match(/^(ssh-(?:ed25519|rsa|dss)|(?:sk-)?ecdsa-sha2-nistp(?:256|384|521)(?:@openssh\.com)?|sk-ssh-ed25519@openssh\.com) ([A-Za-z0-9+/]+=*)(?:\s|$)/)
      : undefined;
    if (!match) throw new Error("This item has no recognized OpenSSH public key.");
    return { id: item_id, openSsh: `${match[1]} ${match[2]}` };
  });

  tool("save_vault_item_value", "Write one selected protected field to an explicitly approved absolute path with mode 0600. The tool reports only whether the file was saved.", {
    ...itemId, selection: localValue, output_path: z.string().min(1), confirm_local_copy: confirm
  }, "write", async (bw, { item_id, selection, output_path }) => {
    const item = await itemById(bw, item_id);
    if (item.deletedDate) throw new Error("Restore the item from Trash before using its credentials.");
    await requireProtectedAccess(bw, item);
    const value = selectLocalValue(item, selection);
    await saveLocalFile(output_path, (file) => writeFile(file, value, { mode: 0o600, flag: "wx" }));
    return { id: item_id, saved: true };
  });

  tool("create_vault_item", "Create a login, secure note, card, identity or SSH key in a personal vault or organization. Organization items can be left unassigned. Supply private contents via a local JSON/key file or generate a credential locally.", {
    ...itemChanges.shape,
    name: displayName,
    kind: itemKind,
    organization_id: vaultId.optional().describe("The destination organization. Omit for a personal item."),
    collection_ids: z.array(vaultId).optional().describe("Organization collections. Omit or pass an empty array to create the item under Unassigned."),
    confirm_sharing: confirm.optional().describe("Required for an organization item. The user must approve the destination organization and any selected collections.")
  }, "write", async (bw, args) => {
    if (args.organization_id && !args.confirm_sharing) {
      throw new Error("Confirm the destination organization before creating the item.");
    }
    if (!args.organization_id && args.collection_ids) throw new Error("Collections require an organization ID.");
    const destinationCollections = [...new Set(args.collection_ids ?? [])];
    const base = createItemTemplate(await bw.getTemplate("item"), args.kind, args.name, args.organization_id, destinationCollections);
    const input = { ...args, generate_ssh_key: args.generate_ssh_key ?? (args.kind === "ssh_key" && !args.ssh_private_key_file) };
    const created = record(await bw.createObject("item", await applyItemChanges(base, input)));
    const id = vaultId.parse(created.id);
    const item = await readBack(bw, id);
    if (args.organization_id && (
      item.organizationId !== args.organization_id ||
      item.collectionIds.length !== destinationCollections.length ||
      !destinationCollections.every((collection) => item.collectionIds.includes(collection))
    )) {
      throw new Error("The saved organization or collections differ from the requested destination. Check the item before retrying.");
    }
    return item;
  });

  tool("update_vault_item", "Update only the supplied fields of the exact item. Private changes come from a local inputs/key file.", {
    ...itemId, changes: itemChanges, revision_date: z.string().optional()
  }, "write", async (bw, { item_id, changes, revision_date }) => {
    const current = await itemById(bw, item_id);
    if (current.deletedDate) throw new Error("Restore the item from Trash before editing it.");
    if (revision_date !== undefined && revision_date !== current.revisionDate) throw new Error("The item has changed. Read the latest item before editing.");
    requireNoReprompt(current);
    if (current.type === 1 && current.organizationId) await requireProtectedAccess(bw, current);
    const updated = await applyItemChanges(current, changes);
    if (JSON.stringify(updated) === JSON.stringify(current)) return summarizeVaultItem(current);
    await bw.editObject("item", item_id, updated);
    return readBack(bw, item_id);
  });

  const transitions = {
    trash: { action: "delete", field: "deletedDate", desired: true, text: "Move one item to Trash. It can be restored.", operation: "destructive" },
    restore: { action: "restore", field: "deletedDate", desired: false, text: "Restore one item from Trash.", operation: "write" },
    archive: { action: "archive", field: "archivedDate", desired: true, text: "Archive one item.", operation: "write" },
    unarchive: { action: "restore", field: "archivedDate", desired: false, text: "Move one archived item back to the active vault.", operation: "write" }
  } as const;
  for (const [name, transition] of Object.entries(transitions)) {
    tool(`${name}_vault_item`, transition.text, itemId, transition.operation, async (bw, { item_id }) => {
      const current = await itemById(bw, item_id);
      if (transition.field === "archivedDate" && current.deletedDate) throw new Error("Restore the item from Trash first.");
      if (Boolean(current[transition.field]) === transition.desired) return summarizeVaultItem(current);
      await bw.changeItemState(transition.action, item_id);
      const item = await readBack(bw, item_id);
      if (Boolean(item[transition.field]) !== transition.desired) throw new Error("The requested item state could not be verified after sync.");
      return item;
    });
  }

  tool("purge_vault_item", "Permanently delete an item already in Trash after explicit user approval.", {
    ...itemId, confirm_permanent: confirm
  }, "destructive", async (bw, { item_id }) => {
    const current = await itemById(bw, item_id);
    if (!current.deletedDate) throw new Error("Move the item to Trash before requesting permanent deletion.");
    await bw.changeItemState("delete", item_id, true);
    await bw.sync();
    if ((await bw.list("items", { state: "trash" })).some((item) => record(item).id === item_id)) {
      throw new Error("The item is still visible in Trash after sync.");
    }
    return { id: item_id, permanentlyDeleted: true };
  });

  tool("list_vault_locations", "List personal folders, joined organizations and collections accessible to this account.", {}, "read", async (bw) => {
    return {
      folders: (await bw.list("folders")).map(locationSummary),
      organizations: (await bw.list("organizations")).map(locationSummary),
      collections: (await bw.list("collections")).map(locationSummary)
    };
  });

  tool("list_vault_organization_members", "List member IDs, roles and statuses for an organization, when permitted by the account.", organizationId, "read",
    async (bw, { organization_id }) => (await bw.list("org-members", { organizationId: organization_id })).map(locationSummary));

  tool("create_vault_folder", "Create a personal vault folder.", { name: displayName }, "write", async (bw, { name }) => {
    const id = vaultId.parse(record(await bw.createObject("folder", { name })).id);
    return locationSummary(exactRecord(await bw.getObject("folder", id), id, "Vault folder"));
  });
  tool("rename_vault_folder", "Rename one personal vault folder.", { folder_id: vaultId, name: displayName }, "write", async (bw, { folder_id, name }) => {
    const current = exactRecord(await bw.getObject("folder", folder_id), folder_id, "Vault folder");
    await bw.editObject("folder", folder_id, { ...current, name });
    return locationSummary(exactRecord(await bw.getObject("folder", folder_id), folder_id, "Vault folder"));
  });
  tool("delete_vault_folder", "Delete one personal vault folder after explicit approval. Bitwarden manages the item assignments.", {
    folder_id: vaultId, confirm_delete: confirm
  }, "destructive", async (bw, { folder_id }) => {
    exactRecord(await bw.getObject("folder", folder_id), folder_id, "Vault folder");
    await bw.deleteObject("folder", folder_id);
    await bw.sync();
    if ((await bw.list("folders")).some((folder) => record(folder).id === folder_id)) throw new Error("The folder is still visible after sync.");
    return { id: folder_id, deleted: true };
  });

  tool("list_vault_organization_collections", "List this organization's collections using its management permissions.", organizationId, "read",
    async (bw, { organization_id }) => (await bw.list("org-collections", { organizationId: organization_id })).map(locationSummary));

  tool("get_vault_collection_access", "Read the users and groups assigned to a collection and their access rules. Requires management permission.", collectionId, "read",
    async (bw, { organization_id, collection_id }) => accessSummary(await collectionById(bw, organization_id, collection_id)));

  tool("set_vault_collection_access", "Update or remove one member or group assignment. Preserve all other collection rules. Requires explicit approval for the selected assignment.", {
    ...collectionId, principal: z.enum(["member", "group"]), principal_id: vaultId,
    access: accessLevel, confirm_access_change: confirm
  }, "destructive", async (bw, { organization_id, collection_id, principal, principal_id, access }) => {
    const current = await collectionById(bw, organization_id, collection_id);
    const rules = collectionAccess(current);
    const principals = principal === "member" ? "users" : "groups";
    const previous = rules[principals].find((rule) => rule.id === principal_id);
    const next = access === "remove" ? undefined : {
      id: principal_id,
      readOnly: access === "view" || access === "view_hidden",
      hidePasswords: access === "view_hidden" || access === "edit_hidden",
      manage: access === "manage"
    };
    if (JSON.stringify(previous) === JSON.stringify(next)) return accessSummary(current);
    rules[principals] = rules[principals].filter((rule) => rule.id !== principal_id);
    if (next) rules[principals].push(next);
    await bw.editObject("org-collection", collection_id, { ...current, ...rules }, organization_id);
    const updated = await collectionById(bw, organization_id, collection_id);
    const actual = collectionAccess(updated)[principals].find((rule) => rule.id === principal_id);
    if (JSON.stringify(actual) !== JSON.stringify(next)) throw new Error("The access change could not be verified after saving.");
    return accessSummary(updated);
  });

  tool("create_vault_collection", "Create a collection where the current account can manage the organization.", {
    ...organizationId, name: displayName
  }, "write", async (bw, { organization_id, name }) => {
    const template = record(await bw.getTemplate("org-collection"));
    const data = { ...template, name, organizationId: organization_id, users: [], groups: [] };
    const id = vaultId.parse(record(await bw.createObject("org-collection", data, organization_id)).id);
    return locationSummary(await collectionById(bw, organization_id, id));
  });

  tool("rename_vault_collection", "Rename a collection while preserving its existing access rules.", {
    ...collectionId, name: displayName
  }, "write", async (bw, { organization_id, collection_id, name }) => {
    const current = await collectionById(bw, organization_id, collection_id);
    const rules = collectionAccess(current);
    await bw.editObject("org-collection", collection_id, { ...current, ...rules, name }, organization_id);
    return locationSummary(await collectionById(bw, organization_id, collection_id));
  });

  tool("delete_vault_collection", "Delete one organization collection after reviewing affected items and obtaining explicit approval.", {
    ...collectionId, confirm_delete: confirm
  }, "destructive", async (bw, { organization_id, collection_id }) => {
    await collectionById(bw, organization_id, collection_id);
    await bw.deleteObject("org-collection", collection_id, organization_id);
    await bw.sync();
    if ((await bw.list("org-collections", { organizationId: organization_id })).some((collection) => record(collection).id === collection_id)) {
      throw new Error("The collection is still visible after sync.");
    }
    return { id: collection_id, organizationId: organization_id, deleted: true };
  });

  tool("set_vault_item_collections", "Replace an organization item's collection access. Review the exact destination collections with the user first.", {
    ...itemId, ...organizationId, collection_ids: collectionIds, confirm_sharing: confirm
  }, "destructive", async (bw, { item_id, organization_id, collection_ids }) => {
    const current = await itemById(bw, item_id);
    if (current.organizationId !== organization_id) throw new Error("The item is not owned by the specified organization.");
    await bw.setItemCollections(item_id, organization_id, collection_ids);
    const updated = await readBack(bw, item_id);
    if (updated.collectionIds.length !== collection_ids.length || !collection_ids.every((id) => updated.collectionIds.includes(id))) {
      throw new Error("The final collection access differs from what was requested.");
    }
    return updated;
  });

  tool("move_vault_item_to_organization", "Transfer a personal item to an organization and share it with the approved collections.", {
    ...itemId, ...organizationId, collection_ids: collectionIds, confirm_transfer: confirm
  }, "destructive", async (bw, { item_id, organization_id, collection_ids }) => {
    const current = await itemById(bw, item_id);
    if (current.organizationId || current.deletedDate) throw new Error("Select an active personal item to transfer.");
    await bw.moveItemToOrganization(item_id, organization_id, collection_ids);
    const moved = await readBack(bw, item_id);
    if (moved.organizationId !== organization_id || !collection_ids.every((id) => moved.collectionIds.includes(id))) {
      throw new Error("The item transfer could not be verified after sync.");
    }
    return moved;
  });

  tool("add_vault_attachment", "Attach a user-selected local regular file to one vault item.", {
    ...itemId, local_path: z.string().min(1)
  }, "write", async (bw, { item_id, local_path }) => {
    await requireLocalFile(local_path);
    await itemById(bw, item_id);
    await bw.addAttachment(item_id, local_path);
    return readBack(bw, item_id);
  });

  tool("download_vault_attachment", "Download one attachment to an explicit absolute local path, without overwriting an existing file.", {
    ...attachmentId, output_path: z.string().min(1)
  }, "write", async (bw, { item_id, attachment_id, output_path }) => {
    const item = await itemById(bw, item_id);
    requireNoReprompt(item);
    requireAttachment(item, attachment_id);
    await saveLocalFile(output_path, (file) => bw.saveAttachment(item_id, attachment_id, file));
    return { itemId: item_id, attachmentId: attachment_id, saved: true };
  });

  tool("delete_vault_attachment", "Permanently delete one attachment from the specified item after explicit approval.", {
    ...attachmentId, confirm_permanent: confirm
  }, "destructive", async (bw, { item_id, attachment_id }) => {
    requireAttachment(await itemById(bw, item_id), attachment_id);
    await bw.deleteAttachment(item_id, attachment_id);
    const item = await readBack(bw, item_id);
    if (item.attachments.some((file) => file.id === attachment_id)) throw new Error("The attachment is still present after sync.");
    return item;
  });
}
