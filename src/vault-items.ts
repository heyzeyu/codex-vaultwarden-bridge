import { constants } from "node:fs";
import { lstat, mkdtemp, open, readFile, rm, writeFile } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { z } from "zod";

import { runCommand } from "./cli.js";
import { redact } from "./redact.js";

export const vaultId = z.uuid().transform((value) => value.toLowerCase());
export const displayName = z.string().trim().min(1);
export const itemKind = z.enum(["login", "secure_note", "card", "identity", "ssh_key"]);
type ItemKind = z.infer<typeof itemKind>;

export const localValue = z.discriminatedUnion("field", [
  z.strictObject({ field: z.enum(["notes", "login_password", "ssh_private_key", "card_number", "card_security_code"]) }),
  z.strictObject({ field: z.literal("custom_field"), name: displayName })
]);

const itemTypes: Record<ItemKind, number> = { login: 1, secure_note: 2, card: 3, identity: 4, ssh_key: 5 };
const kinds = Object.fromEntries(Object.entries(itemTypes).map(([kind, type]) => [type, kind as ItemKind]));
const sshFields = {
  host: ["host", "hostname", "ssh_host", "server", "ip"],
  user: ["user", "username", "ssh_user", "login_user"],
  port: ["port", "ssh_port"]
};

const nullableText = z.string().nullable().optional();
const loginUrl = z.strictObject({ uri: z.string(), match: z.int().min(0).max(5).nullable().optional() });
const localContent = z.strictObject({
  notes: nullableText,
  login: z.strictObject({
    username: nullableText, password: nullableText, totp: nullableText, uris: z.array(loginUrl).optional()
  }).optional(),
  card: z.strictObject({
    cardholderName: nullableText, brand: nullableText, number: nullableText,
    expMonth: nullableText, expYear: nullableText, code: nullableText
  }).optional(),
  identity: z.strictObject({
    title: nullableText, firstName: nullableText, middleName: nullableText, lastName: nullableText,
    address1: nullableText, address2: nullableText, address3: nullableText, city: nullableText,
    state: nullableText, postalCode: nullableText, country: nullableText, company: nullableText,
    email: nullableText, phone: nullableText, ssn: nullableText, username: nullableText,
    passportNumber: nullableText, licenseNumber: nullableText
  }).optional(),
  fields: z.array(z.strictObject({
    name: displayName, value: nullableText, type: z.int().min(0).max(3), linkedId: z.int().nullable().optional()
  })).optional()
});

export const itemChanges = z.strictObject({
  name: displayName.optional(),
  folder_id: vaultId.nullable().optional(),
  favorite: z.boolean().optional(),
  reprompt: z.boolean().optional(),
  login_username: nullableText,
  login_uris: z.array(loginUrl).optional(),
  ssh_host: z.string().regex(/^[A-Za-z0-9:][A-Za-z0-9._:-]*$/).optional(),
  ssh_user: z.string().regex(/^[A-Za-z0-9._-]+$/).optional(),
  ssh_port: z.int().min(1).max(65535).optional(),
  data_file: z.string().min(1).optional().describe("User-authorized absolute path to a private JSON file with notes, login/card/identity fields or custom fields."),
  generate_password: z.boolean().optional(),
  generate_ssh_key: z.boolean().optional(),
  ssh_private_key_file: z.string().min(1).optional().describe("User-authorized absolute path to an OpenSSH private key file. The key is read locally.")
});

type ItemChanges = z.infer<typeof itemChanges>;

export function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

export function records(value: unknown): Record<string, unknown>[] {
  return Array.isArray(value) ? value.map(record).filter((entry) => Object.keys(entry).length > 0) : [];
}

export function visibleText(value: unknown): string | undefined {
  return typeof value === "string"
    ? redact(value).replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "[EMAIL]")
    : undefined;
}

export function exactRecord(value: unknown, id: string, label: string) {
  const entry = record(value);
  if (entry.id !== id) throw new Error(`${label} did not match the requested ID.`);
  return entry;
}

function sshField(fields: Record<string, unknown>[], aliases: string[]): string | undefined {
  for (const field of fields) {
    if ((field.type === 0 || field.type === undefined) && aliases.includes(String(field.name).toLowerCase()) && typeof field.value === "string" && field.value) {
      return field.value;
    }
  }
  return undefined;
}

export function summarizeVaultItem(value: unknown) {
  const item = record(value);
  const login = record(item.login);
  const sshKey = record(item.sshKey);
  const fields = records(item.fields);
  const sshHost = sshField(fields, sshFields.host);
  const sshUser = sshField(fields, sshFields.user);
  const sshPort = sshField(fields, sshFields.port);

  return {
    id: item.id,
    name: visibleText(item.name),
    kind: typeof item.type === "number" ? kinds[item.type] ?? item.type : undefined,
    favorite: item.favorite === true,
    reprompt: item.reprompt === 1,
    folderId: item.folderId ?? null,
    organizationId: item.organizationId ?? null,
    collectionIds: Array.isArray(item.collectionIds) ? item.collectionIds : [],
    canEdit: typeof item.edit === "boolean" ? item.edit : undefined,
    canViewProtectedFields: typeof item.viewPassword === "boolean" ? item.viewPassword : undefined,
    revisionDate: item.revisionDate,
    deletedDate: item.deletedDate ?? null,
    archivedDate: item.archivedDate ?? null,
    loginUsername: visibleText(login.username),
    uriHosts: records(login.uris).flatMap(({ uri }) => {
      if (typeof uri !== "string") return [];
      try {
        const host = new URL(uri).hostname;
        return host ? [host] : [];
      } catch {
        return [];
      }
    }),
    loginCredentialConfigured: Boolean(login.password),
    hasTotp: Boolean(login.totp),
    hasNotes: Boolean(item.notes),
    publicKeyFingerprint: typeof sshKey.keyFingerprint === "string" && /^(SHA256:|MD5:)[A-Fa-f0-9A-Za-z:/+=]+$/.test(sshKey.keyFingerprint)
      ? sshKey.keyFingerprint : undefined,
    sshHost: sshHost && /^[A-Za-z0-9:][A-Za-z0-9._:-]*$/.test(sshHost) ? sshHost : undefined,
    sshUser: sshUser && /^[A-Za-z0-9._-]+$/.test(sshUser) ? sshUser : undefined,
    sshPort: sshPort && /^\d{1,5}$/.test(sshPort) ? Number(sshPort) : undefined,
    fields: fields.map(({ name, type }) => ({ name: visibleText(name), type })),
    attachments: records(item.attachments).map(({ id, fileName, size, sizeName }) => ({ id, fileName: visibleText(fileName), size, sizeName }))
  };
}

export async function requireLocalFile(path: string): Promise<void> {
  if (!isAbsolute(path)) throw new Error("Use an absolute local file path selected by the user.");
  try {
    if ((await lstat(path)).isFile()) return;
  } catch {
    // Report a generic error because filenames can contain private data.
  }
  throw new Error("The requested path is not a readable regular file.");
}

export function selectLocalValue(item: Record<string, unknown>, selection: z.infer<typeof localValue>): string {
  const values = {
    notes: item.notes,
    login_password: record(item.login).password,
    ssh_private_key: record(item.sshKey).privateKey,
    card_number: record(item.card).number,
    card_security_code: record(item.card).code
  };
  let value: unknown;
  if (selection.field === "custom_field") {
    const matches = records(item.fields).filter((field) => field.name === selection.name);
    if (matches.length !== 1) throw new Error("Select a custom field with a unique exact name.");
    value = matches[0]?.value;
  } else {
    value = values[selection.field];
  }
  if (typeof value !== "string" || value.length === 0) throw new Error("No value is available for the selected field.");
  return value;
}

async function readPrivateFile(path: string): Promise<string> {
  await requireLocalFile(path);
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > 1024 * 1024) throw new Error("Use a regular local inputs file of at most 1 MiB.");
    return await handle.readFile("utf8");
  } finally {
    await handle.close();
  }
}

async function readContent(path: string) {
  let raw: unknown;
  try {
    raw = JSON.parse(await readPrivateFile(path));
  } catch {
    throw new Error("The private inputs file could not be read as JSON.");
  }
  const parsed = localContent.safeParse(raw);
  if (!parsed.success) throw new Error("The private inputs file does not match the Bridge item schema.");
  return parsed.data;
}

async function prepareSshKey(source?: string) {
  const directory = await mkdtemp(join(tmpdir(), "vaultwarden-ssh-"));
  const privateFile = join(directory, "identity");
  try {
    if (source) {
      const privateKey = await readPrivateFile(source);
      await writeFile(privateFile, privateKey.endsWith("\n") ? privateKey : `${privateKey}\n`, { mode: 0o600 });
      const publicResult = await runCommand("ssh-keygen", ["-y", "-P", "", "-f", privateFile], { timeoutMs: 6000 });
      if (publicResult.exitCode !== 0) throw new Error("The selected file could not be read as a passwordless OpenSSH key.");
      await writeFile(`${privateFile}.pub`, publicResult.stdout, { mode: 0o600 });
    } else {
      const result = await runCommand("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", privateFile], { timeoutMs: 6000 });
      if (result.exitCode !== 0) throw new Error("Could not generate an SSH key locally.");
    }
    const fingerprint = await runCommand("ssh-keygen", ["-l", "-E", "sha256", "-f", `${privateFile}.pub`], { timeoutMs: 6000 });
    const keyFingerprint = fingerprint.stdout.match(/\bSHA256:[\w+/=]+/)?.[0];
    if (fingerprint.exitCode !== 0 || !keyFingerprint) throw new Error("Could not verify the SSH public-key fingerprint.");
    return {
      privateKey: await readFile(privateFile, "utf8"),
      publicKey: (await readFile(`${privateFile}.pub`, "utf8")).trim(),
      keyFingerprint
    };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function setSshField(fields: Record<string, unknown>[], names: string[], value: string | number | undefined): void {
  if (value === undefined) return;
  const index = fields.findIndex(({ name }) => names.includes(String(name).toLowerCase()));
  const field = index >= 0 ? { ...fields[index], value: String(value) } : { name: names[0], type: 0, value: String(value) };
  if (index < 0) fields.push(field);
  else fields[index] = field;
}

export function createItemTemplate(template: unknown, kind: ItemKind, name: string, organizationId?: string, collectionIds?: string[]) {
  const next: Record<string, unknown> = {
    ...record(template),
    name,
    notes: null,
    type: itemTypes[kind],
    organizationId: organizationId ?? null,
    collectionIds: collectionIds ?? []
  };
  if (kind === "login") next.login = { uris: [], username: null, password: null, totp: null };
  if (kind === "secure_note") next.secureNote = { type: 0 };
  if (kind === "card") next.card = {};
  if (kind === "identity") next.identity = {};
  return next;
}

export async function applyItemChanges(item: Record<string, unknown>, changes: ItemChanges) {
  const updated = { ...item };
  const file = changes.data_file ? await readContent(changes.data_file) : undefined;
  const loginChange = file?.login || changes.login_username !== undefined || changes.login_uris || changes.generate_password;
  const keyChange = changes.generate_ssh_key || changes.ssh_private_key_file;
  if (loginChange && item.type !== itemTypes.login) throw new Error("Login fields require a login item.");
  if (file?.card && item.type !== itemTypes.card) throw new Error("Card fields require a card item.");
  if (file?.identity && item.type !== itemTypes.identity) throw new Error("Identity fields require an identity item.");
  if (keyChange && item.type !== itemTypes.ssh_key) throw new Error("SSH key material requires an SSH key item.");
  if (changes.generate_ssh_key && changes.ssh_private_key_file) throw new Error("Choose generation or importing a local SSH key file.");
  if (changes.generate_password && file?.login?.password !== undefined) throw new Error("Choose generation or a password from the inputs file.");

  if (changes.name !== undefined) updated.name = changes.name;
  if (changes.folder_id !== undefined) updated.folderId = changes.folder_id;
  if (changes.favorite !== undefined) updated.favorite = changes.favorite;
  if (changes.reprompt !== undefined) updated.reprompt = changes.reprompt ? 1 : 0;
  if (file?.notes !== undefined) updated.notes = file.notes;
  if (file?.card) updated.card = { ...record(item.card), ...file.card };
  if (file?.identity) updated.identity = { ...record(item.identity), ...file.identity };

  if (loginChange) {
    const login = { ...record(item.login), ...file?.login };
    if (changes.login_username !== undefined) login.username = changes.login_username;
    if (changes.login_uris !== undefined) login.uris = changes.login_uris;
    if (changes.generate_password) login.password = `${randomBytes(24).toString("base64url")}!Aa0`;
    updated.login = login;
  }
  if (keyChange) updated.sshKey = await prepareSshKey(changes.ssh_private_key_file);
  if (item.type === itemTypes.ssh_key && !record(updated.sshKey).privateKey) {
    throw new Error("Choose generation or a local private-key file for a new SSH key item.");
  }
  if (file?.fields || changes.ssh_host !== undefined || changes.ssh_user !== undefined || changes.ssh_port !== undefined) {
    const fields = file?.fields ? [...file.fields] : records(item.fields);
    setSshField(fields, sshFields.host, changes.ssh_host);
    setSshField(fields, sshFields.user, changes.ssh_user);
    setSshField(fields, sshFields.port, changes.ssh_port);
    updated.fields = fields;
  }
  return updated;
}
