import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { pathToFileURL } from "node:url";
import { z } from "zod";

import { BitwardenCli } from "./bitwarden.js";
import { binaryStatus } from "./cli.js";
import { deployArtifact, createDeploymentPlan, deploymentConfirmation } from "./deployment.js";
import { discoverSshTargets } from "./discovery.js";
import { getBwInstallHint } from "./install.js";
import {
  buildEffectiveBwEnv,
  deleteKeychainSecret,
  getKeychainStatus,
  KEYCHAIN_SECRET_NAMES,
  saveKeychainSecrets
} from "./keychain.js";
import { loadProfileEnvironment } from "./profile.js";
import { redactObject } from "./redact.js";
import { addTargetToSshAgent, commandConfirmation, runSshCommand } from "./ssh.js";
import { downloadFiles, uploadFiles } from "./transfer.js";
import { extractSshTarget, summarizeItem } from "./vault.js";
import { record } from "./vault-items.js";
import { registerVaultTools, requireProtectedAccess } from "./vault-tools.js";

const version = "0.3.6";

export function buildServer(env: NodeJS.ProcessEnv = process.env): McpServer {
  const server = new McpServer({
    name: "codex-vaultwarden-bridge",
    version
  }, {
    instructions: [
      "For local version and syntax questions, use bw --version or bw --help directly.",
      "Use get_bridge_status for the active Bridge profile and MCP tools for vault data, sync, SSH and deployments.",
      "Keep login and unlock prompts in the user's own terminal. Never forward raw bw output containing vault records or credentials."
    ].join(" ")
  });

  const vaultClient = async () => {
    const bw = new BitwardenCli(await buildEffectiveBwEnv(env));
    await bw.verifySelectedProfile();
    return bw;
  };
  registerVaultTools(server, vaultClient, wrap);

  const sshTarget = async (id: string) => {
    const bw = await vaultClient();
    if (env.VAULTWARDEN_BRIDGE_PROFILE_SERVER) await bw.sync();
    const item = record(await bw.getItem(id));
    if (item.deletedDate) throw new Error("Restore the item from Trash before using its SSH credentials.");
    await requireProtectedAccess(bw, item);
    return extractSshTarget(item);
  };

  registerReadTool(server, "get_bridge_status", "Show bw, ssh, and ssh-agent status.", {}, async () => {
    const effectiveEnv = await buildEffectiveBwEnv(env, { ignoreKeychainErrors: true });
    const bw = new BitwardenCli(effectiveEnv);
    const [bwStatus, sshStatus, sshAddStatus, scpStatus] = await Promise.all([
      bw.status(),
      binaryStatus("ssh"),
      binaryStatus("ssh-add"),
      binaryStatus("scp")
    ]);
    return {
      version,
      bitwarden: bwStatus,
      ssh: sshStatus,
      sshAdd: sshAddStatus,
      scp: scpStatus,
      sshAgent: {
        ready: Boolean(effectiveEnv.SSH_AUTH_SOCK),
        guidance: effectiveEnv.SSH_AUTH_SOCK
          ? "ssh-agent is available for optional repeated access."
          : "ssh-agent is not available. run_ssh, upload_files, download_files, and deploy_artifact will use temporary 0600 keys automatically."
      },
      keychain: await getKeychainStatus(env),
      environment: environmentStatus(env)
    };
  });

  registerReadTool(
    server,
    "get_bw_install_hint",
    "Return OS-aware Bitwarden CLI installation guidance. This tool never installs software.",
    {},
    async () => getBwInstallHint()
  );

  server.registerTool(
    "configure_bw_server",
    {
      title: "Configure Bitwarden server",
      description: "Run bw config server <url>. This stores the Vaultwarden server URL in bw CLI config.",
      inputSchema: {
        server_url: z.string().url().describe("Vaultwarden server URL, for example https://vault.example.com.")
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true
      }
    },
    async (args) => wrap(() => new BitwardenCli(env).configureServer(args.server_url))
  );

  server.registerTool(
    "login_with_api_key",
    {
      title: "Login with Bitwarden API key",
      description:
        "Run bw login --apikey using BW_CLIENTID and BW_CLIENTSECRET from the plugin environment or macOS Keychain. Does not unlock the vault.",
      inputSchema: {},
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true
      }
    },
    async () =>
      wrap(async () => {
        const bwEnv = await buildEffectiveBwEnv(env);
        return new BitwardenCli(bwEnv).loginWithApiKey();
      })
  );

  server.registerTool(
    "login_with_keychain",
    {
      title: "Login with Keychain Bitwarden API key",
      description:
        "Load BW_SERVER, BW_CLIENTID, and BW_CLIENTSECRET from macOS Keychain when missing from the environment, configure the server when present, and run bw login --apikey.",
      inputSchema: {},
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true
      }
    },
    async () =>
      wrap(async () => {
        const bwEnv = await buildEffectiveBwEnv(env);
        const bw = new BitwardenCli(bwEnv);
        const configuredServer = bwEnv.BW_SERVER
          ? await bw.configureServer(bwEnv.BW_SERVER)
          : undefined;
        const login = await bw.loginWithApiKey();
        return { configuredServer, login };
      })
  );

  registerReadTool(
    server,
    "get_keychain_status",
    "Show whether supported Bitwarden values are present in the environment or macOS Keychain. Values are never returned.",
    {},
    async () => getKeychainStatus(env)
  );

  server.registerTool(
    "save_bw_api_key_to_keychain",
    {
      title: "Save Bitwarden API key to macOS Keychain",
      description:
        "Save BW_CLIENTID and BW_CLIENTSECRET, plus optional BW_SERVER, to macOS Keychain. Values are never returned.",
      inputSchema: {
        client_id: z.string().min(1),
        client_secret: z.string().min(1),
        server_url: z.string().url().optional()
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false
      }
    },
    async (args) =>
      wrap(() =>
        saveKeychainSecrets(
          {
            BW_SERVER: args.server_url,
            BW_CLIENTID: args.client_id,
            BW_CLIENTSECRET: args.client_secret
          },
          env
        )
      )
  );

  server.registerTool(
    "save_bw_session_to_keychain",
    {
      title: "Save Bitwarden session to macOS Keychain",
      description:
        "Save BW_SESSION to macOS Keychain after the user unlocks bw locally. The session value is never returned.",
      inputSchema: {
        session: z.string().min(1)
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false
      }
    },
    async (args) => wrap(() => saveKeychainSecrets({ BW_SESSION: args.session }, env))
  );

  server.registerTool(
    "clear_keychain_secret",
    {
      title: "Clear one macOS Keychain value",
      description:
        "Delete one supported Bitwarden value from macOS Keychain. This does not modify Vaultwarden.",
      inputSchema: {
        name: z.enum(KEYCHAIN_SECRET_NAMES)
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: true,
        openWorldHint: false
      }
    },
    async (args) => wrap(() => deleteKeychainSecret(args.name, env))
  );

  server.registerTool(
    "sync_vault",
    {
      title: "Synchronize Vaultwarden cache",
      description:
        "Synchronize the local Bitwarden CLI cache with Vaultwarden. No secret values are returned.",
      inputSchema: {},
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true
      }
    },
    async () =>
      wrap(async () => (await vaultClient()).sync())
  );

  registerReadTool(
    server,
    "find_ssh_targets",
    "Synchronize the vault, find SSH key items, and return ready or blocked targets with actionable guidance.",
    {
      query: z.string().optional(),
      sync: z.boolean().optional()
    },
    async (args) => {
      const bw = await vaultClient();
      return discoverSshTargets(bw, { query: args.query, sync: args.sync });
    }
  );

  registerReadTool(
    server,
    "search_items",
    "Search vault items and return safe summaries only. Secret values are never returned.",
    {
      query: z.string().optional(),
      include_unallowed: z.boolean().optional().describe("Deprecated; all matching items are returned.")
    },
    async (args) => {
      const bw = await vaultClient();
      const items = await bw.listItems(args.query);
      return items.map((item) => summarizeItem(item));
    }
  );

  registerReadTool(
    server,
    "get_item_summary",
    "Fetch one vault item and return a redacted summary. Secret values are never returned.",
    {
      item_id: z.string().min(1)
    },
    async (args) => {
      const item = await (await vaultClient()).getItem(args.item_id);
      return summarizeItem(item);
    }
  );

  server.registerTool(
    "ssh_agent_add",
    {
      title: "Add vault SSH key to ssh-agent",
      description:
        "Fetch an allowed SSH key item, add it to ssh-agent with a TTL, and delete the temporary key file.",
      inputSchema: {
        item_id: z.string().min(1),
        ttl_seconds: z.number().int().positive().max(86400).optional()
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true
      }
    },
    async (args) =>
      wrap(async () => {
        if (!env.SSH_AUTH_SOCK) {
          throw new Error(
            "ssh-agent is not available because SSH_AUTH_SOCK is unset. Use run_ssh or the file transfer tools; they use temporary 0600 keys automatically."
          );
        }
        const target = await sshTarget(args.item_id);
        return addTargetToSshAgent(target, args.ttl_seconds ?? defaultTtl(env));
      })
  );

  server.registerTool(
    "run_ssh",
    {
      title: "Run SSH command from vault item",
      description:
        "Fetch an allowed SSH key item and run a command. Inspect connection, commandStatus and exitCode separately. Timeout or exit 255 requires read-back before any retry. Private keys are written only to a temporary 0600 file unless use_agent is true.",
      inputSchema: {
        item_id: z.string().min(1),
        command: z.string().min(1),
        timeout_ms: z.number().int().positive().max(300000).optional(),
        use_agent: z.boolean().optional(),
        confirm: z.string().optional()
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true
      }
    },
    async (args) =>
      wrap(async () => {
        if (args.use_agent && !env.SSH_AUTH_SOCK) {
          throw new Error(
            "use_agent=true requires SSH_AUTH_SOCK. Omit use_agent to use an automatically deleted temporary key."
          );
        }
        const target = await sshTarget(args.item_id);
        return runSshCommand(target, args.command, {
          timeoutMs: args.timeout_ms,
          useAgent: args.use_agent,
          confirm: args.confirm
        });
      })
  );

  server.registerTool(
    "upload_files",
    {
      title: "Upload files with a vault SSH key",
      description:
        "Upload 1-20 regular files with scp using an automatically deleted temporary 0600 private key. Existing remote files are protected unless overwrite=true.",
      inputSchema: {
        item_id: z.string().min(1),
        local_paths: z.array(z.string().min(1)).min(1).max(20),
        remote_directory: z.string().min(1),
        overwrite: z.boolean().optional(),
        timeout_ms: z.number().int().positive().max(300000).optional()
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true
      }
    },
    async (args) =>
      wrap(async () => {
        const target = await sshTarget(args.item_id);
        return uploadFiles(target, args.local_paths, args.remote_directory, {
          overwrite: args.overwrite,
          timeoutMs: args.timeout_ms
        });
      })
  );

  server.registerTool(
    "download_files",
    {
      title: "Download files with a vault SSH key",
      description:
        "Download 1-20 explicitly named remote files with scp using an automatically deleted temporary 0600 private key. Wildcards are not accepted.",
      inputSchema: {
        item_id: z.string().min(1),
        remote_paths: z.array(z.string().min(1)).min(1).max(20),
        local_directory: z.string().min(1),
        overwrite: z.boolean().optional(),
        timeout_ms: z.number().int().positive().max(300000).optional()
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: true
      }
    },
    async (args) =>
      wrap(async () => {
        const target = await sshTarget(args.item_id);
        return downloadFiles(target, args.remote_paths, args.local_directory, {
          overwrite: args.overwrite,
          timeoutMs: args.timeout_ms
        });
      })
  );

  registerReadTool(
    server,
    "deploy_artifact_confirmation",
    "Build a checksum-bound atomic deployment plan and return its exact confirmation token. This does not upload or modify the server.",
    deploymentInputSchema(),
    async (args) => {
      const target = await sshTarget(args.item_id);
      const plan = await createDeploymentPlan(target, deploymentRequest(args));
      return { plan, confirmation: deploymentConfirmation(plan) };
    }
  );

  server.registerTool(
    "deploy_artifact",
    {
      title: "Atomically deploy one artifact",
      description:
        "Upload a checksum-bound artifact, back up the current target, atomically replace it, optionally restart a systemd service, run a health check, and roll back on failure.",
      inputSchema: {
        ...deploymentInputSchema(),
        confirm: z.string().min(1),
        timeout_ms: z.number().int().positive().max(300000).optional()
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true
      }
    },
    async (args) =>
      wrap(async () => {
        const target = await sshTarget(args.item_id);
        return deployArtifact(
          target,
          deploymentRequest(args),
          args.confirm,
          args.timeout_ms
        );
      })
  );

  registerReadTool(
    server,
    "ssh_command_confirmation",
    "Return the exact confirmation token required for a dangerous SSH command.",
    {
      item_id: z.string().min(1),
      command: z.string().min(1)
    },
    async (args) => {
      const target = await sshTarget(args.item_id);
      return {
        alias: target.alias,
        confirmation: commandConfirmation(target.alias, args.command)
      };
    }
  );

  return server;
}

function defaultTtl(env: NodeJS.ProcessEnv): number {
  const parsed = Number.parseInt(
    env.VAULTWARDEN_BRIDGE_DEFAULT_SSH_TTL_SECONDS || "28800",
    10
  );
  return Number.isInteger(parsed) && parsed > 0 ? parsed : 28800;
}

function deploymentInputSchema() {
  return {
    item_id: z.string().min(1),
    local_path: z.string().min(1),
    remote_path: z.string().min(1),
    backup_directory: z.string().min(1).optional(),
    service: z.string().min(1).optional(),
    healthcheck_url: z.string().url().optional(),
    owner: z.string().min(1).optional(),
    group: z.string().min(1).optional(),
    mode: z.string().regex(/^0[0-7]{3}$/).optional()
  };
}

function deploymentRequest(args: {
  local_path: string;
  remote_path: string;
  backup_directory?: string;
  service?: string;
  healthcheck_url?: string;
  owner?: string;
  group?: string;
  mode?: string;
}) {
  return {
    localPath: args.local_path,
    remotePath: args.remote_path,
    backupDirectory: args.backup_directory,
    service: args.service,
    healthcheckUrl: args.healthcheck_url,
    owner: args.owner,
    group: args.group,
    mode: args.mode
  };
}

function environmentStatus(env: NodeJS.ProcessEnv): Array<{ name: string; status: "set" | "not set" }> {
  return [
    "BW_SERVER",
    "BW_SESSION",
    "BW_CLIENTID",
    "BW_CLIENTSECRET",
    "SSH_AUTH_SOCK"
  ].map((name) => ({
    name,
    status: env[name] ? "set" : "not set"
  }));
}

function registerReadTool<TArgs extends Record<string, z.ZodTypeAny>>(
  server: McpServer,
  name: string,
  description: string,
  inputSchema: TArgs,
  handler: (args: z.output<z.ZodObject<TArgs>>) => Promise<unknown> | unknown
): void {
  server.registerTool(
    name,
    {
      title: name,
      description,
      inputSchema,
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: true
      }
    },
    (async (args: unknown) =>
      wrap(() => handler(args as z.output<z.ZodObject<TArgs>>))) as never
  );
}

async function wrap(
  handler: () => Promise<unknown> | unknown
): Promise<CallToolResult> {
  try {
    const data = await handler();
    return {
      content: [
        {
          type: "text" as const,
          text: JSON.stringify(redactObject(data), null, 2)
        }
      ]
    };
  } catch (error) {
    return {
      isError: true,
      content: [
        {
          type: "text" as const,
          text:
            error instanceof Error
              ? `${error.name}: ${error.message}`
              : String(error)
        }
      ]
    };
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const server = buildServer(loadProfileEnvironment());
  const transport = new StdioServerTransport();
  server.connect(transport).catch((error: unknown) => {
    console.error(error);
    process.exit(1);
  });
}
