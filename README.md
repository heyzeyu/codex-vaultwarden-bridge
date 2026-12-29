# Codex Vaultwarden Bridge

An independent Codex plugin for managing a Vaultwarden vault and using its SSH credentials from Codex. The plugin uses the official Bitwarden CLI (`bw`) and the signed-in account's Vaultwarden permissions.

## CLI or Bridge

| What you need | Entry point |
| --- | --- |
| Installed Bitwarden CLI version or command syntax | Run `bw --version`, `bw --help` or `bw list --help` locally. These checks need no vault session. |
| Active server, unlock status or synchronization | Use `get_bridge_status` or `sync_vault` in Codex. A terminal can select a different Bitwarden profile. |
| Sign in or unlock on macOS | Run the [local connection helper](#local-setup) in your own terminal. |
| Vault data, sharing, SSH or deployments | Use the Bridge's MCP tools. They apply profile checks and limit what is returned to the conversation. |

Even a read-only CLI operation can return a complete record. Keep raw vault JSON, unlock output and session values out of chat.

## Vault Management

| Workflow | Tools |
| --- | --- |
| Find accessible items by title, item type, folder, organization, collection, favorite, or state | `list_vault_items`, `get_vault_item` |
| Create or edit logins, secure notes, cards, identities, or SSH keys | `create_vault_item`, `update_vault_item` |
| Archive, restore, or delete items | `archive_vault_item`, `unarchive_vault_item`, `trash_vault_item`, `restore_vault_item`, `purge_vault_item` |
| List vaults and manage personal folders | `list_vault_locations`, `create_vault_folder`, `rename_vault_folder`, `delete_vault_folder` |
| Create, rename, or delete organization collections | `list_vault_organization_collections`, `create_vault_collection`, `rename_vault_collection`, `delete_vault_collection` |
| Look up organization members, inspect collection access, or change a member or group assignment | `list_vault_organization_members`, `get_vault_collection_access`, `set_vault_collection_access` |
| Share items with organization collections | `set_vault_item_collections`, `move_vault_item_to_organization` |
| Manage attachments | `add_vault_attachment`, `download_vault_attachment`, `delete_vault_attachment` |
| Read an SSH public key or save an explicitly selected protected field to a local file | `get_vault_ssh_public_key`, `save_vault_item_value` |

Item tools synchronize first. Include the revision from `get_vault_item` when editing a previously read item. Items in Trash can be restored. Permanent deletion and organization access changes require confirmation for the exact target. Organization management depends on the current account's role.

To create an item under an organization's Unassigned view, specify `organization_id` and confirm that destination with `confirm_sharing`. Omit `collection_ids` or pass an empty array.

Set `generate_password` to create a random login password. New SSH key items generate an Ed25519 key by default and can also import an OpenSSH key from `ssh_private_key_file`. For existing private values, point `data_file` to a locally prepared absolute path. A JSON input can include `notes`, `login`, `card`, `identity`, and `fields`. Specify only the fields to change. When supplied, `fields` replaces the entire custom-fields array. Treat the local input and any explicitly saved output as sensitive. Keys, passwords and notes are omitted from ordinary MCP responses.

## Security Model

Vaultwarden remains the source of truth. This plugin does not store your master password, API key, private keys, or `BW_SESSION` in the repository.

Secret handling in the Bridge

- The macOS connection helper uses a dedicated Bitwarden CLI profile per Vaultwarden URL. Keychain stores the unlock session for that profile.
- Item summaries contain metadata. Selected protected fields and local attachments can be saved to a user-approved path with owner-only permissions.
- Items that require the master-password prompt use the web vault for protected operations.
- SSH private keys are written only to `0600` temporary files
- `ssh_agent_add` deletes the temporary private key after adding it to `ssh-agent`
- `run_ssh` deletes the temporary private key after the command completes
- file transfers and deployments use automatically deleted `0600` temporary private keys
- output is redacted for private key blocks and common token shapes
- SSH key items are discovered without requiring a Codex-specific tag

## Vault Item Format

No Codex-specific note, tag, or custom field is required.

Recommended custom fields:

| Field | Example |
| --- | --- |
| `host` | `203.0.113.37` |
| `user` | `root` |
| `port` | `22` |
| `ssh_private_key` | OpenSSH private key |
| `ssh_public_key` | OpenSSH public key |

The plugin also understands Bitwarden SSH key items with `sshKey.privateKey`.

## Local Setup

The GitHub repository ships the prebuilt MCP server and connection helper. Marketplace users need Node.js 20+ and the Bitwarden CLI. Developers rebuilding from source can follow [Development](#development).

Install the Bitwarden CLI using Homebrew, the standalone download, or npm. The npm package for Bitwarden CLI 2026.11.2 requires Node.js 22+ and npm 10+. The Bridge has been checked with this CLI release. [Bitwarden CLI downloads](https://bitwarden.com/help/cli/)

```bash
# macOS with Homebrew
brew install bitwarden-cli

# npm with Node.js 22+ and npm 10+
npm install -g @bitwarden/cli
```

On macOS, connect from the plugin directory in your own terminal. Use the URL of your self-hosted vault. The helper prompts for your account on first login and hides master-password entry.

```bash
node mcp/connect.mjs https://vault.example.com
```

Start a new Codex session after switching the selected server. If a session locks, run the same connection command again. Existing environment-based installations can still use their own authenticated `bw` CLI profile when no Bridge profile is selected.

For repeated SSH access, use agent TTLs only when `get_bridge_status` reports that
`SSH_AUTH_SOCK` is ready:

```text
ssh_agent_add(item_id: "...", ttl_seconds: 28800)
```

Normal commands and file transfers do not require an agent. The bridge creates a temporary
`0600` private key and deletes it immediately after the operation.

Recommended server workflow:

```text
find_ssh_targets(query: "US VPS")
upload_files(item_id: "...", local_paths: ["/tmp/app"], remote_directory: "/tmp/releases")
deploy_artifact_confirmation(
  item_id: "...",
  local_path: "/tmp/app",
  remote_path: "/opt/app/app",
  service: "app.service",
  healthcheck_url: "http://127.0.0.1:8080/health"
)
# Ask the user to approve the returned plan, then call deploy_artifact with its token.
```

## Codex Plugin

The plugin manifest is in `.codex-plugin/plugin.json`.

The MCP server config is in `.mcp.json`:

```json
{
  "mcpServers": {
    "vaultwarden-bridge": {
      "command": "node",
      "args": ["./mcp/server.mjs"],
      "cwd": "."
    }
  }
}
```

## CLI and SSH Tools

| Tool | Purpose |
| --- | --- |
| `get_bridge_status` | Show `bw`, `ssh`, and `ssh-add` status without secrets |
| `get_bw_install_hint` | Show OS-aware `bw` install guidance without installing software |
| `configure_bw_server` | Run `bw config server <url>` |
| `login_with_api_key` | Run `bw login --apikey` using environment variables or Keychain |
| `login_with_keychain` | Load Keychain values, configure `BW_SERVER` when present, and run `bw login --apikey` |
| `get_keychain_status` | Show which supported values exist in env or Keychain without returning values |
| `save_bw_api_key_to_keychain` | Save `BW_CLIENTID`, `BW_CLIENTSECRET`, and optional `BW_SERVER` to macOS Keychain |
| `save_bw_session_to_keychain` | Save `BW_SESSION` to macOS Keychain |
| `clear_keychain_secret` | Delete one supported value from macOS Keychain |
| `sync_vault` | Refresh the local Bitwarden CLI cache |
| `find_ssh_targets` | Sync, discover SSH items, and explain ready/blocked status |
| `search_items` | Search vault item titles and return redacted summaries |
| `get_item_summary` | Return a redacted summary for one item |
| `ssh_agent_add` | Add an SSH key item to `ssh-agent` with a TTL |
| `run_ssh` | Run an SSH command using a vault SSH key item |
| `upload_files` | Upload explicitly named files with temporary credentials |
| `download_files` | Download explicitly named files with temporary credentials |
| `deploy_artifact_confirmation` | Preview a checksum-bound atomic deployment and get its confirmation token |
| `deploy_artifact` | Upload, back up, replace, restart, health-check, and roll back an artifact |
| `ssh_command_confirmation` | Get the confirmation token for a risky SSH command |

## Environment

| Variable | Default | Purpose |
| --- | --- | --- |
| `BW_SERVER` | unset | Informational; use `configure_bw_server` or `bw config server` for CLI config |
| `BW_SESSION` | unset | Bitwarden CLI unlock session |
| `BW_CLIENTID` | unset | Bitwarden API key client id |
| `BW_CLIENTSECRET` | unset | Bitwarden API key client secret |
| `VAULTWARDEN_BRIDGE_KEYCHAIN_SERVICE` | `codex-vaultwarden-bridge` | macOS Keychain service name |
| `VAULTWARDEN_BRIDGE_DEFAULT_SSH_TTL_SECONDS` | `28800` | Default ssh-agent TTL |

## Development

```bash
npm ci
npm run check
npm test
npm run build
npm run verify
```

## License

The plugin code is licensed under [MIT](LICENSE).

The icons identify Vaultwarden as the service this independent integration connects to. The black and white artwork is by Mathijs van Veluw and distributed under [AGPL-3.0](assets/LICENSE-AGPL-3.0.txt). The bundled SVG sources are unchanged. The PNGs render those originals, and the composer SVG selects between the originals by color scheme. [Upstream black icon](https://github.com/dani-garcia/vaultwarden/blob/7a10c27a9591567906f90071b7bf0f6370a3a64f/resources/vaultwarden-icon.svg) · [Upstream white icon](https://github.com/dani-garcia/vaultwarden/blob/7a10c27a9591567906f90071b7bf0f6370a3a64f/resources/vaultwarden-icon-white.svg)

The Vaultwarden artwork is derived from the Rust logo by the Rust Foundation, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). [Rust logo artwork policy](https://rustfoundation.org/policy/rust-trademark-policy/#art-license)
