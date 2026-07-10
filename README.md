# Codex Vaultwarden Bridge

A local Codex plugin that lets Codex use credentials stored in Vaultwarden or Bitwarden CLI without printing secrets in chat.

The bridge wraps the `bw` CLI and exposes a small MCP server for safe workflows:

- inspect Bitwarden CLI status
- get OS-aware `bw` CLI installation guidance
- configure the Vaultwarden server URL
- store Bitwarden CLI API credentials and sessions in macOS Keychain
- search vault items by title and return redacted summaries
- synchronize before SSH target discovery and explain blocked authorization clearly
- add an SSH key from Vaultwarden to `ssh-agent` with a TTL
- run SSH commands from a tagged vault item
- upload and download files without requiring `ssh-agent`
- deploy checksum-bound artifacts with backup, atomic replacement, health checks, and rollback
- require confirmation for risky SSH commands

## Security Model

Vaultwarden remains the source of truth. This plugin does not store your master password, API key, private keys, or `BW_SESSION` in the repository.

Secret handling defaults:

- vault item summaries never include secret values
- environment variables take priority over macOS Keychain values
- macOS Keychain values are looked up only for `BW_SERVER`, `BW_CLIENTID`, `BW_CLIENTSECRET`, and `BW_SESSION`
- SSH private keys are written only to `0600` temporary files
- `ssh_agent_add` deletes the temporary private key after adding it to `ssh-agent`
- `run_ssh` deletes the temporary private key after the command completes
- file transfers and deployments use automatically deleted `0600` temporary private keys
- output is redacted for private key blocks and common token shapes
- vault items must be tagged with `codex:ssh` by default

## Vault Item Format

Add `codex:ssh` to the item notes or a custom field named `codex`, `tag`, or `tags`.

Recommended custom fields:

| Field | Example |
| --- | --- |
| `host` | `172.93.188.37` |
| `user` | `root` |
| `port` | `22` |
| `ssh_private_key` | OpenSSH private key |
| `ssh_public_key` | OpenSSH public key |

The plugin also understands Bitwarden SSH key items with `sshKey.privateKey`.

## Local Setup

Install dependencies:

```bash
npm install
npm run build
```

Install and configure Bitwarden CLI:

```bash
# macOS with Homebrew
brew install bitwarden-cli

# Cross-platform npm fallback
npm install -g @bitwarden/cli

bw config server https://vault.example.com
bw login --apikey
bw unlock
export BW_SESSION="..."
```

The plugin intentionally does not bundle the `bw` binary. Use `get_bw_install_hint` to detect the current OS and get the recommended install command.

On macOS, you can save Bitwarden CLI values to Keychain instead of keeping them in `.mcp.json`:

```text
save_bw_api_key_to_keychain(
  client_id: "...",
  client_secret: "...",
  server_url: "https://vault.example.com"
)

save_bw_session_to_keychain(session: "...")
```

Then `login_with_keychain` and the vault lookup tools can use those values automatically when the matching environment variables are not set.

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

## Tools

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
| `VAULTWARDEN_BRIDGE_ALLOWED_TAG` | `codex:ssh` | Required tag for secret-bearing item use |
| `VAULTWARDEN_BRIDGE_REQUIRE_TAG` | `true` | Set `false` to allow untagged items |
| `VAULTWARDEN_BRIDGE_DEFAULT_SSH_TTL_SECONDS` | `28800` | Default ssh-agent TTL |

## Development

```bash
npm run check
npm test
npm run build
npm run verify
```

## License

MIT
