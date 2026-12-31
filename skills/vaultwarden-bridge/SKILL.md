---
name: vaultwarden-bridge
description: Check Bitwarden CLI availability and syntax, manage Vaultwarden items, folders, attachments and organization collections, or use stored credentials for authorized SSH commands, transfers and deployments.
---

# Vaultwarden Bridge

## Choose the right entry point

- For a local installation or syntax question, use `bw --version`, `bw --help` or help for a known command such as `bw list --help`. No connection, session or vault sync is needed. If the executable is missing, `get_bw_install_hint` provides platform-specific installation instructions.
- For the active vault, use `get_bridge_status`. The Bridge selects a server-specific CLI data directory and Keychain session. A separate shell's `bw status` can describe another account. When the user asks to sync, use `sync_vault`.
- For records, attachments, credentials, sharing and remote operations use the MCP tools below. Raw `bw list` and `bw get` results may contain secrets even for read-only requests. If MCP is unavailable, diagnose the connection and stop before reading vault data in a shell.

## Safety Rules

- Never print private keys, passwords, API tokens, or `BW_SESSION` values in chat.
- Never ask for or store the Vaultwarden master password.
- When login or unlock is needed on macOS, direct the user to run `node mcp/connect.mjs https://their-vault-host` from the installed plugin directory (two levels above this skill folder) in their own terminal. Password entry is hidden and the CLI session is saved in Keychain for that server profile.
- For `data_file`, `ssh_private_key_file`, and attachments, use only local files the user selected. Pass the path to the tool and keep file contents out of the conversation.
- Use `get_vault_ssh_public_key` for a native SSH item's public key. Use `save_vault_item_value` for one explicitly requested secret field and destination. Let the user's local program consume the owner-only file directly.

## Vault Items

1. Call `get_bridge_status` to check the server and unlock status. The item tools sync with the selected vault before operating.
2. Use `list_vault_items` to find accessible items by title, type, folder, collection, favorite status, or state. Use `get_vault_item` for metadata and the current revision. Resolve ambiguous names before a mutation.
3. Use `create_vault_item` and `update_vault_item` for logins, secure notes, cards, identities, and SSH keys. Use the current `revision_date` for edits. Supply private changes through a locally prepared JSON file or choose built-in generation for a password or SSH key.
   When the user selects an organization and requests Unassigned, set `organization_id` and `confirm_sharing` and omit `collection_ids`.
4. Use `trash_vault_item` for normal deletion. `restore_vault_item`, `archive_vault_item` and `unarchive_vault_item` handle other state changes. For permanent deletion, match the exact item in Trash and obtain explicit approval before `purge_vault_item`.
5. Use `list_vault_locations` for folders, organizations, and collections. Collection sharing, ownership transfer, or changes to an exact member or group assignment require confirmation of the destination and access in the user's request. Read `get_vault_collection_access` before editing an assignment. Review the exact target before deleting a folder, collection, or attachment.

## SSH Workflows

- Use `find_ssh_targets` before using an SSH credential to synchronize and find the target.
- SSH key items do not require a Codex-specific tag or custom field.
- Do not require `ssh-agent`. `run_ssh`, file transfers, and deployments safely use temporary `0600` keys by default.
- Use `ssh_agent_add` only when `get_bridge_status` reports that `SSH_AUTH_SOCK` is ready.
- After run_ssh, report connection, commandStatus and exitCode separately. Interpret nonzero exits using the command's semantics. On timeout, missing exit status or code 255, verify the remote state before retrying. An exit of zero alone does not prove a deployment succeeded.
- A failed vault sync leaves the cache unverified. Check the active profile and compare revisions before making a change. Preserve confirmation requirements.
- When using `run_ssh`, explain the target alias and command before invoking it.
- If a command is destructive or operationally risky, use `ssh_command_confirmation` first and ask the user for explicit approval before passing the confirmation token.
- Before `deploy_artifact`, call `deploy_artifact_confirmation`, show the plan without secrets, and obtain explicit user approval.
