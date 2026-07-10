---
name: vaultwarden-bridge
description: Use when the user wants Codex to discover SSH targets, run commands, transfer files, or deploy artifacts with credentials stored in Vaultwarden without exposing secrets in chat.
---

# Vaultwarden Bridge

Use this plugin when a user asks Codex to use credentials stored in Vaultwarden.

## Safety Rules

- Never print private keys, passwords, API tokens, or `BW_SESSION` values in chat.
- Never ask for or store the Vaultwarden master password.
- Prefer macOS Keychain tools for Bitwarden CLI API credentials instead of `.mcp.json` secrets.
- Prefer `find_ssh_targets` before using a secret-bearing item; it synchronizes and explains blocked authorization.
- Only use items that are explicitly tagged with the configured allowed tag, default `codex:ssh`.
- Do not require `ssh-agent`. `run_ssh`, file transfers, and deployments safely use temporary `0600` keys by default.
- Use `ssh_agent_add` only when `get_bridge_status` reports that `SSH_AUTH_SOCK` is ready.
- When using `run_ssh`, explain the target alias and command before invoking it.
- If a command is destructive or operationally risky, use `ssh_command_confirmation` first and ask the user for explicit approval before passing the confirmation token.
- Before `deploy_artifact`, call `deploy_artifact_confirmation`, show the plan without secrets, and obtain explicit user approval.

## Typical Flow

1. Call `get_bridge_status` to confirm `bw`, `ssh`, and `scp` availability.
2. If needed on macOS, call `get_keychain_status` and use `save_bw_api_key_to_keychain` for `BW_CLIENTID`, `BW_CLIENTSECRET`, and optional `BW_SERVER`.
3. If needed, call `login_with_keychain` or `configure_bw_server` for the Vaultwarden URL.
4. Ask the user to unlock Bitwarden CLI locally if `bw status` reports `locked`; `BW_SESSION` may be saved with `save_bw_session_to_keychain`.
5. Use `find_ssh_targets` to synchronize and locate the server item. If it is blocked, relay its `blockedReason` directly.
6. Use `run_ssh` for commands and `upload_files` or `download_files` for transfer. Omit `use_agent` unless an agent is ready.
7. For a binary or artifact release, use `deploy_artifact_confirmation`, obtain approval, then call `deploy_artifact` with the exact returned token.
