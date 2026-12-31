import type { BitwardenCli } from "./bitwarden.js";
import { redact } from "./redact.js";
import { summarizeItem, type VaultItemSummary } from "./vault.js";

export interface VaultSyncStatus {
  attempted: boolean;
  ok: boolean;
  message?: string;
}

export interface SshTargetDiscovery {
  sync: VaultSyncStatus;
  targets: VaultItemSummary[];
  readyCount: number;
  blockedCount: number;
  guidance: string;
}

type DiscoveryClient = Pick<BitwardenCli, "listItems" | "sync">;

export async function discoverSshTargets(
  bw: DiscoveryClient,
  options: { query?: string; sync?: boolean } = {}
): Promise<SshTargetDiscovery> {
  const sync = options.sync === false
    ? { attempted: false, ok: true }
    : await trySyncVault(bw);
  const items = await bw.listItems(options.query);
  const targets = items
    .map((item) => summarizeItem(item))
    .filter((item) => item.hasSshKey);
  const readyCount = targets.filter((item) => item.allowed).length;
  const blockedCount = targets.length - readyCount;

  let guidance = "SSH targets are ready for use.";
  if (targets.length === 0) {
    guidance = "No SSH key items matched. Try a broader title query.";
  }

  if (!sync.ok) {
    guidance = "Sync failed. Cached targets may be stale. Verify the selected profile and target before use." +
      (targets.length ? "" : " No SSH key items matched the local cache.");
  }
  return { sync, targets, readyCount, blockedCount, guidance };
}

export async function trySyncVault(
  bw: Pick<BitwardenCli, "sync">
): Promise<VaultSyncStatus> {
  try {
    const result = await bw.sync();
    return { attempted: true, ok: true, message: result.message };
  } catch (error) {
    return {
      attempted: true,
      ok: false,
      message: redact(error instanceof Error ? error.message : String(error))
    };
  }
}
