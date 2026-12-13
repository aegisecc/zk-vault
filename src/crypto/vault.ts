// The vault: one JSON document, padded and encrypted as a single AES-GCM blob.

import { aesDecrypt, aesEncrypt } from "./aes";
import { fromUtf8, utf8 } from "./encoding";
import { aad } from "./keys";

export type BreachStatus = "unchecked" | "safe" | "breached";

export interface VaultEntry {
  id: string;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  tags: string[];
  favorite: boolean;
  createdAt: number;
  updatedAt: number;
  breach: { status: BreachStatus; count: number; checkedAt: number | null };
  /** usernames this entry is currently shared with */
  sharedWith: string[];
}

/** Public keys we've seen for other users. Pinned on first use; changes are flagged. */
export interface Contact {
  publicKey: string;
  fingerprint: string;
  verified: boolean;
  firstSeen: number;
}

export interface VaultSettings {
  autoLockMinutes: number;
  lockOnHidden: boolean;
  clipboardClearSeconds: number;
}

export interface VaultData {
  schema: 1;
  /** Our own public key, stored encrypted so the server can't swap it without detection. */
  ownPublicKey: string;
  entries: VaultEntry[];
  /** id -> deletedAt, so deletions survive a multi-device merge */
  tombstones: Record<string, number>;
  contacts: Record<string, Contact>;
  settings: VaultSettings;
}

export const DEFAULT_SETTINGS: VaultSettings = {
  autoLockMinutes: 15,
  lockOnHidden: false,
  clipboardClearSeconds: 30,
};

export const emptyVault = (ownPublicKey: string): VaultData => ({
  schema: 1,
  ownPublicKey,
  entries: [],
  tombstones: {},
  contacts: {},
  settings: { ...DEFAULT_SETTINGS },
});

/** Pad to a 1 KiB boundary so the ciphertext length leaks only a coarse item count. */
const PAD = 1024;

export async function encryptVault(vk: CryptoKey, data: VaultData, username: string): Promise<string> {
  const json = JSON.stringify(data);
  const padded = json + " ".repeat(PAD - (utf8(json).length % PAD));
  return aesEncrypt(vk, utf8(padded), aad.vault(username));
}

export async function decryptVault(vk: CryptoKey, blob: string, username: string): Promise<VaultData> {
  const data = JSON.parse(fromUtf8(await aesDecrypt(vk, blob, aad.vault(username)))) as VaultData;
  if (data.schema !== 1 || !Array.isArray(data.entries)) throw new Error("unrecognised vault format");
  data.tombstones ??= {};
  data.contacts ??= {};
  data.settings = { ...DEFAULT_SETTINGS, ...data.settings };
  return data;
}

/**
 * Merge a local vault with a newer copy from the server (another device saved first).
 * Per entry, the most recent `updatedAt` wins; deletions win over older edits.
 */
export function mergeVaults(local: VaultData, remote: VaultData): VaultData {
  const tombstones: Record<string, number> = { ...remote.tombstones };
  for (const [id, t] of Object.entries(local.tombstones)) tombstones[id] = Math.max(t, tombstones[id] ?? 0);

  const byId = new Map<string, VaultEntry>();
  for (const e of [...remote.entries, ...local.entries]) {
    const cur = byId.get(e.id);
    if (!cur || e.updatedAt > cur.updatedAt) byId.set(e.id, e);
  }
  const entries = [...byId.values()].filter((e) => !(tombstones[e.id] && tombstones[e.id] >= e.updatedAt));

  const contacts = { ...remote.contacts };
  for (const [name, c] of Object.entries(local.contacts)) {
    const r = contacts[name];
    // Never silently replace a pinned key with a different one.
    if (!r) contacts[name] = c;
    else if (r.publicKey === c.publicKey) contacts[name] = { ...r, verified: r.verified || c.verified };
  }

  return {
    schema: 1,
    ownPublicKey: local.ownPublicKey,
    entries,
    tombstones,
    contacts,
    settings: { ...remote.settings, ...local.settings },
  };
}
