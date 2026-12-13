// Client-side account + vault operations. Framework-free so it can be tested
// end-to-end against the real server without a browser.

import { ApiError, type Api, type KeyBundle } from "./api";
import { fromB64, randomBytes, toB64 } from "../crypto/encoding";
import {
  DEFAULT_KDF,
  derivePasswordKeys,
  normalizeUsername,
  validateKdf,
  type KdfParams,
  type PasswordKeys,
} from "../crypto/kdf";
import {
  aad,
  decryptShare,
  deriveRecoveryKeys,
  encryptShare,
  fingerprint,
  newIdentity,
  newRecoveryCode,
  newVaultKey,
  unwrapPrivateKey,
  unwrapVaultKey,
  wrapPrivateKey,
  wrapVaultKey,
} from "../crypto/keys";
import { decryptVault, emptyVault, encryptVault, mergeVaults, type VaultData, type VaultEntry } from "../crypto/vault";

export const MIN_PASSWORD_LENGTH = 12;

export interface Session {
  api: Api;
  username: string;
  userId: number;
  salt: string;
  kdf: KdfParams;
  wrappedVaultKey: string;
  vaultKey: CryptoKey; // non-extractable
  privateKey: CryptoKey; // non-extractable
  publicKey: string;
  vault: VaultData;
  vaultVersion: number;
}

export class KeyChangedError extends Error {
  constructor(
    public username: string,
    public oldFingerprint: string,
    public newFingerprint: string,
  ) {
    super(`${username}'s key has changed since you last shared with them`);
    this.name = "KeyChangedError";
  }
}

function checkPassword(pw: string) {
  if (pw.length < MIN_PASSWORD_LENGTH) throw new Error(`master password must be at least ${MIN_PASSWORD_LENGTH} characters`);
}

async function openSession(api: Api, b: KeyBundle, kek: CryptoKey): Promise<Session> {
  const u = b.username;
  const vaultKey = await unwrapVaultKey(b.wrappedVaultKey, kek, aad.vaultKeyPw(u));
  const privateKey = await unwrapPrivateKey(b.wrappedPrivateKey, vaultKey, u);
  const vault = await decryptVault(vaultKey, b.vault, u);
  // The authenticated vault records our real public key; a server-swapped key is caught here.
  if (vault.ownPublicKey !== b.publicKey) throw new Error("server returned a public key that doesn't match your vault");
  return {
    api,
    username: u,
    userId: b.userId,
    salt: b.salt,
    kdf: validateKdf(b.kdf),
    wrappedVaultKey: b.wrappedVaultKey,
    vaultKey,
    privateKey,
    publicKey: b.publicKey,
    vault,
    vaultVersion: b.vaultVersion,
  };
}

// ---------- registration / login ----------

export async function register(api: Api, rawUsername: string, password: string) {
  const username = normalizeUsername(rawUsername);
  checkPassword(password);

  const salt = randomBytes(16);
  const pw = await derivePasswordKeys(password, username, salt, DEFAULT_KDF);
  const recoveryCode = newRecoveryCode();
  const rc = await deriveRecoveryKeys(recoveryCode, username);

  const vk = await newVaultKey();
  const identity = await newIdentity();
  const body = {
    username,
    salt: toB64(salt),
    kdf: DEFAULT_KDF,
    authKey: pw.authKey,
    recoveryAuthKey: rc.authKey,
    wrappedVaultKey: await wrapVaultKey(vk, pw.kek, aad.vaultKeyPw(username)),
    wrappedVaultKeyRecovery: await wrapVaultKey(vk, rc.kek, aad.vaultKeyRc(username)),
    publicKey: identity.publicKey,
    wrappedPrivateKey: await wrapPrivateKey(identity.privateKey, vk, username),
    vault: await encryptVault(vk, emptyVault(identity.publicKey), username),
  };
  const { token, userId } = await api.register(body);
  api.token = token;

  // Re-open from the wrapped blobs so the session only holds non-extractable keys.
  const session = await openSession(api, { userId, ...body, vaultVersion: 1 }, pw.kek);
  return { session, recoveryCode };
}

export async function login(api: Api, rawUsername: string, password: string): Promise<Session> {
  const username = normalizeUsername(rawUsername);
  const pre = await api.prelogin(username);
  const kdf = validateKdf(pre.kdf); // refuse a server that downgrades our KDF
  const keys = await derivePasswordKeys(password, username, fromB64(pre.salt), kdf);
  const bundle = await api.login(username, keys.authKey);
  api.token = bundle.token;
  try {
    return await openSession(api, bundle, keys.kek);
  } catch (e) {
    await api.logout().catch(() => {});
    api.token = null;
    throw e;
  }
}

export async function logout(s: Session) {
  await s.api.logout().catch(() => {});
  s.api.token = null;
}

/** Re-derive from the current password and prove it locally by unwrapping the vault key. */
async function confirmPassword(s: Session, password: string): Promise<{ keys: PasswordKeys; vk: CryptoKey }> {
  const keys = await derivePasswordKeys(password, s.username, fromB64(s.salt), s.kdf);
  try {
    const vk = await unwrapVaultKey(s.wrappedVaultKey, keys.kek, aad.vaultKeyPw(s.username), true);
    return { keys, vk };
  } catch {
    throw new Error("current password is incorrect");
  }
}

export async function changePassword(s: Session, current: string, next: string) {
  checkPassword(next);
  const { keys, vk } = await confirmPassword(s, current);
  const salt = randomBytes(16);
  const nk = await derivePasswordKeys(next, s.username, salt, DEFAULT_KDF);
  const wrappedVaultKey = await wrapVaultKey(vk, nk.kek, aad.vaultKeyPw(s.username));
  await s.api.changePassword({
    currentAuthKey: keys.authKey,
    salt: toB64(salt),
    kdf: DEFAULT_KDF,
    authKey: nk.authKey,
    wrappedVaultKey,
  });
  Object.assign(s, { salt: toB64(salt), kdf: DEFAULT_KDF, wrappedVaultKey });
}

export async function regenerateRecoveryCode(s: Session, current: string): Promise<string> {
  const { keys, vk } = await confirmPassword(s, current);
  const code = newRecoveryCode();
  const rc = await deriveRecoveryKeys(code, s.username);
  await s.api.setRecoveryCode({
    currentAuthKey: keys.authKey,
    recoveryAuthKey: rc.authKey,
    wrappedVaultKeyRecovery: await wrapVaultKey(vk, rc.kek, aad.vaultKeyRc(s.username)),
  });
  return code;
}

/** Use the recovery code to set a new master password. The used code is replaced. */
export async function recover(api: Api, rawUsername: string, code: string, newPassword: string) {
  const username = normalizeUsername(rawUsername);
  checkPassword(newPassword);
  let rc: PasswordKeys;
  try {
    rc = await deriveRecoveryKeys(code, username);
  } catch {
    throw new Error("that recovery code isn't valid");
  }
  const { wrappedVaultKeyRecovery } = await api.recoveryBegin(username, rc.authKey);
  const vk = await unwrapVaultKey(wrappedVaultKeyRecovery, rc.kek, aad.vaultKeyRc(username), true);

  const salt = randomBytes(16);
  const pw = await derivePasswordKeys(newPassword, username, salt, DEFAULT_KDF);
  const newCode = newRecoveryCode();
  const rc2 = await deriveRecoveryKeys(newCode, username);

  const bundle = await api.recoveryComplete({
    username,
    recoveryAuthKey: rc.authKey,
    salt: toB64(salt),
    kdf: DEFAULT_KDF,
    authKey: pw.authKey,
    wrappedVaultKey: await wrapVaultKey(vk, pw.kek, aad.vaultKeyPw(username)),
    newRecoveryAuthKey: rc2.authKey,
    newWrappedVaultKeyRecovery: await wrapVaultKey(vk, rc2.kek, aad.vaultKeyRc(username)),
  });
  api.token = bundle.token;
  return { session: await openSession(api, bundle, pw.kek), recoveryCode: newCode };
}

export async function deleteAccount(s: Session, password: string) {
  const { keys } = await confirmPassword(s, password);
  await s.api.deleteAccount(keys.authKey);
  s.api.token = null;
}

// ---------- vault ----------

/** Save, merging with the server copy if another device saved in between. */
export async function saveVault(s: Session): Promise<void> {
  for (let attempt = 0; attempt < 4; attempt++) {
    const blob = await encryptVault(s.vaultKey, s.vault, s.username);
    try {
      const r = await s.api.putVault(blob, s.vaultVersion);
      s.vaultVersion = r.vaultVersion;
      return;
    } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 409) throw e;
      const remote = await decryptVault(s.vaultKey, String(e.body.vault), s.username);
      s.vault = mergeVaults(s.vault, remote);
      s.vaultVersion = Number(e.body.vaultVersion);
    }
  }
  throw new Error("could not save: vault keeps changing on another device");
}

export async function syncVault(s: Session): Promise<void> {
  const r = await s.api.getVault();
  if (r.vaultVersion === s.vaultVersion) return;
  const remote = await decryptVault(s.vaultKey, r.vault, s.username);
  s.vault = mergeVaults(s.vault, remote);
  s.vaultVersion = r.vaultVersion;
}

export function newEntry(partial: Partial<VaultEntry> = {}): VaultEntry {
  const t = Date.now();
  return {
    id: crypto.randomUUID(),
    title: "",
    username: "",
    password: "",
    url: "",
    notes: "",
    tags: [],
    favorite: false,
    createdAt: t,
    updatedAt: t,
    breach: { status: "unchecked", count: 0, checkedAt: null },
    sharedWith: [],
    ...partial,
  };
}

/** Insert or update an entry, save, then push fresh ciphertext to everyone it's shared with. */
export async function upsertEntry(s: Session, entry: VaultEntry): Promise<string[]> {
  const e = { ...entry, updatedAt: Date.now() };
  const i = s.vault.entries.findIndex((x) => x.id === e.id);
  if (i >= 0) s.vault.entries[i] = e;
  else s.vault.entries.push(e);
  await saveVault(s);
  const failed: string[] = [];
  for (const to of e.sharedWith) {
    try {
      await pushShare(s, e, to);
    } catch {
      failed.push(to);
    }
  }
  return failed;
}

export async function deleteEntry(s: Session, id: string) {
  const entry = s.vault.entries.find((e) => e.id === id);
  if (entry?.sharedWith.length) {
    const out = await s.api.outgoingShares();
    for (const sh of out.filter((x) => x.entryId === id)) await s.api.deleteShare(sh.id);
  }
  s.vault.entries = s.vault.entries.filter((e) => e.id !== id);
  s.vault.tombstones[id] = Date.now();
  await saveVault(s);
}

// ---------- sharing ----------

export interface RecipientInfo {
  username: string;
  publicKey: string;
  fingerprint: string;
  /** new = never seen; pinned = matches the key we saved; changed = DIFFERENT from the saved key */
  status: "new" | "pinned" | "changed";
  verified: boolean;
  pinnedFingerprint?: string;
}

export async function lookupRecipient(s: Session, rawUsername: string): Promise<RecipientInfo> {
  const username = normalizeUsername(rawUsername);
  if (username === s.username) throw new Error("you can't share with yourself");
  const { publicKey } = await s.api.publicKey(username);
  const fp = await fingerprint(publicKey);
  const c = s.vault.contacts[username];
  if (!c) return { username, publicKey, fingerprint: fp, status: "new", verified: false };
  if (c.publicKey === publicKey) return { username, publicKey, fingerprint: fp, status: "pinned", verified: c.verified };
  return { username, publicKey, fingerprint: fp, status: "changed", verified: false, pinnedFingerprint: c.fingerprint };
}

function pin(s: Session, r: { username: string; publicKey: string; fingerprint: string }, verified = false) {
  s.vault.contacts[r.username] = { publicKey: r.publicKey, fingerprint: r.fingerprint, verified, firstSeen: Date.now() };
}

export function setContactVerified(s: Session, username: string, verified: boolean) {
  const c = s.vault.contacts[username];
  if (c) c.verified = verified;
}

const sharedFields = (e: VaultEntry) => ({
  title: e.title,
  username: e.username,
  password: e.password,
  url: e.url,
  notes: e.notes,
  tags: e.tags,
  updatedAt: e.updatedAt,
});

export type SharedEntry = ReturnType<typeof sharedFields>;

/** Encrypt to the *pinned* key; refuses if the server now reports a different one. */
async function pushShare(s: Session, entry: VaultEntry, to: string) {
  const r = await lookupRecipient(s, to);
  if (r.status === "changed") throw new KeyChangedError(to, r.pinnedFingerprint!, r.fingerprint);
  const enc = await encryptShare(s.privateKey, r.publicKey, s.username, r.username, entry.id, sharedFields(entry));
  await s.api.putShare({ to: r.username, entryId: entry.id, ...enc });
}

/**
 * Share an entry. If the recipient's key changed since we pinned it, throws
 * KeyChangedError unless the caller explicitly accepts the new key.
 */
export async function shareEntry(s: Session, entryId: string, to: string, opts: { acceptNewKey?: boolean; verified?: boolean } = {}) {
  const entry = s.vault.entries.find((e) => e.id === entryId);
  if (!entry) throw new Error("entry not found");
  const r = await lookupRecipient(s, to);
  if (r.status === "changed" && !opts.acceptNewKey) throw new KeyChangedError(r.username, r.pinnedFingerprint!, r.fingerprint);
  if (r.status !== "pinned") pin(s, r, opts.verified ?? false);
  else if (opts.verified) setContactVerified(s, r.username, true);

  const enc = await encryptShare(s.privateKey, r.publicKey, s.username, r.username, entry.id, sharedFields(entry));
  await s.api.putShare({ to: r.username, entryId: entry.id, ...enc });
  if (!entry.sharedWith.includes(r.username)) entry.sharedWith.push(r.username);
  await saveVault(s);
}

export async function revokeShare(s: Session, entryId: string, to: string) {
  const out = await s.api.outgoingShares();
  for (const sh of out.filter((x) => x.entryId === entryId && x.to === to)) await s.api.deleteShare(sh.id);
  const entry = s.vault.entries.find((e) => e.id === entryId);
  if (entry) {
    entry.sharedWith = entry.sharedWith.filter((u) => u !== to);
    await saveVault(s);
  }
}

export interface ReceivedShare {
  id: string;
  from: string;
  fingerprint: string;
  keyStatus: "new" | "pinned" | "changed";
  verified: boolean;
  updatedAt: number;
  entry?: SharedEntry;
  error?: string;
}

/** Fetch + decrypt shares sent to us. Senders are pinned on first sight (TOFU). */
export async function loadIncoming(s: Session): Promise<ReceivedShare[]> {
  const rows = await s.api.incomingShares();
  let changed = false;
  const out: ReceivedShare[] = [];
  for (const r of rows) {
    const fp = await fingerprint(r.fromPublicKey);
    const c = s.vault.contacts[r.from];
    let keyStatus: ReceivedShare["keyStatus"] = "pinned";
    if (!c) {
      pin(s, { username: r.from, publicKey: r.fromPublicKey, fingerprint: fp });
      keyStatus = "new";
      changed = true;
    } else if (c.publicKey !== r.fromPublicKey) {
      keyStatus = "changed";
    }
    const item: ReceivedShare = {
      id: r.id,
      from: r.from,
      fingerprint: fp,
      keyStatus,
      verified: !!c?.verified && keyStatus === "pinned",
      updatedAt: r.updatedAt,
    };
    if (keyStatus === "changed") {
      item.error = "sender's key changed — not decrypted. Verify their new fingerprint first.";
    } else {
      try {
        item.entry = await decryptShare<SharedEntry>(s.privateKey, r.fromPublicKey, r.from, s.username, r.entryId, r);
      } catch {
        item.error = "could not decrypt (tampered or not meant for you)";
      }
    }
    out.push(item);
  }
  if (changed) await saveVault(s);
  return out;
}

export async function acceptChangedSenderKey(s: Session, from: string) {
  const { publicKey } = await s.api.publicKey(from);
  pin(s, { username: from, publicKey, fingerprint: await fingerprint(publicKey) });
  await saveVault(s);
}
