// Key hierarchy:
//
//   password ──Argon2id──► masterKey ──HKDF──► kek_pw ─┐
//   recovery code (160-bit) ──HKDF──────────► kek_rc ─┼─wraps──► vaultKey (random AES-256)
//                                                      │            │
//                                                      │            ├─encrypts──► vault blob
//                                                      │            └─wraps────► ECDH private key
//
// A random vault key (instead of using the password key directly) is what makes
// password changes and recovery possible without re-encrypting everything.

import { generateAesKey, hkdf, importAesKey, unwrapKey, wrapKey, aesDecrypt, aesEncrypt } from "./aes";
import { fromB64, fromBase32, fromUtf8, randomBytes, toB64, toBase32, toHex, utf8, wipe } from "./encoding";
import { splitSecret, type PasswordKeys } from "./kdf";

const subtle = () => globalThis.crypto.subtle;

export const aad = {
  vaultKeyPw: (u: string) => `zkv/v1/vk/pw|${u}`,
  vaultKeyRc: (u: string) => `zkv/v1/vk/rc|${u}`,
  privateKey: (u: string) => `zkv/v1/ecdh-priv|${u}`,
  vault: (u: string) => `zkv/v1/vault|${u}`,
  share: (from: string, to: string, entryId: string) => `zkv/v1/share|${from}|${to}|${entryId}`,
};

const VK_ALG = { name: "AES-GCM", length: 256 } as const;
const VK_USAGES: KeyUsage[] = ["encrypt", "decrypt", "wrapKey", "unwrapKey"];

/** New vault key. Extractable only so it can be wrapped; callers keep a non-extractable copy for use. */
export const newVaultKey = () => generateAesKey(true);

export const wrapVaultKey = (vk: CryptoKey, kek: CryptoKey, aadStr: string) => wrapKey("raw", vk, kek, aadStr);

/**
 * Unwrap the vault key. Day-to-day sessions use extractable=false so script code
 * (including injected script) cannot export the raw key bytes. Re-wrapping (password
 * change / new recovery code) unwraps a temporary extractable copy instead.
 */
export const unwrapVaultKey = (blob: string, kek: CryptoKey, aadStr: string, extractable = false) =>
  unwrapKey("raw", blob, kek, aadStr, VK_ALG, extractable, VK_USAGES);

// ---------- recovery code ----------

const RECOVERY_BYTES = 20; // 160 bits

export function newRecoveryCode(): string {
  const bytes = randomBytes(RECOVERY_BYTES);
  const code = toBase32(bytes).match(/.{1,4}/g)!.join("-");
  wipe(bytes);
  return code; // 32 chars → 8 groups of 4
}

export function parseRecoveryCode(code: string): Uint8Array<ArrayBuffer> {
  const bytes = fromBase32(code);
  if (bytes.length !== RECOVERY_BYTES) throw new Error("recovery code has the wrong length");
  return bytes;
}

/** Recovery code has 160 bits of entropy, so HKDF is enough — no slow KDF needed. */
export async function deriveRecoveryKeys(code: string, username: string): Promise<PasswordKeys> {
  const raw = parseRecoveryCode(code);
  try {
    const stretched = await hkdf(raw, "zkv/v1/rc/root", utf8("zkv-recovery-salt-v1"));
    return await splitSecret(stretched, "rc", username);
  } finally {
    wipe(raw);
  }
}

// ---------- ECDH identity (for sharing) ----------

const EC = { name: "ECDH", namedCurve: "P-256" } as const;

export interface Identity {
  publicKey: string; // spki base64 — public
  privateKey: CryptoKey; // non-extractable in sessions
}

export async function newIdentity(): Promise<{ publicKey: string; privateKey: CryptoKey }> {
  const kp = (await subtle().generateKey(EC, true, ["deriveBits"])) as CryptoKeyPair;
  const spki = new Uint8Array(await subtle().exportKey("spki", kp.publicKey));
  return { publicKey: toB64(spki), privateKey: kp.privateKey };
}

export const wrapPrivateKey = (priv: CryptoKey, vk: CryptoKey, username: string) =>
  wrapKey("pkcs8", priv, vk, aad.privateKey(username));

export const unwrapPrivateKey = (blob: string, vk: CryptoKey, username: string) =>
  unwrapKey("pkcs8", blob, vk, aad.privateKey(username), EC, false, ["deriveBits"]);

export async function importPublicKey(spkiB64: string): Promise<CryptoKey> {
  const bytes = fromB64(spkiB64);
  if (bytes.length > 200) throw new Error("public key too large");
  return subtle().importKey("spki", bytes, EC, true, []);
}

/** Human-comparable fingerprint of a public key: 160 bits of SHA-256, hex, grouped. */
export async function fingerprint(spkiB64: string): Promise<string> {
  const digest = new Uint8Array(await subtle().digest("SHA-256", fromB64(spkiB64)));
  return toHex(digest.subarray(0, 20)).toUpperCase().match(/.{4}/g)!.join(" ");
}

// ---------- sharing (static-static ECDH + per-share random salt) ----------

async function shareKey(myPriv: CryptoKey, theirPubB64: string, salt: Uint8Array<ArrayBuffer>, info: string) {
  const theirPub = await importPublicKey(theirPubB64);
  const shared = new Uint8Array(await subtle().deriveBits({ name: "ECDH", public: theirPub }, myPriv, 256));
  try {
    const keyBytes = await hkdf(shared, info, salt);
    try {
      return await importAesKey(keyBytes, ["encrypt", "decrypt"]);
    } finally {
      wipe(keyBytes);
    }
  } finally {
    wipe(shared);
  }
}

export interface SharePayload {
  salt: string;
  ciphertext: string;
}

/**
 * Encrypt a payload so only `to` can read it and `to` can tell it came from `from`
 * (static-static ECDH: only holders of either private key can derive the key).
 * Sender, recipient and entry id are bound into the AAD so the server cannot
 * re-target or relabel a share.
 */
export async function encryptShare(
  myPriv: CryptoKey,
  recipientPub: string,
  from: string,
  to: string,
  entryId: string,
  payload: unknown,
): Promise<SharePayload> {
  const salt = randomBytes(32);
  const info = aad.share(from, to, entryId);
  const key = await shareKey(myPriv, recipientPub, salt, info);
  const ciphertext = await aesEncrypt(key, utf8(JSON.stringify(payload)), info);
  return { salt: toB64(salt), ciphertext };
}

export async function decryptShare<T>(
  myPriv: CryptoKey,
  senderPub: string,
  from: string,
  to: string,
  entryId: string,
  share: SharePayload,
): Promise<T> {
  const info = aad.share(from, to, entryId);
  const key = await shareKey(myPriv, senderPub, fromB64(share.salt), info);
  return JSON.parse(fromUtf8(await aesDecrypt(key, share.ciphertext, info))) as T;
}
