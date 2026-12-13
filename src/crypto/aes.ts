// AES-256-GCM helpers + HKDF. Every ciphertext is bound to a context string (AAD)
// so a blob encrypted for one purpose/user cannot be swapped in for another.

import { concat, fromB64, randomBytes, toB64, utf8 } from "./encoding";

const FORMAT_V1 = 1;
const IV_LEN = 12;

export class DecryptError extends Error {
  constructor(message = "decryption failed (wrong key or tampered data)") {
    super(message);
    this.name = "DecryptError";
  }
}

const subtle = () => globalThis.crypto.subtle;

/** HKDF-SHA256. `ikm` must be high-entropy (never a raw password). */
export async function hkdf(
  ikm: Uint8Array<ArrayBuffer>,
  info: string,
  salt: Uint8Array<ArrayBuffer> = new Uint8Array(32),
  length = 32,
): Promise<Uint8Array<ArrayBuffer>> {
  const base = await subtle().importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await subtle().deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info: utf8(info) },
    base,
    length * 8,
  );
  return new Uint8Array(bits);
}

export type AesUsage = "encrypt" | "decrypt" | "wrapKey" | "unwrapKey";

export function importAesKey(
  raw: Uint8Array<ArrayBuffer>,
  usages: AesUsage[],
  extractable = false,
): Promise<CryptoKey> {
  if (raw.length !== 32) throw new Error("AES key must be 256-bit");
  return subtle().importKey("raw", raw, { name: "AES-GCM" }, extractable, usages);
}

export function generateAesKey(extractable: boolean): Promise<CryptoKey> {
  return subtle().generateKey({ name: "AES-GCM", length: 256 }, extractable, [
    "encrypt",
    "decrypt",
    "wrapKey",
    "unwrapKey",
  ]) as Promise<CryptoKey>;
}

function pack(iv: Uint8Array, ct: ArrayBuffer): string {
  return toB64(concat(new Uint8Array([FORMAT_V1]), iv, new Uint8Array(ct)));
}

function unpack(blob: string): { iv: Uint8Array<ArrayBuffer>; ct: Uint8Array<ArrayBuffer> } {
  let bytes: Uint8Array<ArrayBuffer>;
  try {
    bytes = fromB64(blob);
  } catch {
    throw new DecryptError("malformed ciphertext");
  }
  if (bytes.length < 1 + IV_LEN + 16 || bytes[0] !== FORMAT_V1) {
    throw new DecryptError("unsupported or malformed ciphertext");
  }
  return { iv: bytes.slice(1, 1 + IV_LEN), ct: bytes.slice(1 + IV_LEN) };
}

/** Encrypt bytes with a fresh random 96-bit IV. Output: base64(version || iv || ciphertext+tag). */
export async function aesEncrypt(key: CryptoKey, plaintext: Uint8Array<ArrayBuffer>, aad: string): Promise<string> {
  const iv = randomBytes(IV_LEN);
  const ct = await subtle().encrypt({ name: "AES-GCM", iv, additionalData: utf8(aad) }, key, plaintext);
  return pack(iv, ct);
}

export async function aesDecrypt(key: CryptoKey, blob: string, aad: string): Promise<Uint8Array<ArrayBuffer>> {
  const { iv, ct } = unpack(blob);
  try {
    const pt = await subtle().decrypt({ name: "AES-GCM", iv, additionalData: utf8(aad) }, key, ct);
    return new Uint8Array(pt);
  } catch {
    throw new DecryptError();
  }
}

/** Wrap a key (raw or pkcs8) under an AES-GCM wrapping key, bound to `aad`. */
export async function wrapKey(
  format: "raw" | "pkcs8",
  key: CryptoKey,
  wrappingKey: CryptoKey,
  aad: string,
): Promise<string> {
  const iv = randomBytes(IV_LEN);
  const ct = await subtle().wrapKey(format, key, wrappingKey, {
    name: "AES-GCM",
    iv,
    additionalData: utf8(aad),
  });
  return pack(iv, ct);
}

export async function unwrapKey(
  format: "raw" | "pkcs8",
  blob: string,
  wrappingKey: CryptoKey,
  aad: string,
  algorithm: AlgorithmIdentifier | EcKeyImportParams | AesKeyAlgorithm,
  extractable: boolean,
  usages: KeyUsage[],
): Promise<CryptoKey> {
  const { iv, ct } = unpack(blob);
  try {
    return await subtle().unwrapKey(
      format,
      ct,
      wrappingKey,
      { name: "AES-GCM", iv, additionalData: utf8(aad) },
      algorithm,
      extractable,
      usages,
    );
  } catch {
    throw new DecryptError();
  }
}
