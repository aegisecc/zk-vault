// Master-password key derivation.
//
//   masterKey = Argon2id(NFKC(password), salt, params)          (slow, memory-hard)
//   authKey   = HKDF(masterKey, "zkv/v1/auth|<user>")            -> sent to server (proves knowledge)
//   kek       = HKDF(masterKey, "zkv/v1/kek|<user>")             -> never leaves the device
//
// The server only ever sees authKey, which cannot be turned back into the kek.

import { argon2id } from "hash-wasm";
import { hkdf, importAesKey } from "./aes";
import { toB64, utf8, wipe } from "./encoding";

export interface KdfParams {
  alg: "argon2id";
  /** memory in KiB */
  m: number;
  /** iterations */
  t: number;
  /** parallelism */
  p: number;
}

/** 64 MiB, 3 passes — comfortably above OWASP's Argon2id minimum. */
export const DEFAULT_KDF: KdfParams = { alg: "argon2id", m: 65536, t: 3, p: 1 };

/**
 * Floor enforced on params the *server* hands us. A malicious server could otherwise
 * send weak params so that the authKey it receives becomes cheap to brute-force.
 */
export const MIN_KDF = { m: 19456, t: 1, p: 1 } as const; // OWASP floor: 19 MiB
const MAX_KDF = { m: 1048576, t: 20, p: 8 } as const; // refuse absurd params (DoS)

export class WeakKdfError extends Error {
  constructor(msg: string) {
    super(msg);
    this.name = "WeakKdfError";
  }
}

export function validateKdf(params: unknown): KdfParams {
  const p = params as KdfParams;
  if (!p || p.alg !== "argon2id") throw new WeakKdfError("unsupported KDF");
  for (const k of ["m", "t", "p"] as const) {
    if (!Number.isInteger(p[k])) throw new WeakKdfError(`bad KDF param ${k}`);
    if (p[k] < MIN_KDF[k]) throw new WeakKdfError(`KDF param ${k} below safe minimum`);
    if (p[k] > MAX_KDF[k]) throw new WeakKdfError(`KDF param ${k} too large`);
  }
  // OWASP equivalence: lower memory must be compensated with more passes.
  // (46 MiB × 1, 19 MiB × 2, 12 MiB × 3 …) ≈ at least 19 MiB × 2 of total work.
  if (p.m * p.t < 19456 * 2) throw new WeakKdfError("KDF cost below safe minimum");
  return { alg: "argon2id", m: p.m, t: p.t, p: p.p };
}

export const normalizeUsername = (u: string): string => u.normalize("NFKC").trim().toLowerCase();
export const normalizePassword = (p: string): string => p.normalize("NFKC");

export async function deriveMasterKey(
  password: string,
  salt: Uint8Array<ArrayBuffer>,
  params: KdfParams,
): Promise<Uint8Array<ArrayBuffer>> {
  validateKdf(params);
  if (salt.length < 16) throw new Error("salt too short");
  const out = await argon2id({
    password: utf8(normalizePassword(password)),
    salt,
    parallelism: params.p,
    iterations: params.t,
    memorySize: params.m,
    hashLength: 32,
    outputType: "binary",
  });
  return new Uint8Array(out);
}

export interface PasswordKeys {
  authKey: string; // base64, sent to server
  kek: CryptoKey; // non-extractable, wraps the vault key
}

/** Split a 256-bit high-entropy secret into an auth proof and a key-encryption key. */
export async function splitSecret(secret: Uint8Array<ArrayBuffer>, purpose: "pw" | "rc", username: string): Promise<PasswordKeys> {
  const authBytes = await hkdf(secret, `zkv/v1/${purpose}/auth|${username}`);
  const kekBytes = await hkdf(secret, `zkv/v1/${purpose}/kek|${username}`);
  const kek = await importAesKey(kekBytes, ["wrapKey", "unwrapKey"]);
  const authKey = toB64(authBytes);
  wipe(authBytes);
  wipe(kekBytes);
  return { authKey, kek };
}

export async function derivePasswordKeys(
  password: string,
  username: string,
  salt: Uint8Array<ArrayBuffer>,
  params: KdfParams,
): Promise<PasswordKeys> {
  const master = await deriveMasterKey(password, salt, params);
  try {
    return await splitSecret(master, "pw", username);
  } finally {
    wipe(master);
  }
}
