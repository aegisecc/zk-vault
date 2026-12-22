// On-device "server" for the standalone app. It speaks the same HTTP API as
// server/app.js, but runs in-page as a fetch() replacement and persists to
// IndexedDB (or an injected store in tests). It stores exactly what the remote
// server stores: salts, KDF params, a hash of the auth key, wrapped keys and the
// encrypted vault. No plaintext, no keys.
//
// Sharing needs other users, so those endpoints answer 501 here.

import { fromB64, randomBytes, toB64, toHex, utf8 } from "../crypto/encoding";

export interface UserRecord {
  username: string;
  salt: string;
  kdf: { alg: "argon2id"; m: number; t: number; p: number };
  authHash: string;
  authSalt: string;
  rcAuthHash: string;
  rcAuthSalt: string;
  wrappedVaultKey: string;
  wrappedVaultKeyRecovery: string;
  publicKey: string;
  wrappedPrivateKey: string;
  vault: string;
  vaultVersion: number;
  createdAt: number;
  updatedAt: number;
  /** throttling survives app restarts */
  failures: number;
  lockedUntil: number;
}

export interface RecordStore {
  get(username: string): Promise<UserRecord | undefined>;
  put(rec: UserRecord): Promise<void>;
  delete(username: string): Promise<void>;
  list(): Promise<string[]>;
}

// ---------- IndexedDB store ----------

export function indexedDbStore(dbName = "zk-vault"): RecordStore {
  const open = () =>
    new Promise<IDBDatabase>((resolve, reject) => {
      const req = indexedDB.open(dbName, 1);
      req.onupgradeneeded = () => req.result.createObjectStore("users", { keyPath: "username" });
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  let dbp: Promise<IDBDatabase> | null = null;
  const tx = async <T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> => {
    dbp ??= open();
    const db = await dbp;
    return new Promise<T>((resolve, reject) => {
      const t = db.transaction("users", mode);
      const r = fn(t.objectStore("users"));
      t.oncomplete = () => resolve(r.result);
      t.onerror = () => reject(t.error);
      t.onabort = () => reject(t.error);
    });
  };
  return {
    get: (u) => tx("readonly", (s) => s.get(u) as IDBRequest<UserRecord | undefined>),
    put: async (rec) => void (await tx("readwrite", (s) => s.put(rec))),
    delete: async (u) => void (await tx("readwrite", (s) => s.delete(u))),
    list: async () => (await tx("readonly", (s) => s.getAllKeys())).map(String),
  };
}

export function memoryStore(): RecordStore {
  const m = new Map<string, UserRecord>();
  const clone = <T>(x: T): T => (x === undefined ? x : structuredClone(x));
  return {
    get: async (u) => clone(m.get(u)),
    put: async (r) => void m.set(r.username, clone(r)),
    delete: async (u) => void m.delete(u),
    list: async () => [...m.keys()],
  };
}

// ---------- helpers ----------

class HttpError extends Error {
  constructor(public status: number, public code: string, message = code) {
    super(message);
  }
}

const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{2,31}$/;
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function username(v: unknown): string {
  if (typeof v !== "string") throw new HttpError(400, "bad_username");
  const u = v.normalize("NFKC").trim().toLowerCase();
  if (!USERNAME_RE.test(u)) throw new HttpError(400, "bad_username", "username must be 3-32 chars: a-z 0-9 . _ -");
  return u;
}

function b64(v: unknown, name: string, min = 1, max = 4096): string {
  if (typeof v !== "string" || v.length < min || v.length > max || !B64_RE.test(v)) {
    throw new HttpError(400, "bad_request", `invalid ${name}`);
  }
  return v;
}

function kdf(v: unknown): UserRecord["kdf"] {
  const k = v as UserRecord["kdf"];
  const ok =
    k && k.alg === "argon2id" && [k.m, k.t, k.p].every(Number.isInteger) &&
    k.m >= 19456 && k.m <= 1048576 && k.t >= 1 && k.t <= 20 && k.p >= 1 && k.p <= 8 && k.m * k.t >= 19456 * 2;
  if (!ok) throw new HttpError(400, "weak_kdf", "KDF parameters rejected");
  return { alg: "argon2id", m: k.m, t: k.t, p: k.p };
}

const authKey = (v: unknown, name = "authKey") => b64(v, name, 40, 64);
const MAX_VAULT = 8 * 1024 * 1024;

/** authKey is already a 256-bit Argon2+HKDF output, so a salted SHA-256 is sufficient here. */
async function hashKey(keyB64: string, saltB64 = toB64(randomBytes(16))) {
  const d = await crypto.subtle.digest("SHA-256", new Uint8Array([...fromB64(saltB64), ...fromB64(keyB64)]));
  return { hash: toB64(new Uint8Array(d)), salt: saltB64 };
}

function constantTimeEq(a: string, b: string) {
  if (a.length !== b.length) return false;
  let x = 0;
  for (let i = 0; i < a.length; i++) x |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return x === 0;
}

async function fakeSalt(u: string) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(`zkv-local-prelogin|${u}`)));
  return toB64(d.subarray(0, 16));
}

const DEFAULT_KDF = { alg: "argon2id" as const, m: 65536, t: 3, p: 1 };
const FREE_FAILURES = 5;
const MAX_LOCK_MS = 5 * 60_000;

// ---------- the handler ----------

export function createLocalServer(store: RecordStore, now: () => number = Date.now) {
  const sessions = new Map<string, string>(); // token -> username (memory only)

  async function check(rec: UserRecord | undefined, key: string, which: "pw" | "rc") {
    if (rec && rec.lockedUntil > now()) {
      const e = new HttpError(429, "rate_limited", "too many attempts, try again later");
      throw Object.assign(e, { retryAfter: Math.ceil((rec.lockedUntil - now()) / 1000) });
    }
    const [h, s] = which === "rc" ? [rec?.rcAuthHash, rec?.rcAuthSalt] : [rec?.authHash, rec?.authSalt];
    const { hash } = await hashKey(key, s ?? "AAAAAAAAAAAAAAAAAAAAAA==");
    if (!rec || !constantTimeEq(hash, h ?? "")) {
      if (rec) {
        rec.failures++;
        if (rec.failures > FREE_FAILURES) rec.lockedUntil = now() + Math.min(MAX_LOCK_MS, 1000 * 2 ** (rec.failures - FREE_FAILURES));
        await store.put(rec);
      }
      throw new HttpError(401, "invalid_credentials", "invalid username or password");
    }
    if (rec.failures) {
      rec.failures = 0;
      rec.lockedUntil = 0;
      await store.put(rec);
    }
  }

  const newToken = () => {
    const t = toHex(randomBytes(32));
    return t;
  };

  const bundle = (r: UserRecord) => ({
    userId: 1,
    username: r.username,
    salt: r.salt,
    kdf: r.kdf,
    wrappedVaultKey: r.wrappedVaultKey,
    publicKey: r.publicKey,
    wrappedPrivateKey: r.wrappedPrivateKey,
    vault: r.vault,
    vaultVersion: r.vaultVersion,
  });

  async function authed(headers: Headers): Promise<{ rec: UserRecord; token: string }> {
    const m = /^Bearer (\w{20,100})$/.exec(headers.get("authorization") ?? "");
    const u = m && sessions.get(m[1]);
    const rec = u ? await store.get(u) : undefined;
    if (!m || !rec) throw new HttpError(401, "unauthenticated");
    return { rec, token: m[1] };
  }

  async function route(method: string, path: string, body: Record<string, unknown>, headers: Headers): Promise<[number, unknown]> {
    const key = `${method} ${path}`;
    switch (key) {
      case "POST /api/prelogin": {
        const u = username(body.username);
        const r = await store.get(u);
        return [200, r ? { salt: r.salt, kdf: r.kdf } : { salt: await fakeSalt(u), kdf: DEFAULT_KDF }];
      }
      case "POST /api/register": {
        const u = username(body.username);
        if (await store.get(u)) throw new HttpError(409, "username_taken", "username is taken");
        const a = await hashKey(authKey(body.authKey));
        const rc = await hashKey(authKey(body.recoveryAuthKey, "recoveryAuthKey"));
        const t = now();
        await store.put({
          username: u,
          salt: b64(body.salt, "salt", 22, 64),
          kdf: kdf(body.kdf),
          authHash: a.hash,
          authSalt: a.salt,
          rcAuthHash: rc.hash,
          rcAuthSalt: rc.salt,
          wrappedVaultKey: b64(body.wrappedVaultKey, "wrappedVaultKey", 40, 200),
          wrappedVaultKeyRecovery: b64(body.wrappedVaultKeyRecovery, "wrappedVaultKeyRecovery", 40, 200),
          publicKey: b64(body.publicKey, "publicKey", 80, 200),
          wrappedPrivateKey: b64(body.wrappedPrivateKey, "wrappedPrivateKey", 100, 600),
          vault: b64(body.vault, "vault", 40, MAX_VAULT),
          vaultVersion: 1,
          createdAt: t,
          updatedAt: t,
          failures: 0,
          lockedUntil: 0,
        });
        const token = newToken();
        sessions.set(token, u);
        return [201, { token, userId: 1 }];
      }
      case "POST /api/login": {
        const u = username(body.username);
        const r = await store.get(u);
        await check(r, authKey(body.authKey), "pw");
        const token = newToken();
        sessions.set(token, u);
        return [200, { token, ...bundle(r!) }];
      }
      case "POST /api/recovery/begin": {
        const r = await store.get(username(body.username));
        await check(r, authKey(body.recoveryAuthKey, "recoveryAuthKey"), "rc");
        return [200, { wrappedVaultKeyRecovery: r!.wrappedVaultKeyRecovery }];
      }
      case "POST /api/recovery/complete": {
        const u = username(body.username);
        const r = await store.get(u);
        await check(r, authKey(body.recoveryAuthKey, "recoveryAuthKey"), "rc");
        const a = await hashKey(authKey(body.authKey));
        const rc = await hashKey(authKey(body.newRecoveryAuthKey, "newRecoveryAuthKey"));
        Object.assign(r!, {
          salt: b64(body.salt, "salt", 22, 64),
          kdf: kdf(body.kdf),
          authHash: a.hash,
          authSalt: a.salt,
          rcAuthHash: rc.hash,
          rcAuthSalt: rc.salt,
          wrappedVaultKey: b64(body.wrappedVaultKey, "wrappedVaultKey", 40, 200),
          wrappedVaultKeyRecovery: b64(body.newWrappedVaultKeyRecovery, "newWrappedVaultKeyRecovery", 40, 200),
          updatedAt: now(),
        });
        await store.put(r!);
        for (const [t, owner] of sessions) if (owner === u) sessions.delete(t);
        const token = newToken();
        sessions.set(token, u);
        return [200, { token, ...bundle(r!) }];
      }
    }

    // ----- authenticated -----
    const { rec, token } = await authed(headers);
    switch (key) {
      case "POST /api/logout":
        sessions.delete(token);
        return [204, null];
      case "GET /api/vault":
        return [200, { vault: rec.vault, vaultVersion: rec.vaultVersion }];
      case "PUT /api/vault": {
        const vault = b64(body.vault, "vault", 40, MAX_VAULT);
        if (!Number.isInteger(body.baseVersion)) throw new HttpError(400, "bad_request", "baseVersion required");
        if (body.baseVersion !== rec.vaultVersion) return [409, { error: "conflict", vault: rec.vault, vaultVersion: rec.vaultVersion }];
        rec.vault = vault;
        rec.vaultVersion++;
        rec.updatedAt = now();
        await store.put(rec);
        return [200, { vaultVersion: rec.vaultVersion }];
      }
      case "POST /api/account/password": {
        await check(rec, authKey(body.currentAuthKey, "currentAuthKey"), "pw");
        const a = await hashKey(authKey(body.authKey));
        const fresh = (await store.get(rec.username))!;
        Object.assign(fresh, {
          salt: b64(body.salt, "salt", 22, 64),
          kdf: kdf(body.kdf),
          authHash: a.hash,
          authSalt: a.salt,
          wrappedVaultKey: b64(body.wrappedVaultKey, "wrappedVaultKey", 40, 200),
          updatedAt: now(),
        });
        await store.put(fresh);
        for (const [t, owner] of sessions) if (owner === rec.username && t !== token) sessions.delete(t);
        return [200, { ok: true }];
      }
      case "POST /api/account/recovery-code": {
        await check(rec, authKey(body.currentAuthKey, "currentAuthKey"), "pw");
        const rc = await hashKey(authKey(body.recoveryAuthKey, "recoveryAuthKey"));
        const fresh = (await store.get(rec.username))!;
        Object.assign(fresh, {
          rcAuthHash: rc.hash,
          rcAuthSalt: rc.salt,
          wrappedVaultKeyRecovery: b64(body.wrappedVaultKeyRecovery, "wrappedVaultKeyRecovery", 40, 200),
          updatedAt: now(),
        });
        await store.put(fresh);
        return [200, { ok: true }];
      }
      case "POST /api/account/delete":
        await check(rec, authKey(body.currentAuthKey, "currentAuthKey"), "pw");
        await store.delete(rec.username);
        for (const [t, owner] of sessions) if (owner === rec.username) sessions.delete(t);
        return [204, null];
    }
    if (path.startsWith("/api/shares") || path.startsWith("/api/users/")) {
      throw new HttpError(501, "not_available", "sharing isn't available in the offline app");
    }
    throw new HttpError(404, "not_found");
  }

  /** Drop-in replacement for fetch() that serves /api/* locally. */
  const localFetch: typeof fetch = async (input, init) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url, "http://local");
    const method = (init?.method ?? "GET").toUpperCase();
    let body: Record<string, unknown> = {};
    if (typeof init?.body === "string") {
      try {
        body = JSON.parse(init.body);
      } catch {
        return json(400, { error: "bad_json" });
      }
    }
    try {
      const [status, data] = await route(method, url.pathname, body ?? {}, new Headers(init?.headers));
      return status === 204 ? new Response(null, { status }) : json(status, data);
    } catch (e) {
      if (e instanceof HttpError) {
        const headers: Record<string, string> = {};
        const ra = (e as HttpError & { retryAfter?: number }).retryAfter;
        if (ra) headers["Retry-After"] = String(ra);
        return json(e.status, { error: e.code, message: e.message }, headers);
      }
      console.error(e);
      return json(500, { error: "internal" });
    }
  };

  return { fetch: localFetch, store };
}

function json(status: number, data: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json", ...headers } });
}

// ---------- encrypted backup ----------

export interface BackupFile {
  format: "zk-vault-backup";
  version: 1;
  exportedAt: string;
  record: Omit<UserRecord, "failures" | "lockedUntil">;
}

/** Everything in the backup is already ciphertext/salts/hashes — useless without the master password or recovery code. */
export async function exportBackup(store: RecordStore, username: string): Promise<string> {
  const r = await store.get(username);
  if (!r) throw new Error("no such account on this device");
  const { failures: _f, lockedUntil: _l, ...record } = r;
  const file: BackupFile = { format: "zk-vault-backup", version: 1, exportedAt: new Date().toISOString(), record };
  return JSON.stringify(file, null, 2);
}

export async function importBackup(store: RecordStore, text: string, overwrite = false): Promise<string> {
  let f: BackupFile;
  try {
    f = JSON.parse(text);
  } catch {
    throw new Error("that file isn't a ZK Vault backup");
  }
  if (f?.format !== "zk-vault-backup" || f.version !== 1 || !f.record) throw new Error("that file isn't a ZK Vault backup");
  const r = f.record;
  try {
    const u = username(r.username);
    if (u !== r.username) throw new Error();
    kdf(r.kdf);
    for (const k of ["salt", "authHash", "authSalt", "rcAuthHash", "rcAuthSalt", "wrappedVaultKey", "wrappedVaultKeyRecovery", "publicKey", "wrappedPrivateKey"] as const) {
      b64(r[k], k, 8, 1000);
    }
    b64(r.vault, "vault", 40, MAX_VAULT);
    if (!Number.isInteger(r.vaultVersion)) throw new Error();
  } catch {
    throw new Error("backup file is damaged or incomplete");
  }
  if (!overwrite && (await store.get(r.username))) throw new Error(`an account named "${r.username}" already exists on this device`);
  await store.put({ ...r, failures: 0, lockedUntil: 0 });
  return r.username;
}
