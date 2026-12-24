// HTTP API. The server is deliberately "dumb": it authenticates users by a key
// derived on the client, and stores opaque ciphertext. It never sees the master
// password, the vault key, or any plaintext vault data.

import express from "express";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { Limiter, fakeSalt, hashAuthKey, newId, newToken, securityHeaders, sha256, verifyAuthKey } from "./security.js";

const SESSION_TTL_MS = 12 * 60 * 60_000; // absolute lifetime
const SESSION_IDLE_MS = 60 * 60_000; // idle timeout (client auto-locks sooner)
const DEFAULT_KDF = { alg: "argon2id", m: 65536, t: 3, p: 1 };
const MAX_VAULT = 8 * 1024 * 1024;
const MAX_SHARES_PER_OWNER = 1000;

class HttpError extends Error {
  constructor(status, code, message = code) {
    super(message);
    Object.assign(this, { status, code });
  }
}

// ---------- input validation ----------

const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{2,31}$/;
const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function username(v) {
  if (typeof v !== "string") throw new HttpError(400, "bad_username");
  const u = v.normalize("NFKC").trim().toLowerCase();
  if (!USERNAME_RE.test(u)) throw new HttpError(400, "bad_username", "username must be 3-32 chars: a-z 0-9 . _ -");
  return u;
}

function b64(v, name, min = 1, max = 4096) {
  if (typeof v !== "string" || v.length < min || v.length > max || !B64_RE.test(v)) {
    throw new HttpError(400, "bad_request", `invalid ${name}`);
  }
  return v;
}

function kdf(v) {
  const ok =
    v && v.alg === "argon2id" &&
    [v.m, v.t, v.p].every(Number.isInteger) &&
    v.m >= 19456 && v.m <= 1048576 && v.t >= 1 && v.t <= 20 && v.p >= 1 && v.p <= 8 &&
    v.m * v.t >= 19456 * 2;
  if (!ok) throw new HttpError(400, "weak_kdf", "KDF parameters rejected");
  return JSON.stringify({ alg: "argon2id", m: v.m, t: v.t, p: v.p });
}

const authKeyField = (v, name = "authKey") => b64(v, name, 40, 64);

// ---------- app ----------

/** Security events as one JSON line each on stderr. Never include keys, tokens or vault data. */
function logEvent(event, details) {
  console.warn(JSON.stringify({ time: new Date().toISOString(), event, ...details }));
}

export function createApp({ db, secret, staticDir, now = Date.now, limiterOptions, registerMax = 20, preloginMax = 300, maxSharesPerOwner = MAX_SHARES_PER_OWNER, requireHttps = false, log = logEvent } = {}) {
  if (!db) throw new Error("db required");
  if (!secret || secret.length < 32) throw new Error("server secret (>=32 chars) required");

  const app = express();
  app.disable("x-powered-by");
  app.use(securityHeaders);
  if (requireHttps) {
    app.use((req, res, next) => {
      if (req.secure) return next();
      // Never redirect API calls: the client would already have sent its secret in the clear.
      if (req.path.startsWith("/api") || !["GET", "HEAD"].includes(req.method)) return next(new HttpError(403, "https_required"));
      res.redirect(308, `https://${req.get("host")}${req.originalUrl}`);
    });
  }
  app.use("/api", (req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    next();
  });
  const loginLimiter = new Limiter({ ...limiterOptions, now }); // keyed by account+ip, with lockout
  const accountLimiter = new Limiter({ windowMax: 200, now }); // keyed by account, window only
  const ipLimiter = new Limiter({ windowMax: 200, freeFailures: 20, now }); // keyed by ip
  const registerLimiter = new Limiter({ windowMax: registerMax, now }); // keyed by ip; each account can store megabytes
  const preloginLimiter = new Limiter({ windowMax: preloginMax, now }); // keyed by ip

  const q = {
    userByName: db.prepare("SELECT * FROM users WHERE username = ?"),
    userById: db.prepare("SELECT * FROM users WHERE id = ?"),
    insertSession: db.prepare("INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen) VALUES (?, ?, ?, ?, ?)"),
    session: db.prepare("SELECT * FROM sessions WHERE token_hash = ?"),
    touchSession: db.prepare("UPDATE sessions SET last_seen = ? WHERE token_hash = ?"),
    deleteSession: db.prepare("DELETE FROM sessions WHERE token_hash = ?"),
    deleteSessionsExcept: db.prepare("DELETE FROM sessions WHERE user_id = ? AND token_hash != ?"),
    purgeSessions: db.prepare("DELETE FROM sessions WHERE expires_at < ? OR last_seen < ?"),
    deleteAllSessions: db.prepare("DELETE FROM sessions WHERE user_id = ?"),
  };

  const rateLimit = (keys) => {
    for (const [lim, key] of keys) {
      const wait = lim.check(key);
      if (wait > 0) throw Object.assign(new HttpError(429, "rate_limited", "too many attempts, try again later"), { retryAfter: Math.ceil(wait / 1000) });
    }
  };

  function issueSession(userId) {
    const token = newToken();
    const t = now();
    q.purgeSessions.run(t, t - SESSION_IDLE_MS);
    q.insertSession.run(sha256(token), userId, t, t + SESSION_TTL_MS, t);
    return token;
  }

  /** Verify an auth key with per-username + per-IP throttling. Throws a generic 401 on failure. */
  async function checkCredential(req, user, keyB64, which, uname) {
    // Exponential backoff per (account, ip) so one attacker can't lock the real user out;
    // a per-account window caps distributed guessing; a per-ip window caps spraying.
    const limKey = `${which}:${uname}|${req.ip}`;
    rateLimit([[loginLimiter, limKey], [accountLimiter, `${which}:${uname}`], [ipLimiter, `ip:${req.ip}`]]);
    const [hash, salt] = which === "rc" ? [user?.rc_auth_hash, user?.rc_auth_salt] : [user?.auth_hash, user?.auth_salt];
    // Always do the scrypt work, even for unknown users, so timing doesn't reveal existence.
    const ok = await verifyAuthKey(keyB64, hash ?? "AAAA", salt ?? "AAAAAAAAAAAAAAAAAAAAAA==");
    if (!user || !ok) {
      loginLimiter.failure(limKey);
      ipLimiter.failure(`ip:${req.ip}`);
      log(which === "rc" ? "recovery_failed" : "login_failed", { username: uname, ip: req.ip });
      throw new HttpError(401, "invalid_credentials", "invalid username or password");
    }
    loginLimiter.success(limKey);
  }

  const requireAuth = (req, _res, next) => {
    const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(req.get("authorization") ?? "");
    if (!m) return next(new HttpError(401, "unauthenticated"));
    const tokenHash = sha256(m[1]);
    const s = q.session.get(tokenHash);
    const t = now();
    if (!s || s.expires_at < t || s.last_seen + SESSION_IDLE_MS < t) {
      if (s) q.deleteSession.run(tokenHash);
      return next(new HttpError(401, "session_expired"));
    }
    q.touchSession.run(t, tokenHash);
    req.user = q.userById.get(s.user_id);
    req.tokenHash = tokenHash;
    next();
  };

  // Bodies are parsed late and small. Only the two routes that carry a whole vault accept
  // megabytes, and only after the registration limit or the session check has passed.
  const vaultBody = express.json({ limit: "12mb" });
  app.post("/api/register", (req, _res, next) => {
    try {
      rateLimit([[registerLimiter, req.ip]]);
      next();
    } catch (e) {
      next(e);
    }
  }, vaultBody);
  app.put("/api/vault", requireAuth, vaultBody);
  app.use("/api", express.json({ limit: "400kb" }));

  const route = (fn) => (req, res, next) => Promise.resolve(fn(req, res)).catch(next);

  const keyBundle = (u) => ({
    userId: u.id,
    username: u.username,
    salt: u.salt,
    kdf: JSON.parse(u.kdf),
    wrappedVaultKey: u.wrapped_vk_pw,
    publicKey: u.public_key,
    wrappedPrivateKey: u.wrapped_private_key,
    vault: u.vault,
    vaultVersion: u.vault_version,
  });

  // ----- unauthenticated -----

  app.post("/api/prelogin", route((req, res) => {
    rateLimit([[preloginLimiter, req.ip]]);
    const uname = username(req.body?.username);
    const u = q.userByName.get(uname);
    res.json(u ? { salt: u.salt, kdf: JSON.parse(u.kdf) } : { salt: fakeSalt(secret, uname), kdf: DEFAULT_KDF });
  }));

  app.post("/api/register", route(async (req, res) => {
    const b = req.body ?? {};
    const uname = username(b.username);
    const rec = {
      salt: b64(b.salt, "salt", 22, 64),
      kdf: kdf(b.kdf),
      authKey: authKeyField(b.authKey),
      recoveryAuthKey: authKeyField(b.recoveryAuthKey, "recoveryAuthKey"),
      wrappedVaultKey: b64(b.wrappedVaultKey, "wrappedVaultKey", 40, 200),
      wrappedVaultKeyRecovery: b64(b.wrappedVaultKeyRecovery, "wrappedVaultKeyRecovery", 40, 200),
      publicKey: b64(b.publicKey, "publicKey", 80, 200),
      wrappedPrivateKey: b64(b.wrappedPrivateKey, "wrappedPrivateKey", 100, 600),
      vault: b64(b.vault, "vault", 40, MAX_VAULT),
    };
    const a = await hashAuthKey(rec.authKey);
    const r = await hashAuthKey(rec.recoveryAuthKey);
    const t = now();
    try {
      const info = db.prepare(`INSERT INTO users
        (username, salt, kdf, auth_hash, auth_salt, rc_auth_hash, rc_auth_salt, wrapped_vk_pw, wrapped_vk_rc,
         public_key, wrapped_private_key, vault, vault_version, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`).run(
        uname, rec.salt, rec.kdf, a.hash, a.salt, r.hash, r.salt, rec.wrappedVaultKey, rec.wrappedVaultKeyRecovery,
        rec.publicKey, rec.wrappedPrivateKey, rec.vault, t, t,
      );
      res.status(201).json({ token: issueSession(Number(info.lastInsertRowid)), userId: Number(info.lastInsertRowid) });
    } catch (e) {
      if (String(e.message).includes("UNIQUE")) throw new HttpError(409, "username_taken", "username is taken");
      throw e;
    }
  }));

  app.post("/api/login", route(async (req, res) => {
    const uname = username(req.body?.username);
    const key = authKeyField(req.body?.authKey);
    const u = q.userByName.get(uname);
    await checkCredential(req, u, key, "pw", uname);
    res.json({ token: issueSession(u.id), ...keyBundle(u) });
  }));

  app.post("/api/recovery/begin", route(async (req, res) => {
    const uname = username(req.body?.username);
    const key = authKeyField(req.body?.recoveryAuthKey, "recoveryAuthKey");
    const u = q.userByName.get(uname);
    await checkCredential(req, u, key, "rc", uname);
    res.json({ wrappedVaultKeyRecovery: u.wrapped_vk_rc });
  }));

  app.post("/api/recovery/complete", route(async (req, res) => {
    const b = req.body ?? {};
    const uname = username(b.username);
    const key = authKeyField(b.recoveryAuthKey, "recoveryAuthKey");
    const u = q.userByName.get(uname);
    await checkCredential(req, u, key, "rc", uname);
    const salt = b64(b.salt, "salt", 22, 64);
    const kdfJson = kdf(b.kdf);
    const a = await hashAuthKey(authKeyField(b.authKey));
    const r = await hashAuthKey(authKeyField(b.newRecoveryAuthKey, "newRecoveryAuthKey"));
    db.prepare(`UPDATE users SET salt=?, kdf=?, auth_hash=?, auth_salt=?, rc_auth_hash=?, rc_auth_salt=?,
      wrapped_vk_pw=?, wrapped_vk_rc=?, updated_at=? WHERE id=?`).run(
      salt, kdfJson, a.hash, a.salt, r.hash, r.salt,
      b64(b.wrappedVaultKey, "wrappedVaultKey", 40, 200),
      b64(b.newWrappedVaultKeyRecovery, "newWrappedVaultKeyRecovery", 40, 200), now(), u.id,
    );
    log("recovery_used", { username: uname, ip: req.ip });
    q.deleteAllSessions.run(u.id); // recovery = possible compromise: kill every session
    res.json({ token: issueSession(u.id), ...keyBundle(q.userById.get(u.id)) });
  }));

  // ----- authenticated -----

  app.use("/api", (req, res, next) => {
    // unauthenticated routes above already returned
    requireAuth(req, res, next);
  });

  app.post("/api/logout", route((req, res) => {
    q.deleteSession.run(req.tokenHash);
    res.status(204).end();
  }));

  app.get("/api/vault", route((req, res) => {
    res.json({ vault: req.user.vault, vaultVersion: req.user.vault_version });
  }));

  app.put("/api/vault", route((req, res) => {
    const vault = b64(req.body?.vault, "vault", 40, MAX_VAULT);
    const base = req.body?.baseVersion;
    if (!Number.isInteger(base)) throw new HttpError(400, "bad_request", "baseVersion required");
    // Optimistic concurrency: refuse to overwrite a version this client hasn't seen.
    const r = db.prepare("UPDATE users SET vault=?, vault_version=vault_version+1, updated_at=? WHERE id=? AND vault_version=?")
      .run(vault, now(), req.user.id, base);
    if (r.changes === 0) {
      const cur = q.userById.get(req.user.id);
      return res.status(409).json({ error: "conflict", vault: cur.vault, vaultVersion: cur.vault_version });
    }
    res.json({ vaultVersion: base + 1 });
  }));

  app.post("/api/account/password", route(async (req, res) => {
    const b = req.body ?? {};
    await checkCredential(req, req.user, authKeyField(b.currentAuthKey, "currentAuthKey"), "pw", req.user.username);
    const a = await hashAuthKey(authKeyField(b.authKey));
    db.prepare("UPDATE users SET salt=?, kdf=?, auth_hash=?, auth_salt=?, wrapped_vk_pw=?, updated_at=? WHERE id=?").run(
      b64(b.salt, "salt", 22, 64), kdf(b.kdf), a.hash, a.salt,
      b64(b.wrappedVaultKey, "wrappedVaultKey", 40, 200), now(), req.user.id,
    );
    q.deleteSessionsExcept.run(req.user.id, req.tokenHash); // log out other devices
    log("password_changed", { username: req.user.username, ip: req.ip });
    res.json({ ok: true });
  }));

  app.post("/api/account/recovery-code", route(async (req, res) => {
    const b = req.body ?? {};
    await checkCredential(req, req.user, authKeyField(b.currentAuthKey, "currentAuthKey"), "pw", req.user.username);
    const r = await hashAuthKey(authKeyField(b.recoveryAuthKey, "recoveryAuthKey"));
    db.prepare("UPDATE users SET rc_auth_hash=?, rc_auth_salt=?, wrapped_vk_rc=?, updated_at=? WHERE id=?").run(
      r.hash, r.salt, b64(b.wrappedVaultKeyRecovery, "wrappedVaultKeyRecovery", 40, 200), now(), req.user.id,
    );
    res.json({ ok: true });
  }));

  app.post("/api/account/delete", route(async (req, res) => {
    await checkCredential(req, req.user, authKeyField(req.body?.currentAuthKey, "currentAuthKey"), "pw", req.user.username);
    db.prepare("DELETE FROM users WHERE id=?").run(req.user.id); // cascades sessions + shares
    log("account_deleted", { username: req.user.username, ip: req.ip });
    res.status(204).end();
  }));

  app.get("/api/users/:username/public-key", route((req, res) => {
    const u = q.userByName.get(username(req.params.username));
    if (!u) throw new HttpError(404, "not_found", "no such user");
    res.json({ username: u.username, publicKey: u.public_key });
  }));

  // ----- sharing -----

  app.put("/api/shares", route((req, res) => {
    const b = req.body ?? {};
    const to = q.userByName.get(username(b.to));
    if (!to) throw new HttpError(404, "not_found", "no such user");
    if (to.id === req.user.id) throw new HttpError(400, "bad_request", "cannot share with yourself");
    const entryId = typeof b.entryId === "string" && /^[A-Za-z0-9-]{8,64}$/.test(b.entryId) ? b.entryId : null;
    if (!entryId) throw new HttpError(400, "bad_request", "invalid entryId");
    const salt = b64(b.salt, "salt", 40, 64);
    const ciphertext = b64(b.ciphertext, "ciphertext", 40, 256 * 1024);
    const t = now();
    const id = newId();
    const { n } = db.prepare("SELECT COUNT(*) AS n FROM shares WHERE owner_id=? AND NOT (recipient_id=? AND entry_id=?)").get(req.user.id, to.id, entryId);
    if (n >= maxSharesPerOwner) throw new HttpError(403, "too_many_shares", "share limit reached, revoke some first");
    db.prepare(`INSERT INTO shares (id, owner_id, recipient_id, entry_id, salt, ciphertext, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (owner_id, recipient_id, entry_id) DO UPDATE SET salt=excluded.salt, ciphertext=excluded.ciphertext, updated_at=excluded.updated_at`)
      .run(id, req.user.id, to.id, entryId, salt, ciphertext, t, t);
    const row = db.prepare("SELECT id FROM shares WHERE owner_id=? AND recipient_id=? AND entry_id=?").get(req.user.id, to.id, entryId);
    res.json({ id: row.id });
  }));

  app.get("/api/shares/incoming", route((req, res) => {
    const rows = db.prepare(`SELECT s.id, s.entry_id, s.salt, s.ciphertext, s.updated_at, u.username AS from_user, u.public_key AS from_key
      FROM shares s JOIN users u ON u.id = s.owner_id WHERE s.recipient_id = ? ORDER BY s.updated_at DESC`).all(req.user.id);
    res.json(rows.map((r) => ({ id: r.id, entryId: r.entry_id, from: r.from_user, fromPublicKey: r.from_key, salt: r.salt, ciphertext: r.ciphertext, updatedAt: r.updated_at })));
  }));

  app.get("/api/shares/outgoing", route((req, res) => {
    const rows = db.prepare(`SELECT s.id, s.entry_id, s.updated_at, u.username AS to_user
      FROM shares s JOIN users u ON u.id = s.recipient_id WHERE s.owner_id = ? ORDER BY s.updated_at DESC`).all(req.user.id);
    res.json(rows.map((r) => ({ id: r.id, entryId: r.entry_id, to: r.to_user, updatedAt: r.updated_at })));
  }));

  app.delete("/api/shares/:id", route((req, res) => {
    // Owner revokes, or recipient dismisses.
    const r = db.prepare("DELETE FROM shares WHERE id = ? AND (owner_id = ? OR recipient_id = ?)").run(String(req.params.id), req.user.id, req.user.id);
    if (r.changes === 0) throw new HttpError(404, "not_found");
    res.status(204).end();
  }));

  app.use("/api", (_req, _res, next) => next(new HttpError(404, "not_found")));

  // ----- static frontend (production build) -----
  if (staticDir && existsSync(staticDir)) {
    app.use(express.static(staticDir, { index: false, maxAge: "1h" }));
    app.get(/^(?!\/api\/).*/, (_req, res) => res.sendFile(join(staticDir, "index.html")));
  }

  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, _next) => {
    if (err instanceof HttpError) {
      if (err.status === 429) log("rate_limited", { path: req.path, ip: req.ip });
      if (err.retryAfter) res.setHeader("Retry-After", String(err.retryAfter));
      return res.status(err.status).json({ error: err.code, message: err.message });
    }
    if (err?.type === "entity.too.large") return res.status(413).json({ error: "too_large" });
    if (err?.type === "entity.parse.failed") return res.status(400).json({ error: "bad_json" });
    console.error(err);
    res.status(500).json({ error: "internal" });
  });

  return app;
}
