import { createHash, createHmac, randomBytes, scrypt as scryptCb, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(scryptCb);

// authKey is already a 256-bit Argon2-derived value; scrypt here is defence in depth so a
// stolen database can't be used to log in directly ("pass-the-hash").
const SCRYPT = { N: 1 << 14, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

export async function hashAuthKey(authKeyB64, saltB64 = randomBytes(16).toString("base64")) {
  const buf = await scrypt(Buffer.from(authKeyB64, "base64"), Buffer.from(saltB64, "base64"), 32, SCRYPT);
  return { hash: buf.toString("base64"), salt: saltB64 };
}

export async function verifyAuthKey(authKeyB64, hashB64, saltB64) {
  const { hash } = await hashAuthKey(authKeyB64, saltB64);
  const a = Buffer.from(hash, "base64");
  const b = Buffer.from(hashB64, "base64");
  return a.length === b.length && timingSafeEqual(a, b);
}

export const sha256 = (s) => createHash("sha256").update(s).digest("base64");
export const newToken = () => randomBytes(32).toString("base64url");
export const newId = () => randomBytes(16).toString("hex");

/** Deterministic fake salt for unknown users so /prelogin doesn't reveal who has an account. */
export function fakeSalt(secret, username) {
  return createHmac("sha256", secret).update(`prelogin-salt|${username}`).digest().subarray(0, 16).toString("base64");
}

/**
 * In-memory limiter: per-key failure counter with exponential lockout, plus a
 * fixed-window cap. Good enough for a single instance; use Redis for several.
 */
export class Limiter {
  constructor({ freeFailures = 5, maxLockMs = 15 * 60_000, windowMs = 15 * 60_000, windowMax = 50, now = Date.now } = {}) {
    Object.assign(this, { freeFailures, maxLockMs, windowMs, windowMax, now });
    this.fail = new Map(); // key -> { count, lockedUntil }
    this.hits = new Map(); // key -> { start, n }
    this.lastSweep = 0;
  }

  /** Returns ms to wait, or 0 if allowed. Counts the attempt against the window. */
  check(key) {
    const t = this.now();
    const f = this.fail.get(key);
    if (f && f.lockedUntil > t) return f.lockedUntil - t;
    let h = this.hits.get(key);
    if (!h || t - h.start > this.windowMs) this.hits.set(key, (h = { start: t, n: 0 }));
    if (this.hits.size + this.fail.size > 10_000 && t - this.lastSweep > 60_000) this.sweep(t);
    if (++h.n > this.windowMax) return h.start + this.windowMs - t;
    return 0;
  }

  failure(key) {
    const f = this.fail.get(key) ?? { count: 0, lockedUntil: 0 };
    f.count++;
    f.last = this.now();
    if (f.count > this.freeFailures) {
      f.lockedUntil = this.now() + Math.min(this.maxLockMs, 1000 * 2 ** (f.count - this.freeFailures));
    }
    this.fail.set(key, f);
  }

  /** Drop expired entries so an attacker rotating keys can't grow memory without bound. */
  sweep(t) {
    this.lastSweep = t;
    for (const [k, h] of this.hits) if (t - h.start > this.windowMs) this.hits.delete(k);
    for (const [k, f] of this.fail) if (f.lockedUntil <= t && t - f.last > this.maxLockMs) this.fail.delete(k);
  }

  success(key) {
    this.fail.delete(key);
  }
}

export function securityHeaders(req, res, next) {
  res.setHeader(
    "Content-Security-Policy",
    [
      "default-src 'self'",
      "script-src 'self' 'wasm-unsafe-eval'", // wasm needed for Argon2
      "style-src 'self'",
      "img-src 'self' data:",
      "font-src 'self'",
      "connect-src 'self' https://api.pwnedpasswords.com",
      "object-src 'none'",
      "base-uri 'none'",
      "form-action 'self'",
      "frame-ancestors 'none'",
      ...(req.secure ? ["upgrade-insecure-requests"] : []),
    ].join("; "),
  );
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  if (req.secure) res.setHeader("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  next();
}
