// Regression tests from the December 2026 security review.

import { afterEach, describe, expect, it } from "vitest";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
// @ts-expect-error plain JS module
import { openDb } from "../server/db.js";
// @ts-expect-error plain JS module
import { createApp } from "../server/app.js";
// @ts-expect-error plain JS module
import { Limiter } from "../server/security.js";

let server: Server | undefined;
afterEach(() => server?.close());

type Event = [string, Record<string, unknown>];

async function start(opts: Record<string, unknown> = {}) {
  const db = openDb(":memory:");
  const events: Event[] = [];
  const app = createApp({ db, secret: "x".repeat(64), log: (e: string, d: Record<string, unknown>) => events.push([e, d]), ...opts });
  if (opts.requireHttps) app.set("trust proxy", "loopback");
  server = app.listen(0, "127.0.0.1") as Server;
  await new Promise((r) => server!.once("listening", r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const call = (method: string, path: string, body?: unknown, headers: Record<string, string> = {}) =>
    fetch(base + path, { method, redirect: "manual", headers: { "Content-Type": "application/json", ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
  return { db, events, call };
}

const b = (n: number) => Buffer.alloc(n, 7).toString("base64");
const account = (username: string) => ({
  username, salt: b(16), kdf: { alg: "argon2id", m: 65536, t: 3, p: 1 }, authKey: b(32), recoveryAuthKey: b(32),
  wrappedVaultKey: b(60), wrappedVaultKeyRecovery: b(60), publicKey: b(91), wrappedPrivateKey: b(180), vault: b(60),
});

describe("abuse limits", () => {
  it("caps registrations and prelogin lookups per address", async () => {
    const { call, events } = await start({ registerMax: 2, preloginMax: 2 });
    const reg = [];
    for (let i = 0; i < 3; i++) reg.push((await call("POST", "/api/register", account(`user${i}`))).status);
    expect(reg).toEqual([201, 201, 429]);
    const pre = [];
    for (let i = 0; i < 3; i++) pre.push((await call("POST", "/api/prelogin", { username: `user${i}` })).status);
    expect(pre).toEqual([200, 200, 429]);
    expect(events.filter(([e]) => e === "rate_limited")).toHaveLength(2);
  });

  it("does not parse megabytes from anonymous callers", async () => {
    const { call } = await start();
    const big = "A".repeat(1024 * 1024);
    expect((await call("POST", "/api/login", { username: "alice", authKey: big })).status).toBe(413);
    expect((await call("PUT", "/api/vault", { vault: big, baseVersion: 1 })).status).toBe(401);
  });

  it("still accepts a multi-megabyte vault from its owner", async () => {
    const { call } = await start();
    const { token } = await (await call("POST", "/api/register", account("alice"))).json();
    const r = await call("PUT", "/api/vault", { vault: "A".repeat(4 * 1024 * 1024), baseVersion: 1 }, { Authorization: `Bearer ${token}` });
    expect(r.status).toBe(200);
  });

  it("caps stored shares but still lets existing ones be updated", async () => {
    const { call } = await start({ maxSharesPerOwner: 1 });
    const { token } = await (await call("POST", "/api/register", account("alice"))).json();
    await call("POST", "/api/register", account("bobby"));
    const share = (entryId: string) => call("PUT", "/api/shares", { to: "bobby", entryId, salt: b(32), ciphertext: b(60) }, { Authorization: `Bearer ${token}` });
    expect((await share("entry-0001")).status).toBe(200);
    expect((await share("entry-0001")).status).toBe(200);
    expect((await share("entry-0002")).status).toBe(403);
  });

  it("limiter forgets expired keys", () => {
    let t = 0;
    const l = new Limiter({ now: () => t });
    for (let i = 0; i < 50; i++) (l.check(`k${i}`), l.failure(`k${i}`));
    t = 60 * 60_000;
    l.sweep(t);
    expect([l.hits.size, l.fail.size]).toEqual([0, 0]);
  });
});

describe("security log", () => {
  it("records failed logins without the key", async () => {
    const { call, events } = await start();
    await call("POST", "/api/register", account("alice"));
    const wrong = Buffer.alloc(32, 9).toString("base64");
    expect((await call("POST", "/api/login", { username: "alice", authKey: wrong })).status).toBe(401);
    expect(events[0]?.[0]).toBe("login_failed");
    expect(events[0]?.[1].username).toBe("alice");
    expect(JSON.stringify(events)).not.toContain(wrong);
  });
});

describe("HTTPS enforcement", () => {
  it("redirects pages, refuses plain-HTTP API calls and accepts TLS", async () => {
    const { call } = await start({ requireHttps: true });
    const page = await call("GET", "/login?x=1");
    expect(page.status).toBe(308);
    expect(page.headers.get("location")).toMatch(/^https:\/\/.*\/login\?x=1$/);
    expect((await call("POST", "/api/prelogin", { username: "alice" })).status).toBe(403);
    expect((await call("POST", "/api/prelogin", { username: "alice" }, { "X-Forwarded-Proto": "https" })).status).toBe(200);
  });
});
