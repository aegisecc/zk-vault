// End-to-end: the real client core talking to the real server over HTTP.
// Also checks what the server (and anyone who steals its database) can see.

import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
// @ts-expect-error plain JS module
import { openDb } from "../server/db.js";
// @ts-expect-error plain JS module
import { createApp } from "../server/app.js";
import { Api, ApiError } from "../src/core/api";
import {
  KeyChangedError,
  changePassword,
  deleteAccount,
  deleteEntry,
  loadIncoming,
  login,
  logout,
  newEntry,
  recover,
  regenerateRecoveryCode,
  register,
  revokeShare,
  saveVault,
  shareEntry,
  syncVault,
  upsertEntry,
  type Session,
} from "../src/core/account";
import { newIdentity } from "../src/crypto/keys";

let server: Server;
let base = "";
// eslint-disable-next-line @typescript-eslint/no-explicit-any
let db: any;

const api = () => new Api(base);
const PW_A = "alice correct horse battery";
const PW_B = "bob staple tractor lantern";

beforeAll(async () => {
  db = openDb(":memory:");
  const app = createApp({ db, secret: "x".repeat(64), limiterOptions: { freeFailures: 3, maxLockMs: 60_000 } });
  server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => server?.close());

async function raw(method: string, path: string, body?: unknown, token?: string) {
  const res = await fetch(base + path, {
    method,
    headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, headers: res.headers, body: await res.json().catch(() => null) };
}

describe("account lifecycle", () => {
  let alice: Session;
  let aliceCode: string;

  it("registers, and the server stores no plaintext", async () => {
    const r = await register(api(), "Alice", PW_A);
    alice = r.session;
    aliceCode = r.recoveryCode;
    expect(alice.username).toBe("alice");
    expect(alice.vaultKey.extractable).toBe(false);
    expect(alice.privateKey.extractable).toBe(false);

    alice.vault.entries.push(newEntry({ title: "Bank", username: "alice@example.com", password: "Sup3r-Secret-Bank-PW!" }));
    await saveVault(alice);

    const row = db.prepare("SELECT * FROM users WHERE username='alice'").get();
    const dump = JSON.stringify(row);
    for (const secret of [PW_A, "Sup3r-Secret-Bank-PW!", "Bank", "alice@example.com", aliceCode]) {
      expect(dump).not.toContain(secret);
    }
    expect(row.auth_hash).not.toBe(row.wrapped_vk_pw);
  });

  it("logs in on a second device and sees the data", async () => {
    const s = await login(api(), "alice", PW_A);
    expect(s.vault.entries[0].password).toBe("Sup3r-Secret-Bank-PW!");
  });

  it("rejects a wrong password with a generic error", async () => {
    await expect(login(api(), "alice", "wrong password here")).rejects.toMatchObject({ status: 401, code: "invalid_credentials" });
  });

  it("prelogin doesn't reveal whether a user exists", async () => {
    const real = await raw("POST", "/api/prelogin", { username: "alice" });
    const fake = await raw("POST", "/api/prelogin", { username: "nobody-here" });
    const fake2 = await raw("POST", "/api/prelogin", { username: "nobody-here" });
    expect(Object.keys(fake.body)).toEqual(Object.keys(real.body));
    expect(fake.body.salt).toBe(fake2.body.salt); // stable, so repeated probes look real
    expect(fake.body.kdf).toEqual(real.body.kdf);
  });

  it("merges concurrent edits from two devices", async () => {
    const d2 = await login(api(), "alice", PW_A);
    await upsertEntry(alice, newEntry({ title: "From device 1" }));
    await upsertEntry(d2, newEntry({ title: "From device 2" })); // stale version → 409 → merge
    await syncVault(alice);
    const titles = alice.vault.entries.map((e) => e.title).sort();
    expect(titles).toEqual(["Bank", "From device 1", "From device 2"]);
  });

  it("changes the master password and logs out other devices", async () => {
    const other = await login(api(), "alice", PW_A);
    await expect(changePassword(alice, "not my password", "new password 123456")).rejects.toThrow(/incorrect/);
    await changePassword(alice, PW_A, "new password 123456");
    await expect(other.api.getVault()).rejects.toMatchObject({ status: 401 });
    await expect(alice.api.getVault()).resolves.toBeTruthy(); // current session survives
    await expect(login(api(), "alice", PW_A)).rejects.toBeInstanceOf(ApiError);
    const s = await login(api(), "alice", "new password 123456");
    expect(s.vault.entries.length).toBe(3);
  });

  it("recovers with the recovery code, which is then rotated", async () => {
    const { session, recoveryCode } = await recover(api(), "alice", aliceCode, "recovered password 999");
    expect(session.vault.entries.length).toBe(3);
    expect(recoveryCode).not.toBe(aliceCode);
    await expect(alice.api.getVault()).rejects.toMatchObject({ status: 401 }); // all old sessions killed
    await expect(recover(api(), "alice", aliceCode, "another password 999")).rejects.toMatchObject({ status: 401 });
    const fresh = await login(api(), "alice", "recovered password 999");
    const newCode = await regenerateRecoveryCode(fresh, "recovered password 999");
    await expect(recover(api(), "alice", recoveryCode, "x password 1234567")).rejects.toMatchObject({ status: 401 });
    await recover(api(), "alice", newCode, "final password 12345");
    alice = await login(api(), "alice", "final password 12345");
  });

  it("deletes the account", async () => {
    const r = await register(api(), "temp-user", "temporary password 1");
    await expect(deleteAccount(r.session, "wrong password 1234")).rejects.toThrow();
    await deleteAccount(r.session, "temporary password 1");
    await expect(login(api(), "temp-user", "temporary password 1")).rejects.toMatchObject({ status: 401 });
  });
});

describe("sharing", () => {
  let alice: Session;
  let bob: Session;
  let entryId: string;

  beforeAll(async () => {
    alice = (await register(api(), "alice2", PW_A)).session;
    bob = (await register(api(), "bob2", PW_B)).session;
    const e = newEntry({ title: "Netflix", username: "family", password: "n3tflix-pass" });
    entryId = e.id;
    await upsertEntry(alice, e);
  });

  it("shares an entry that only bob can read", async () => {
    await shareEntry(alice, entryId, "bob2");
    const inbox = await loadIncoming(bob);
    expect(inbox).toHaveLength(1);
    expect(inbox[0].entry?.password).toBe("n3tflix-pass");
    expect(inbox[0].from).toBe("alice2");
    expect(inbox[0].keyStatus).toBe("new"); // pinned now
    expect((await loadIncoming(bob))[0].keyStatus).toBe("pinned");
    const row = db.prepare("SELECT * FROM shares").get();
    expect(JSON.stringify(row)).not.toContain("n3tflix-pass");
  });

  it("re-shares automatically when the owner edits the entry", async () => {
    const e = alice.vault.entries.find((x) => x.id === entryId)!;
    await upsertEntry(alice, { ...e, password: "rotated-pass" });
    expect((await loadIncoming(bob))[0].entry?.password).toBe("rotated-pass");
  });

  it("refuses to encrypt to a key the server swapped (MITM)", async () => {
    const evil = await newIdentity();
    const bobId = db.prepare("SELECT id FROM users WHERE username='bob2'").get().id;
    const realKey = db.prepare("SELECT public_key FROM users WHERE id=?").get(bobId).public_key;
    db.prepare("UPDATE users SET public_key=? WHERE id=?").run(evil.publicKey, bobId);
    try {
      await expect(shareEntry(alice, entryId, "bob2")).rejects.toBeInstanceOf(KeyChangedError);
      const e = alice.vault.entries.find((x) => x.id === entryId)!;
      const failed = await upsertEntry(alice, { ...e, notes: "edited" }); // auto re-share also refuses
      expect(failed).toEqual(["bob2"]);
    } finally {
      db.prepare("UPDATE users SET public_key=? WHERE id=?").run(realKey, bobId);
    }
  });

  it("detects a server-swapped key on our own account at login", async () => {
    const evil = await newIdentity();
    const real = db.prepare("SELECT public_key FROM users WHERE username='bob2'").get().public_key;
    db.prepare("UPDATE users SET public_key=? WHERE username='bob2'").run(evil.publicKey);
    try {
      await expect(login(api(), "bob2", PW_B)).rejects.toThrow(/public key/);
    } finally {
      db.prepare("UPDATE users SET public_key=? WHERE username='bob2'").run(real);
    }
  });

  it("rejects a share the server tampered with", async () => {
    const row = db.prepare("SELECT id, ciphertext FROM shares").get();
    db.prepare("UPDATE shares SET entry_id='swapped-entry-id' WHERE id=?").run(row.id);
    expect((await loadIncoming(bob))[0].error).toMatch(/could not decrypt/);
    db.prepare("UPDATE shares SET entry_id=? WHERE id=?").run(entryId, row.id);
  });

  it("only owner or recipient can delete; revocation works", async () => {
    const carol = (await register(api(), "carol2", "carol password 12345")).session;
    const shareId = db.prepare("SELECT id FROM shares").get().id;
    await expect(carol.api.deleteShare(shareId)).rejects.toMatchObject({ status: 404 });
    expect(await carol.api.incomingShares()).toEqual([]);
    await revokeShare(alice, entryId, "bob2");
    expect(await loadIncoming(bob)).toEqual([]);
    expect(alice.vault.entries.find((e) => e.id === entryId)!.sharedWith).toEqual([]);
  });

  it("deleting a shared entry removes its shares", async () => {
    await shareEntry(alice, entryId, "bob2");
    await deleteEntry(alice, entryId);
    expect(await loadIncoming(bob)).toEqual([]);
  });
});

describe("server hardening", () => {
  it("rate-limits password guessing per account+ip with backoff", async () => {
    await register(api(), "victim", "victim password 123");
    const pre = await raw("POST", "/api/prelogin", { username: "victim" });
    expect(pre.status).toBe(200);
    const bad = { username: "victim", authKey: "A".repeat(43) + "=" };
    const codes: number[] = [];
    for (let i = 0; i < 6; i++) codes.push((await raw("POST", "/api/login", bad)).status);
    expect(codes.slice(0, 4)).toEqual([401, 401, 401, 401]);
    expect(codes.at(-1)).toBe(429);
  });

  it("requires a valid bearer token", async () => {
    expect((await raw("GET", "/api/vault")).status).toBe(401);
    expect((await raw("GET", "/api/vault", undefined, "not-a-real-token-aaaaaaaaaaaa")).status).toBe(401);
  });

  it("refuses weak KDF params at registration", async () => {
    const r = await raw("POST", "/api/register", { username: "weakling", kdf: { alg: "argon2id", m: 1024, t: 1, p: 1 } });
    expect(r.status).toBe(400);
  });

  it("logout invalidates the token", async () => {
    const { session: s } = await register(api(), "logout-user", "logout password 123");
    const token = s.api.token!;
    expect((await raw("GET", "/api/vault", undefined, token)).status).toBe(200);
    await logout(s);
    expect((await raw("GET", "/api/vault", undefined, token)).status).toBe(401);
  });

  it("sends security headers", async () => {
    const r = await raw("POST", "/api/prelogin", { username: "alice" });
    expect(r.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(r.headers.get("x-content-type-options")).toBe("nosniff");
    expect(r.headers.get("cache-control")).toBe("no-store");
    expect(r.headers.get("x-powered-by")).toBeNull();
  });
});
