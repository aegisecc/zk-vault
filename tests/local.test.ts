// The offline app's on-device backend, driven by the same client code as the web app.

import { describe, expect, it } from "vitest";
import { Api } from "../src/core/api";
import { createLocalServer, exportBackup, importBackup, memoryStore } from "../src/core/localServer";
import {
  changePassword,
  deleteAccount,
  login,
  newEntry,
  recover,
  register,
  shareEntry,
  syncVault,
  upsertEntry,
} from "../src/core/account";

const PW = "lantern orbit cactus melody 7";

function setup() {
  let t = 1_000_000;
  const srv = createLocalServer(memoryStore(), () => t);
  return { srv, api: () => new Api("", srv.fetch), tick: (ms: number) => (t += ms) };
}

describe("on-device backend", () => {
  it("registers, stores only ciphertext, and logs back in", async () => {
    const { srv, api } = setup();
    const { session, recoveryCode } = await register(api(), "Myself", PW);
    await upsertEntry(session, newEntry({ title: "Bank", password: "Secret-Bank-PW-1!" }));
    const rec = await srv.store.get("myself");
    const dump = JSON.stringify(rec);
    for (const s of [PW, "Secret-Bank-PW-1!", "Bank", recoveryCode]) expect(dump).not.toContain(s);
    const again = await login(api(), "myself", PW);
    expect(again.vault.entries[0].password).toBe("Secret-Bank-PW-1!");
  });

  it("throttles wrong passwords, and the lockout survives a restart", async () => {
    const { srv, api, tick } = setup();
    await register(api(), "myself", PW);
    for (let i = 0; i < 6; i++) await expect(login(api(), "myself", "wrong password 123")).rejects.toMatchObject({ status: 401 });
    await expect(login(api(), "myself", PW)).rejects.toMatchObject({ status: 429 });
    // "restart": new handler over the same store, same clock
    const restarted = createLocalServer(srv.store, () => 1_000_000);
    await expect(login(new Api("", restarted.fetch), "myself", PW)).rejects.toMatchObject({ status: 429 });
    tick(10_000);
    await expect(login(api(), "myself", PW)).resolves.toBeTruthy();
  });

  it("changes password, recovers, rotates the recovery code, deletes", async () => {
    const { api } = setup();
    const { session, recoveryCode } = await register(api(), "myself", PW);
    await changePassword(session, PW, "second password 12345");
    await expect(login(api(), "myself", PW)).rejects.toMatchObject({ status: 401 });
    const r = await recover(api(), "myself", recoveryCode, "third password 12345");
    await expect(recover(api(), "myself", recoveryCode, "fourth password 1234")).rejects.toMatchObject({ status: 401 });
    expect(r.recoveryCode).not.toBe(recoveryCode);
    const s = await login(api(), "myself", "third password 12345");
    await deleteAccount(s, "third password 12345");
    await expect(login(api(), "myself", "third password 12345")).rejects.toMatchObject({ status: 401 });
  });

  it("merges two sessions writing concurrently", async () => {
    const { api } = setup();
    const a = (await register(api(), "myself", PW)).session;
    const b = await login(api(), "myself", PW);
    await upsertEntry(a, newEntry({ title: "A" }));
    await upsertEntry(b, newEntry({ title: "B" }));
    await syncVault(a);
    expect(a.vault.entries.map((e) => e.title).sort()).toEqual(["A", "B"]);
  });

  it("reports sharing as unavailable offline", async () => {
    const { api } = setup();
    const s = (await register(api(), "myself", PW)).session;
    const e = newEntry({ title: "X" });
    await upsertEntry(s, e);
    await expect(shareEntry(s, e.id, "someone")).rejects.toMatchObject({ status: 501 });
  });
});

describe("encrypted backup", () => {
  it("round-trips to another device and unlocks with the same password", async () => {
    const one = setup();
    const s = (await register(one.api(), "myself", PW)).session;
    await upsertEntry(s, newEntry({ title: "Email", password: "mail-pw-xyz" }));
    const file = await exportBackup(one.srv.store, "myself");
    expect(file).not.toContain("mail-pw-xyz");
    expect(file).not.toContain(PW);

    const two = setup();
    expect(await importBackup(two.srv.store, file)).toBe("myself");
    const restored = await login(two.api(), "myself", PW);
    expect(restored.vault.entries[0].password).toBe("mail-pw-xyz");
  });

  it("refuses junk, damaged files, and silent overwrites", async () => {
    const one = setup();
    await register(one.api(), "myself", PW);
    const file = await exportBackup(one.srv.store, "myself");
    await expect(importBackup(one.srv.store, "not json")).rejects.toThrow(/isn't a ZK Vault backup/);
    await expect(importBackup(one.srv.store, JSON.stringify({ format: "zk-vault-backup", version: 1, record: { username: "x" } }))).rejects.toThrow(/damaged/);
    await expect(importBackup(one.srv.store, file)).rejects.toThrow(/already exists/);
    await expect(importBackup(one.srv.store, file, true)).resolves.toBe("myself");
  });
});
