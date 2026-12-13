import { describe, expect, it } from "vitest";
import { aesDecrypt, aesEncrypt, DecryptError, importAesKey } from "../src/crypto/aes";
import { fromBase32, randomBytes, toBase32, utf8, fromUtf8 } from "../src/crypto/encoding";
import { DEFAULT_KDF, derivePasswordKeys, validateKdf, WeakKdfError } from "../src/crypto/kdf";
import {
  aad,
  decryptShare,
  deriveRecoveryKeys,
  encryptShare,
  fingerprint,
  newIdentity,
  newRecoveryCode,
  newVaultKey,
  parseRecoveryCode,
  unwrapPrivateKey,
  unwrapVaultKey,
  wrapPrivateKey,
  wrapVaultKey,
} from "../src/crypto/keys";
import { decryptVault, emptyVault, encryptVault, mergeVaults } from "../src/crypto/vault";
import { generatePassword, randomInt } from "../src/crypto/generator";
import { pwnedCount, sha1Hex } from "../src/crypto/hibp";
import { newEntry } from "../src/core/account";

describe("AES-GCM", () => {
  it("round-trips and binds AAD", async () => {
    const k = await importAesKey(randomBytes(32), ["encrypt", "decrypt"]);
    const ct = await aesEncrypt(k, utf8("hello"), "ctx-a");
    expect(fromUtf8(await aesDecrypt(k, ct, "ctx-a"))).toBe("hello");
    await expect(aesDecrypt(k, ct, "ctx-b")).rejects.toBeInstanceOf(DecryptError);
  });

  it("uses a fresh IV every time", async () => {
    const k = await importAesKey(randomBytes(32), ["encrypt", "decrypt"]);
    const a = await aesEncrypt(k, utf8("same"), "x");
    const b = await aesEncrypt(k, utf8("same"), "x");
    expect(a).not.toBe(b);
  });

  it("detects tampering", async () => {
    const k = await importAesKey(randomBytes(32), ["encrypt", "decrypt"]);
    const ct = await aesEncrypt(k, utf8("secret"), "x");
    const bytes = Uint8Array.from(atob(ct), (c) => c.charCodeAt(0));
    bytes[bytes.length - 1] ^= 1;
    const tampered = btoa(String.fromCharCode(...bytes));
    await expect(aesDecrypt(k, tampered, "x")).rejects.toBeInstanceOf(DecryptError);
  });
});

describe("KDF", () => {
  it("rejects weak or absurd parameters from the server", () => {
    expect(() => validateKdf({ alg: "argon2id", m: 1024, t: 1, p: 1 })).toThrow(WeakKdfError);
    expect(() => validateKdf({ alg: "pbkdf2", m: 65536, t: 3, p: 1 })).toThrow(WeakKdfError);
    expect(() => validateKdf({ alg: "argon2id", m: 19456, t: 1, p: 1 })).toThrow(WeakKdfError);
    expect(() => validateKdf({ alg: "argon2id", m: 4_000_000, t: 3, p: 1 })).toThrow(WeakKdfError);
    expect(validateKdf(DEFAULT_KDF)).toEqual(DEFAULT_KDF);
  });

  it("is deterministic, and auth key differs from what wraps the vault key", async () => {
    const salt = randomBytes(16);
    const a = await derivePasswordKeys("correct horse battery", "alice", salt, DEFAULT_KDF);
    const b = await derivePasswordKeys("correct horse battery", "alice", salt, DEFAULT_KDF);
    const c = await derivePasswordKeys("correct horse battery!", "alice", salt, DEFAULT_KDF);
    expect(a.authKey).toBe(b.authKey);
    expect(a.authKey).not.toBe(c.authKey);
    expect(a.kek.extractable).toBe(false);

    // kek from a wraps vault key; kek from b (same password) unwraps it; c can't.
    const vk = await newVaultKey();
    const w = await wrapVaultKey(vk, a.kek, aad.vaultKeyPw("alice"));
    const back = await unwrapVaultKey(w, b.kek, aad.vaultKeyPw("alice"));
    expect(back.extractable).toBe(false);
    await expect(unwrapVaultKey(w, c.kek, aad.vaultKeyPw("alice"))).rejects.toBeInstanceOf(DecryptError);
    // wrapped key for alice can't be replayed as bob's
    await expect(unwrapVaultKey(w, b.kek, aad.vaultKeyPw("bob"))).rejects.toBeInstanceOf(DecryptError);
  });
});

describe("recovery code", () => {
  it("is 160 bits, typo-tolerant, and unwraps the vault key", async () => {
    const code = newRecoveryCode();
    expect(code).toMatch(/^([0-9A-Z]{4}-){7}[0-9A-Z]{4}$/);
    expect(parseRecoveryCode(code.toLowerCase().replace(/-/g, " "))).toEqual(parseRecoveryCode(code));
    const r1 = await deriveRecoveryKeys(code, "alice");
    const r2 = await deriveRecoveryKeys(code.toLowerCase(), "alice");
    expect(r1.authKey).toBe(r2.authKey);
    const vk = await newVaultKey();
    const w = await wrapVaultKey(vk, r1.kek, aad.vaultKeyRc("alice"));
    await expect(unwrapVaultKey(w, r2.kek, aad.vaultKeyRc("alice"))).resolves.toBeTruthy();
    expect(() => parseRecoveryCode("ABCD-EFGH")).toThrow();
  });

  it("base32 round-trips", () => {
    const b = randomBytes(20);
    expect(fromBase32(toBase32(b))).toEqual(b);
  });
});

describe("vault", () => {
  it("encrypts with padding and is bound to the user", async () => {
    const vk = await newVaultKey();
    const v = emptyVault("PUB");
    v.entries.push(newEntry({ title: "GitHub", password: "hunter2" }));
    const blob = await encryptVault(vk, v, "alice");
    expect(((atob(blob).length - 1 - 12 - 16) % 1024)).toBe(0);
    expect((await decryptVault(vk, blob, "alice")).entries[0].password).toBe("hunter2");
    await expect(decryptVault(vk, blob, "bob")).rejects.toBeInstanceOf(DecryptError);
  });

  it("merges edits and deletions from two devices", () => {
    const base = emptyVault("PUB");
    const a = newEntry({ id: "a0000000", title: "A", updatedAt: 1 });
    const b = newEntry({ id: "b0000000", title: "B", updatedAt: 1 });
    const local = { ...base, entries: [{ ...a, title: "A-local", updatedAt: 5 }, b], tombstones: {} };
    const remote = { ...base, entries: [{ ...a, title: "A-remote", updatedAt: 3 }, newEntry({ id: "c0000000", updatedAt: 4 })], tombstones: { b0000000: 2 } };
    const m = mergeVaults(local, remote);
    expect(m.entries.map((e) => e.id).sort()).toEqual(["a0000000", "c0000000"]);
    expect(m.entries.find((e) => e.id === "a0000000")!.title).toBe("A-local");
  });

  it("keeps one consistent pin per contact when devices disagree", () => {
    const local = emptyVault("PUB");
    local.contacts.bob = { publicKey: "K1", fingerprint: "F1", verified: true, firstSeen: 1 };
    const remote = emptyVault("PUB");
    remote.contacts.bob = { publicKey: "K2", fingerprint: "F2", verified: false, firstSeen: 2 };
    // the already-saved pin wins; a differing local pin is not merged in (nor its "verified" flag)
    expect(mergeVaults(local, remote).contacts.bob).toEqual(remote.contacts.bob);
    expect(mergeVaults(local, emptyVault("PUB")).contacts.bob.publicKey).toBe("K1");
  });
});

describe("sharing", () => {
  it("only the recipient can decrypt, and the sender is authenticated", async () => {
    const alice = await newIdentity();
    const bob = await newIdentity();
    const eve = await newIdentity();
    const payload = { title: "Netflix", password: "pw" };
    const share = await encryptShare(alice.privateKey, bob.publicKey, "alice", "bob", "entry-1234", payload);

    expect(await decryptShare(bob.privateKey, alice.publicKey, "alice", "bob", "entry-1234", share)).toEqual(payload);
    // eve can't read it
    await expect(decryptShare(eve.privateKey, alice.publicKey, "alice", "bob", "entry-1234", share)).rejects.toThrow();
    // a share eve forges "from alice" doesn't verify under alice's key
    const forged = await encryptShare(eve.privateKey, bob.publicKey, "alice", "bob", "entry-1234", payload);
    await expect(decryptShare(bob.privateKey, alice.publicKey, "alice", "bob", "entry-1234", forged)).rejects.toThrow();
    // server can't relabel the entry id or sender
    await expect(decryptShare(bob.privateKey, alice.publicKey, "alice", "bob", "entry-9999", share)).rejects.toThrow();
  });

  it("private key round-trips through the vault key, non-extractable", async () => {
    const id = await newIdentity();
    const vk = await newVaultKey();
    const w = await wrapPrivateKey(id.privateKey, vk, "alice");
    const priv = await unwrapPrivateKey(w, vk, "alice");
    expect(priv.extractable).toBe(false);
    await expect(unwrapPrivateKey(w, vk, "bob")).rejects.toThrow();
  });

  it("fingerprints are stable and distinct", async () => {
    const a = await newIdentity();
    const b = await newIdentity();
    expect(await fingerprint(a.publicKey)).toBe(await fingerprint(a.publicKey));
    expect(await fingerprint(a.publicKey)).not.toBe(await fingerprint(b.publicKey));
    expect(await fingerprint(a.publicKey)).toMatch(/^([0-9A-F]{4} ){9}[0-9A-F]{4}$/);
  });
});

describe("generator", () => {
  it("respects length and includes every chosen set", () => {
    for (let i = 0; i < 200; i++) {
      const p = generatePassword({ length: 12, upper: true, lower: true, digits: true, symbols: true, avoidAmbiguous: true });
      expect(p).toHaveLength(12);
      expect(p).toMatch(/[A-Z]/);
      expect(p).toMatch(/[a-z]/);
      expect(p).toMatch(/[0-9]/);
      expect(p).toMatch(/[^A-Za-z0-9]/);
      expect(p).not.toMatch(/[O0Il1|]/);
    }
    expect(generatePassword({ length: 500, upper: true, lower: false, digits: false, symbols: false, avoidAmbiguous: false })).toHaveLength(128);
  });

  it("randomInt is roughly uniform", () => {
    const counts = [0, 0, 0];
    for (let i = 0; i < 30000; i++) counts[randomInt(3)]++;
    for (const c of counts) expect(Math.abs(c - 10000)).toBeLessThan(600);
  });
});

describe("HIBP k-anonymity", () => {
  it("sends only a 5-char prefix and matches the suffix", async () => {
    const hash = await sha1Hex("password");
    expect(hash).toBe("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
    let requested = "";
    const fake = (async (url: string) => {
      requested = url;
      return new Response(`0000000000000000000000000000000000A:0\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n`);
    }) as unknown as typeof fetch;
    expect(await pwnedCount("password", fake)).toBe(9545824);
    expect(requested).toBe("https://api.pwnedpasswords.com/range/5BAA6");
    expect(requested).not.toContain("1E4C9B");
    expect(await pwnedCount("something-else-entirely", fake)).toBe(0);
  });
});
