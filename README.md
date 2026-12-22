# ZK Vault

[![Tests](https://github.com/aegisecc/zk-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/aegisecc/zk-vault/actions/workflows/ci.yml)

A zero-knowledge password manager: React + Web Crypto in the browser, a small Node/SQLite server
that only ever stores ciphertext.

![ZK Vault: the vault view, with a breached password flagged](docs/screenshots/vault.png)

## Run it

```bash
npm install
npm run build        # typecheck + production bundle into dist/
npm start            # http://127.0.0.1:8787 (serves the app + API, strict CSP)
```

Development with hot reload: `npm run dev` (API on :8787) and `npm run dev:web` (Vite on :5173, proxies `/api`).

Config via env: `PORT`, `HOST` (default `127.0.0.1`), `DATA_DIR` (default `./data`), `SERVER_SECRET`,
`TRUST_PROXY` (set when behind a TLS reverse proxy so HSTS + correct client IPs apply).

**Production:** put it behind HTTPS (Caddy/nginx). Web Crypto only works in a secure context.

## Tests

```bash
npm test                                   # 43 unit + end-to-end tests (real client ↔ real server)
npm start & npm run smoke -- http://127.0.0.1:8787   # drives the real UI in Edge via playwright-core
```

The e2e suite includes attack cases: server swapping public keys, tampering with shares, password
guessing, KDF downgrade, concurrent device writes, and checks that the database contains no plaintext.

## Android app (standalone, offline)

`android/` wraps the same UI in a WebView with **no server**: an on-device backend
(`src/core/localServer.ts`) speaks the same API as `server/`, and stores the same ciphertext-only
records in the app's private IndexedDB. Sharing is hidden (it needs other users).

```bash
npm run build:android      # web assets (vite --mode app) → android/app/src/main/assets/www, then release APK
# APK: android/app/build/outputs/apk/release/app-release.apk
```

- Served from `https://appassets.androidplatform.net` via `WebViewAssetLoader`: a secure context
  (Web Crypto) that is private to the app. CSP is a `<meta>` tag (no server headers).
- `FLAG_SECURE` (no screenshots / recents thumbnails), `allowBackup=false`, HTTPS-only with system CAs,
  external links open in the browser, WebView DevTools only in debug builds.
- Native bridge (`addWebMessageListener`, our origin only): clipboard copies flagged sensitive,
  clipboard clearing, and saving files through the system picker.
- **Backups**: Settings → *Export encrypted backup*; restore from the sign-in screen. The file holds only
  ciphertext/salts/hashes. Uninstalling the app or clearing its data deletes the vault, so export first.
- Release signing key: `android/keystore/` (gitignored). **Back it up** — without it you can't ship
  updates that install over the existing app (and its data).
- On-device test: install the debug build, `adb forward tcp:9333 localabstract:webview_devtools_remote_<pid>`,
  then `node scripts/android-smoke.mjs setup` / `verify` (after an app restart).

## Design

### Key hierarchy

```
master password ──Argon2id(64 MiB, t=3)──► masterKey ─HKDF─► authKey   → sent to server (login proof)
                                                    └HKDF─► kek_pw ──┐
recovery code (160-bit) ──HKDF──────────────────────────► kek_rc ──┼─wrap─► vaultKey (random AES-256)
                                                                    │           ├─ encrypts vault JSON
                                                                    │           └─ wraps ECDH private key
```

- **Vault**: one JSON document, padded to 1 KiB, AES-256-GCM with a random IV, bound by AAD to the username.
- **Keys in memory**: unwrapped as *non-extractable* `CryptoKey`s; never written to any browser storage.
- **Server auth**: the server stores `scrypt(authKey)`; a stolen DB can't be used to log in, and authKey
  can't be turned into the key-encryption key.

### What changed vs. the original spec (and why)

| Original note | Problem | What this does instead |
|---|---|---|
| Key derived from password encrypts the vault directly | Password change / recovery would need re-encrypting everything; recovery "alternative key" can't exist | Random **vault key**, wrapped separately by password-KEK and recovery-KEK |
| Password verified by decrypting a sentinel; nothing sent to server | Then the server can't authenticate you, so anyone can download (and offline-attack) any vault | Server authenticates an HKDF-split **authKey**; the encryption half never leaves the device |
| Salt fetched per user | Reveals which usernames exist | Unknown users get a deterministic fake salt (HMAC) + same params; constant work on login |
| Trusts KDF params from server | Malicious server could downgrade Argon2 to make cracking cheap | Client enforces OWASP minimum Argon2id params |
| Share by fetching recipient public key | Server can substitute its own key (MITM) | **Key pinning (TOFU)** + human-comparable **fingerprints**; key changes block sharing with a loud warning; own public key is stored in the encrypted vault so a swapped key is caught at login |
| ECDH "shared secret" | Unauthenticated / reusable | Static-static ECDH P-256 + per-share random salt + HKDF; sender, recipient and entry id bound in AAD so shares can't be relabelled or re-targeted |
| Bookmarklet autofill via `sessionStorage` token | Bookmarklets run in the *target site's* origin; they can't read the vault's storage, and any token reachable there is stealable by that site | **Dropped.** Proper autofill needs a browser extension (future work) |
| 12-word BIP39 recovery | Needs a wordlist; fine either way | 160-bit Crockford base32 code (typo-tolerant), rotated after every use |
| Clear key on `visibilitychange` | Locks every time you switch tabs | Configurable: inactivity auto-lock (default 15 min) + optional lock-on-hidden |
| Single blob, no concurrency story | Two devices overwrite each other | Versioned writes (HTTP 409) + per-entry merge with deletion tombstones |

Also added: rate limiting with exponential backoff (per account+IP, per account, per IP), session tokens
stored hashed with idle + absolute expiry, other devices signed out on password change, all sessions
killed on recovery, strict CSP (`script-src 'self' 'wasm-unsafe-eval'`, no inline), `frame-ancestors 'none'`,
`no-store` on the API, master-password strength (zxcvbn ≥ 3) + breach check at signup, `javascript:` URLs
from (possibly shared) entries are never rendered as links, reused-password detection.

### Threat model — what this does and doesn't protect against

**Protected:** a server/database breach (attacker gets ciphertext + `scrypt(authKey)`; must brute-force
Argon2id per user), a malicious server trying to read data, substitute keys, relabel shares, or downgrade
the KDF, network attackers (with HTTPS), online password guessing.

**Not protected (inherent to web-based password managers):**
- **The server serves the JavaScript.** A malicious or compromised server could ship code that steals the
  master password. Mitigations: self-host, pin a reviewed build, or package as a browser extension/desktop app.
- **XSS / malicious browser extensions** can read whatever the page can while unlocked. CSP and
  non-extractable keys reduce, but don't eliminate, this.
- **Rollback:** the server could serve an older (validly encrypted) vault version.
- **Metadata:** the server sees usernames, who shares with whom, timestamps and approximate vault size.
- **Weak master passwords:** Argon2id slows cracking but can't save a guessable password, hence the strength gate.
- Revoked shares: the recipient may already have seen the password — rotate it.

## Layout

```
server/            Express API, node:sqlite storage, rate limiting, security headers
src/crypto/        aes.ts kdf.ts keys.ts vault.ts hibp.ts generator.ts encoding.ts
src/core/          api.ts (HTTP client), account.ts (register/login/recovery/sharing — framework-free)
src/context/       SessionContext (in-memory keys, auto-lock)
src/components/    UI pieces: EntryForm, ShareModal, Generator, Strength meter, RecoveryCode
src/pages/         Auth, Vault, Shared, Settings
tests/             crypto.test.ts, e2e.test.ts
scripts/           browser-smoke.mjs
```

---

© 2026 Rafaiel Basem. All rights reserved. ZK Vault™ is a trademark of Rafaiel Basem. This code is published for viewing only. See [LICENSE](LICENSE).
