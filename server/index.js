import { mkdirSync, existsSync, readFileSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { openDb } from "./db.js";
import { createApp } from "./app.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const dataDir = resolve(process.env.DATA_DIR ?? join(root, "data"));
mkdirSync(dataDir, { recursive: true });

// Server secret: only used to make fake prelogin salts for unknown users.
const secretFile = join(dataDir, "server-secret");
let secret = process.env.SERVER_SECRET;
if (!secret) {
  if (!existsSync(secretFile)) writeFileSync(secretFile, randomBytes(32).toString("hex"), { mode: 0o600 });
  secret = readFileSync(secretFile, "utf8").trim();
}

const db = openDb(join(dataDir, "vault.db"));
const app = createApp({ db, secret, staticDir: join(root, "dist") });
if (process.env.TRUST_PROXY) app.set("trust proxy", process.env.TRUST_PROXY);

const port = Number(process.env.PORT ?? 8787);
const host = process.env.HOST ?? "127.0.0.1";
app.listen(port, host, () => console.log(`zk-vault server on http://${host}:${port}`));
