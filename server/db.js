// SQLite storage (Node's built-in node:sqlite — no native build step).
// The server stores only ciphertext, wrapped keys, public keys and salts.

import { DatabaseSync } from "node:sqlite";

export function openDb(file = ":memory:") {
  const db = new DatabaseSync(file);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id                   INTEGER PRIMARY KEY,
      username             TEXT NOT NULL UNIQUE,
      salt                 TEXT NOT NULL,          -- client Argon2 salt (public)
      kdf                  TEXT NOT NULL,          -- JSON KDF params (public)
      auth_hash            TEXT NOT NULL,          -- scrypt(authKey)
      auth_salt            TEXT NOT NULL,
      rc_auth_hash         TEXT NOT NULL,          -- scrypt(recoveryAuthKey)
      rc_auth_salt         TEXT NOT NULL,
      wrapped_vk_pw        TEXT NOT NULL,          -- vault key wrapped by password KEK
      wrapped_vk_rc        TEXT NOT NULL,          -- vault key wrapped by recovery KEK
      public_key           TEXT NOT NULL,          -- ECDH P-256 spki
      wrapped_private_key  TEXT NOT NULL,          -- ECDH private key wrapped by vault key
      vault                TEXT NOT NULL,          -- encrypted vault blob
      vault_version        INTEGER NOT NULL DEFAULT 1,
      created_at           INTEGER NOT NULL,
      updated_at           INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash  TEXT PRIMARY KEY,                -- sha256(token); raw token never stored
      user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at  INTEGER NOT NULL,
      expires_at  INTEGER NOT NULL,
      last_seen   INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);

    CREATE TABLE IF NOT EXISTS shares (
      id            TEXT PRIMARY KEY,
      owner_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      recipient_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      entry_id      TEXT NOT NULL,
      salt          TEXT NOT NULL,
      ciphertext    TEXT NOT NULL,
      created_at    INTEGER NOT NULL,
      updated_at    INTEGER NOT NULL,
      UNIQUE (owner_id, recipient_id, entry_id)
    );
    CREATE INDEX IF NOT EXISTS shares_recipient ON shares(recipient_id);
  `);
  return db;
}
