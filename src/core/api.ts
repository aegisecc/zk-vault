// Thin typed client for the server API. The session token lives in memory only.

import type { KdfParams } from "../crypto/kdf";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public body: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export interface KeyBundle {
  userId: number;
  username: string;
  salt: string;
  kdf: KdfParams;
  wrappedVaultKey: string;
  publicKey: string;
  wrappedPrivateKey: string;
  vault: string;
  vaultVersion: number;
}

export interface IncomingShare {
  id: string;
  entryId: string;
  from: string;
  fromPublicKey: string;
  salt: string;
  ciphertext: string;
  updatedAt: number;
}

export interface OutgoingShare {
  id: string;
  entryId: string;
  to: string;
  updatedAt: number;
}

export class Api {
  token: string | null = null;

  constructor(
    private baseUrl = "",
    private fetchImpl: typeof fetch = (...a) => fetch(...a),
  ) {}

  private async call<T>(method: string, path: string, body?: unknown): Promise<T> {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    const res = await this.fetchImpl(this.baseUrl + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "omit",
      cache: "no-store",
    });
    if (res.status === 204) return undefined as T;
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      throw new ApiError(res.status, String(data.error ?? "error"), String(data.message ?? data.error ?? res.statusText), data);
    }
    return data as T;
  }

  prelogin = (username: string) => this.call<{ salt: string; kdf: KdfParams }>("POST", "/api/prelogin", { username });
  register = (body: Record<string, unknown>) => this.call<{ token: string; userId: number }>("POST", "/api/register", body);
  login = (username: string, authKey: string) => this.call<KeyBundle & { token: string }>("POST", "/api/login", { username, authKey });
  logout = () => this.call<void>("POST", "/api/logout");
  recoveryBegin = (username: string, recoveryAuthKey: string) =>
    this.call<{ wrappedVaultKeyRecovery: string }>("POST", "/api/recovery/begin", { username, recoveryAuthKey });
  recoveryComplete = (body: Record<string, unknown>) => this.call<KeyBundle & { token: string }>("POST", "/api/recovery/complete", body);

  getVault = () => this.call<{ vault: string; vaultVersion: number }>("GET", "/api/vault");
  putVault = (vault: string, baseVersion: number) => this.call<{ vaultVersion: number }>("PUT", "/api/vault", { vault, baseVersion });

  changePassword = (body: Record<string, unknown>) => this.call<{ ok: true }>("POST", "/api/account/password", body);
  setRecoveryCode = (body: Record<string, unknown>) => this.call<{ ok: true }>("POST", "/api/account/recovery-code", body);
  deleteAccount = (currentAuthKey: string) => this.call<void>("POST", "/api/account/delete", { currentAuthKey });

  publicKey = (username: string) =>
    this.call<{ username: string; publicKey: string }>("GET", `/api/users/${encodeURIComponent(username)}/public-key`);
  putShare = (body: { to: string; entryId: string; salt: string; ciphertext: string }) => this.call<{ id: string }>("PUT", "/api/shares", body);
  incomingShares = () => this.call<IncomingShare[]>("GET", "/api/shares/incoming");
  outgoingShares = () => this.call<OutgoingShare[]>("GET", "/api/shares/outgoing");
  deleteShare = (id: string) => this.call<void>("DELETE", `/api/shares/${encodeURIComponent(id)}`);
}
