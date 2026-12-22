// Holds the unlocked session (non-extractable CryptoKeys + decrypted vault) in React
// memory only. Nothing secret is ever written to localStorage/sessionStorage/IndexedDB.

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Api } from "../core/api";
import { logout as apiLogout, type Session } from "../core/account";
import { LOCAL_ONLY, apiFetch } from "../platform";

interface Ctx {
  session: Session | null;
  /** bump to re-render after mutating the session in place */
  rev: number;
  api: Api;
  start: (s: Session) => void;
  lock: (reason?: string) => void;
  /** run a session mutation and re-render afterwards */
  run: <T>(fn: (s: Session) => Promise<T>) => Promise<T>;
  lockReason: string | null;
  lastUsername: string;
}

const SessionCtx = createContext<Ctx | null>(null);
const LAST_USER = "zkv:lastUsername"; // username only — not secret

const readLastUser = () => {
  try {
    return localStorage.getItem(LAST_USER) ?? "";
  } catch {
    return "";
  }
};

export function SessionProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [rev, setRev] = useState(0);
  const [lockReason, setLockReason] = useState<string | null>(null);
  const [lastUsername, setLastUsername] = useState(readLastUser);
  const api = useMemo(() => new Api("", apiFetch), []);
  const sessionRef = useRef<Session | null>(null);
  sessionRef.current = session;

  const start = useCallback((s: Session) => {
    setLockReason(null);
    setSession(s);
    setLastUsername(s.username);
    try {
      localStorage.setItem(LAST_USER, s.username);
    } catch {
      /* storage blocked */
    }
  }, []);

  const lock = useCallback((reason?: string) => {
    const s = sessionRef.current;
    if (!s) return;
    // Drop every reference to keys and plaintext; revoke the server session.
    void apiLogout(s);
    s.vault = { ...s.vault, entries: [], contacts: {} };
    sessionRef.current = null;
    setSession(null);
    setLockReason(reason ?? null);
  }, []);

  const run = useCallback(async <T,>(fn: (s: Session) => Promise<T>) => {
    const s = sessionRef.current;
    if (!s) throw new Error("vault is locked");
    try {
      return await fn(s);
    } catch (e) {
      if ((e as { status?: number }).status === 401) lock("Your session expired. Unlock again.");
      throw e;
    } finally {
      setRev((r) => r + 1);
    }
  }, [lock]);

  // ----- auto-lock on inactivity -----
  const minutes = session?.vault.settings.autoLockMinutes ?? 15;
  const lockOnHidden = session?.vault.settings.lockOnHidden ?? false;
  useEffect(() => {
    if (!session) return;
    let timer = 0;
    const reset = () => {
      clearTimeout(timer);
      timer = window.setTimeout(() => lock(`Locked after ${minutes} minutes of inactivity.`), minutes * 60_000);
    };
    const events = ["pointerdown", "keydown", "wheel", "touchstart", "mousemove"] as const;
    events.forEach((e) => window.addEventListener(e, reset, { passive: true }));
    reset();
    const onVis = () => {
      if (document.visibilityState === "hidden" && lockOnHidden) lock("Locked because the tab was hidden.");
    };
    document.addEventListener("visibilitychange", onVis);
    // On tab close, best-effort revoke the server session (keepalive survives unload).
    const onHide = () => {
      if (!LOCAL_ONLY && api.token) {
        void fetch("/api/logout", { method: "POST", keepalive: true, headers: { Authorization: `Bearer ${api.token}` } }).catch(() => {});
      }
    };
    window.addEventListener("pagehide", onHide);
    return () => {
      clearTimeout(timer);
      events.forEach((e) => window.removeEventListener(e, reset));
      document.removeEventListener("visibilitychange", onVis);
      window.removeEventListener("pagehide", onHide);
    };
  }, [session, minutes, lockOnHidden, lock, api]);

  const value = useMemo(
    () => ({ session, rev, api, start, lock, run, lockReason, lastUsername }),
    [session, rev, api, start, lock, run, lockReason, lastUsername],
  );
  return <SessionCtx.Provider value={value}>{children}</SessionCtx.Provider>;
}

export function useSession() {
  const c = useContext(SessionCtx);
  if (!c) throw new Error("useSession outside provider");
  return c;
}

/** For pages behind the lock: the session is guaranteed non-null there. */
export function useUnlocked() {
  const c = useSession();
  if (!c.session) throw new Error("vault is locked");
  return { ...c, session: c.session };
}
