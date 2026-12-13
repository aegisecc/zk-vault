import { useState, type FormEvent } from "react";
import { KeyChangedError, lookupRecipient, revokeShare, shareEntry, type RecipientInfo } from "../core/account";
import { ApiError } from "../core/api";
import type { VaultEntry } from "../crypto/vault";
import { useUnlocked } from "../context/SessionContext";
import { useClipboard } from "../hooks/useClipboard";
import { Alert, Badge, Button, Field, Input, Modal, errorMessage } from "./ui";

export function Fingerprint({ value }: { value: string }) {
  return <code className="block rounded bg-zinc-950 px-2 py-1.5 font-mono text-xs tracking-wide text-zinc-200">{value}</code>;
}

export function ShareModal({ entry, onClose }: { entry: VaultEntry; onClose: () => void }) {
  const { run, session } = useUnlocked();
  const { toast } = useClipboard();
  const [to, setTo] = useState("");
  const [info, setInfo] = useState<RecipientInfo | null>(null);
  const [verified, setVerified] = useState(false);
  const [acceptChange, setAcceptChange] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const current = session.vault.entries.find((e) => e.id === entry.id) ?? entry;

  const lookup = async (ev: FormEvent) => {
    ev.preventDefault();
    setError(null);
    setInfo(null);
    setBusy(true);
    try {
      const r = await run((s) => lookupRecipient(s, to));
      setInfo(r);
      setVerified(r.verified);
      setAcceptChange(false);
    } catch (e) {
      setError(e instanceof ApiError && e.status === 404 ? "No user with that name." : errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const share = async () => {
    if (!info) return;
    setBusy(true);
    setError(null);
    try {
      await run((s) => shareEntry(s, entry.id, info.username, { acceptNewKey: acceptChange, verified }));
      toast(`Shared with ${info.username}`);
      setInfo(null);
      setTo("");
    } catch (e) {
      setError(e instanceof KeyChangedError ? e.message : errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const revoke = async (user: string) => {
    setBusy(true);
    try {
      await run((s) => revokeShare(s, entry.id, user));
      toast(`Stopped sharing with ${user}`);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={`Share “${entry.title}”`} onClose={onClose}>
      <div className="space-y-5">
        <p className="text-sm text-zinc-400">
          The entry is encrypted to the recipient's public key on this device. The server only relays ciphertext. They get a
          read-only copy that updates when you edit it.
        </p>

        {current.sharedWith.length > 0 && (
          <div className="space-y-2">
            <h3 className="text-sm font-medium text-zinc-300">Shared with</h3>
            {current.sharedWith.map((u) => (
              <div key={u} className="flex items-center justify-between rounded-lg bg-zinc-950 px-3 py-2 text-sm">
                <span className="flex items-center gap-2">
                  {u}
                  {session.vault.contacts[u]?.verified ? <Badge tone="green">verified</Badge> : <Badge>unverified</Badge>}
                </span>
                <Button size="sm" variant="ghost" onClick={() => revoke(u)} disabled={busy}>Revoke</Button>
              </div>
            ))}
            <p className="text-xs text-zinc-500">Revoking removes their copy from the server, but they may already have seen it. Change the password if that matters.</p>
          </div>
        )}

        <form onSubmit={lookup} className="flex items-end gap-2">
          <div className="flex-1">
            <Field label="Share with user">{(id) => <Input id={id} value={to} onChange={(e) => setTo(e.target.value)} placeholder="username" autoCapitalize="off" required />}</Field>
          </div>
          <Button type="submit" busy={busy && !info}>Look up</Button>
        </form>

        {info && (
          <div className="space-y-3 rounded-lg border border-zinc-800 p-4">
            <div className="flex items-center justify-between">
              <span className="font-medium">{info.username}</span>
              {info.status === "new" && <Badge tone="amber">first time</Badge>}
              {info.status === "pinned" && (info.verified ? <Badge tone="green">verified key</Badge> : <Badge>known key</Badge>)}
              {info.status === "changed" && <Badge tone="red">KEY CHANGED</Badge>}
            </div>
            {info.status === "changed" ? (
              <Alert>
                <p className="font-medium">{info.username}'s key is different from the one you saved.</p>
                <p className="mt-1">Either they reset their account, or the server is trying to intercept this share. Confirm the new fingerprint with them in person or over a call before continuing.</p>
                <div className="mt-2 space-y-1 text-xs">
                  <div>Saved: <Fingerprint value={info.pinnedFingerprint!} /></div>
                  <div>Now: <Fingerprint value={info.fingerprint} /></div>
                </div>
                <label className="mt-2 flex items-center gap-2">
                  <input type="checkbox" checked={acceptChange} onChange={(e) => setAcceptChange(e.target.checked)} className="h-4 w-4 accent-red-500" />
                  I confirmed the new fingerprint with {info.username}
                </label>
              </Alert>
            ) : (
              <>
                <div className="space-y-1 text-xs text-zinc-400">
                  Their key fingerprint — ask them to read theirs from Settings and compare:
                  <Fingerprint value={info.fingerprint} />
                </div>
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={verified} onChange={(e) => setVerified(e.target.checked)} className="h-4 w-4 accent-emerald-500" />
                  I've compared this fingerprint with {info.username}
                </label>
              </>
            )}
            <Button variant="primary" onClick={share} busy={busy} disabled={info.status === "changed" && !acceptChange}>
              Share with {info.username}
            </Button>
          </div>
        )}
        {error && <Alert>{error}</Alert>}
      </div>
    </Modal>
  );
}
