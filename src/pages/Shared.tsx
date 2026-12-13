import { useCallback, useEffect, useState } from "react";
import { acceptChangedSenderKey, loadIncoming, newEntry, upsertEntry, type ReceivedShare } from "../core/account";
import type { OutgoingShare } from "../core/api";
import { useUnlocked } from "../context/SessionContext";
import { useClipboard } from "../hooks/useClipboard";
import { Alert, Badge, Button, Card, Spinner, errorMessage } from "../components/ui";
import { Fingerprint } from "../components/ShareModal";
import { hostOf, safeUrl } from "./Vault";

export function SharedPage() {
  const { session, run } = useUnlocked();
  const { copy, toast } = useClipboard();
  const [incoming, setIncoming] = useState<ReceivedShare[] | null>(null);
  const [outgoing, setOutgoing] = useState<OutgoingShare[]>([]);
  const [error, setError] = useState<string | null>(null);
  const clearSecs = session.vault.settings.clipboardClearSeconds;

  const refresh = useCallback(async () => {
    setError(null);
    try {
      const [inc, out] = await run(async (s) => [await loadIncoming(s), await s.api.outgoingShares()] as const);
      setIncoming(inc);
      setOutgoing(out);
    } catch (e) {
      setError(errorMessage(e));
      setIncoming([]);
    }
  }, [run]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const dismiss = async (id: string) => {
    await run((s) => s.api.deleteShare(id));
    void refresh();
  };

  const importCopy = async (r: ReceivedShare) => {
    if (!r.entry) return;
    const { title, username, password, url, notes, tags } = r.entry;
    await run((s) => upsertEntry(s, newEntry({ title: `${title} (from ${r.from})`, username, password, url, notes, tags })));
    toast("Saved a private copy to your vault");
  };

  const trustNewKey = async (from: string) => {
    await run((s) => acceptChangedSenderKey(s, from));
    void refresh();
  };

  const titleOf = (entryId: string) => session.vault.entries.find((e) => e.id === entryId)?.title ?? "(deleted entry)";

  return (
    <div className="space-y-8">
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h1 className="text-xl font-semibold">Shared with me</h1>
          <Button size="sm" onClick={refresh}>Refresh</Button>
        </div>
        {error && <Alert>{error}</Alert>}
        {incoming === null ? (
          <div className="flex justify-center py-8 text-zinc-500"><Spinner /></div>
        ) : incoming.length === 0 ? (
          <p className="text-sm text-zinc-500">Nothing has been shared with you yet. Give people your username so they can share with you.</p>
        ) : (
          <div className="space-y-3">
            {incoming.map((r) => {
              const link = r.entry && safeUrl(r.entry.url);
              return (
                <Card key={r.id} className="space-y-3 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{r.entry?.title ?? "Encrypted item"}</span>
                      <span className="text-sm text-zinc-400">from {r.from}</span>
                      {r.keyStatus === "changed" ? <Badge tone="red">sender key changed</Badge> : r.verified ? <Badge tone="green">verified sender</Badge> : <Badge>unverified sender</Badge>}
                    </div>
                    <span className="text-xs text-zinc-500">{new Date(r.updatedAt).toLocaleString()}</span>
                  </div>
                  {r.error ? (
                    <Alert>
                      {r.error}
                      {r.keyStatus === "changed" && (
                        <div className="mt-2 space-y-2">
                          <div className="text-xs">New fingerprint: <Fingerprint value={r.fingerprint} /></div>
                          <Button size="sm" variant="danger" onClick={() => trustNewKey(r.from)}>I confirmed it with {r.from} — trust new key</Button>
                        </div>
                      )}
                    </Alert>
                  ) : (
                    r.entry && (
                      <div className="flex flex-wrap items-center gap-2 text-sm">
                        <span className="text-zinc-400">{r.entry.username}{hostOf(r.entry.url) && ` · ${hostOf(r.entry.url)}`}</span>
                        <div className="ml-auto flex flex-wrap gap-1">
                          {r.entry.username && <Button size="sm" variant="ghost" onClick={() => copy(r.entry!.username, "Username", clearSecs)}>User</Button>}
                          {r.entry.password && <Button size="sm" variant="ghost" onClick={() => copy(r.entry!.password, "Password", clearSecs)}>Password</Button>}
                          {link && <a href={link} target="_blank" rel="noopener noreferrer" className="rounded-lg px-2.5 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800">Open ↗</a>}
                          <Button size="sm" onClick={() => importCopy(r)}>Save copy</Button>
                          <Button size="sm" variant="ghost" onClick={() => dismiss(r.id)}>Dismiss</Button>
                        </div>
                        {r.entry.notes && <p className="w-full whitespace-pre-wrap rounded bg-zinc-950 p-2 text-xs text-zinc-300">{r.entry.notes}</p>}
                      </div>
                    )
                  )}
                  <details className="text-xs text-zinc-500">
                    <summary className="cursor-pointer">Sender fingerprint</summary>
                    <div className="mt-1"><Fingerprint value={r.fingerprint} /></div>
                  </details>
                </Card>
              );
            })}
          </div>
        )}
      </section>

      <section className="space-y-3">
        <h2 className="text-lg font-semibold">Shared by me</h2>
        {outgoing.length === 0 ? (
          <p className="text-sm text-zinc-500">You haven't shared anything. Use "Share" on any vault entry.</p>
        ) : (
          <ul className="divide-y divide-zinc-800 rounded-xl border border-zinc-800">
            {outgoing.map((o) => (
              <li key={o.id} className="flex items-center justify-between px-4 py-2 text-sm">
                <span>
                  <span className="font-medium">{titleOf(o.entryId)}</span> <span className="text-zinc-400">→ {o.to}</span>
                </span>
                <span className="text-xs text-zinc-500">{new Date(o.updatedAt).toLocaleDateString()}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
