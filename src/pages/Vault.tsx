import { useMemo, useState } from "react";
import { saveVault } from "../core/account";
import { pwnedCount } from "../crypto/hibp";
import type { VaultEntry } from "../crypto/vault";
import { useUnlocked } from "../context/SessionContext";
import { useClipboard } from "../hooks/useClipboard";
import { Alert, Badge, Button, Card, Input, errorMessage } from "../components/ui";

const selectClass =
  "rounded-lg border border-zinc-700 bg-zinc-900 px-3 py-2 text-sm text-zinc-100 outline-none focus:border-emerald-500";
import { EntryForm } from "../components/EntryForm";
import { ShareModal } from "../components/ShareModal";
import { LOCAL_ONLY } from "../platform";

/** Only http(s) links are ever rendered as clickable — blocks javascript:/data: URLs from shared entries. */
export function safeUrl(raw: string): string | null {
  if (!raw) return null;
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : `https://${raw}`);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null;
  } catch {
    return null;
  }
}

export const hostOf = (raw: string) => {
  const u = safeUrl(raw);
  return u ? new URL(u).hostname.replace(/^www\./, "") : "";
};

type Sort = "title" | "updated" | "created";

export function VaultPage() {
  const { session, run, rev } = useUnlocked();
  const { copy, toast } = useClipboard();
  const [query, setQuery] = useState("");
  const [tag, setTag] = useState<string>("");
  const [sort, setSort] = useState<Sort>("title");
  const [onlyIssues, setOnlyIssues] = useState(false);
  const [editing, setEditing] = useState<VaultEntry | null | "new">(null);
  const [sharing, setSharing] = useState<VaultEntry | null>(null);
  const [scan, setScan] = useState<{ done: number; total: number } | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const clearSecs = session.vault.settings.clipboardClearSeconds;
  const entries = session.vault.entries;

  const reused = useMemo(() => {
    const counts = new Map<string, number>();
    for (const e of entries) if (e.password) counts.set(e.password, (counts.get(e.password) ?? 0) + 1);
    return new Set(entries.filter((e) => e.password && counts.get(e.password)! > 1).map((e) => e.id));
    // entries are mutated in place, so `rev` (bumped after every change) drives recomputation
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [entries, rev]);

  // eslint-disable-next-line react-hooks/exhaustive-deps
  const tags = useMemo(() => [...new Set(entries.flatMap((e) => e.tags))].sort(), [entries, rev]);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = entries.filter(
      (e) =>
        (!tag || e.tags.includes(tag)) &&
        (!onlyIssues || e.breach.status === "breached" || reused.has(e.id)) &&
        (!q || [e.title, e.username, e.url, e.notes, ...e.tags].some((f) => f.toLowerCase().includes(q))),
    );
    const cmp: Record<Sort, (a: VaultEntry, b: VaultEntry) => number> = {
      title: (a, b) => a.title.localeCompare(b.title),
      updated: (a, b) => b.updatedAt - a.updatedAt,
      created: (a, b) => b.createdAt - a.createdAt,
    };
    return list.sort((a, b) => Number(b.favorite) - Number(a.favorite) || cmp[sort](a, b));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [entries, query, tag, sort, onlyIssues, reused, rev]);

  const breached = entries.filter((e) => e.breach.status === "breached").length;
  const unchecked = entries.filter((e) => e.password && e.breach.status === "unchecked").length;

  const checkAll = async () => {
    setScanError(null);
    const targets = entries.filter((e) => e.password);
    setScan({ done: 0, total: targets.length });
    const cache = new Map<string, number>();
    try {
      for (const [i, e] of targets.entries()) {
        let n = cache.get(e.password);
        if (n === undefined) {
          n = await pwnedCount(e.password);
          cache.set(e.password, n);
        }
        // Breach results are vault metadata, so they're stored encrypted too.
        e.breach = { status: n > 0 ? "breached" : "safe", count: n, checkedAt: Date.now() };
        setScan({ done: i + 1, total: targets.length });
      }
      await run((s) => saveVault(s));
      const bad = targets.filter((e) => e.breach.status === "breached").length;
      toast(bad ? `${bad} password${bad > 1 ? "s" : ""} found in breaches` : "No breached passwords found");
    } catch (err) {
      setScanError(`Breach check stopped: ${errorMessage(err)}`);
      await run((s) => saveVault(s)).catch(() => {});
    } finally {
      setScan(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">Vault</h1>
          <p className="text-sm text-zinc-400">
            {entries.length} item{entries.length === 1 ? "" : "s"}
            {breached > 0 && <span className="text-red-400"> · {breached} breached</span>}
            {reused.size > 0 && <span className="text-amber-400"> · {reused.size} reused</span>}
          </p>
        </div>
        <div className="flex gap-2">
          <Button onClick={checkAll} busy={!!scan} disabled={!entries.length}>
            {scan ? `Checking ${scan.done}/${scan.total}` : `Check all passwords${unchecked ? ` (${unchecked} new)` : ""}`}
          </Button>
          <Button variant="primary" onClick={() => setEditing("new")}>+ Add</Button>
        </div>
      </div>

      {scanError && <Alert>{scanError}</Alert>}

      <div className="flex flex-wrap gap-2">
        <Input placeholder="Search…" value={query} onChange={(e) => setQuery(e.target.value)} className="max-w-xs flex-1" aria-label="Search" />
        <select value={tag} onChange={(e) => setTag(e.target.value)} className={selectClass} aria-label="Filter by tag">
          <option value="">All tags</option>
          {tags.map((t) => (
            <option key={t} value={t}>{t}</option>
          ))}
        </select>
        <select value={sort} onChange={(e) => setSort(e.target.value as Sort)} className={selectClass} aria-label="Sort">
          <option value="title">Name A–Z</option>
          <option value="updated">Recently updated</option>
          <option value="created">Recently added</option>
        </select>
        <label className="flex items-center gap-2 px-1 text-sm text-zinc-300">
          <input type="checkbox" checked={onlyIssues} onChange={(e) => setOnlyIssues(e.target.checked)} className="h-4 w-4 accent-emerald-500" />
          Only problems
        </label>
      </div>

      {entries.length === 0 ? (
        <Card className="p-10 text-center">
          <p className="text-zinc-300">Your vault is empty.</p>
          <p className="mt-1 text-sm text-zinc-500">Add your first login. It's encrypted before it leaves this device.</p>
          <Button variant="primary" className="mt-4" onClick={() => setEditing("new")}>Add a login</Button>
        </Card>
      ) : shown.length === 0 ? (
        <p className="py-10 text-center text-sm text-zinc-500">Nothing matches.</p>
      ) : (
        <ul className="divide-y divide-zinc-800 overflow-hidden rounded-xl border border-zinc-800 bg-zinc-900/60">
          {shown.map((e) => {
            const link = safeUrl(e.url);
            return (
              <li key={e.id} className="flex flex-wrap items-center gap-3 px-4 py-3 hover:bg-zinc-900">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-zinc-800 font-semibold uppercase text-zinc-300">
                  {(e.title || "?")[0]}
                </div>
                <button className="min-w-0 flex-1 text-left" onClick={() => setEditing(e)}>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="truncate font-medium">{e.title}</span>
                    {e.favorite && <span className="text-amber-400" title="Favorite">★</span>}
                    {e.breach.status === "breached" && <Badge tone="red">breached ×{e.breach.count.toLocaleString()}</Badge>}
                    {e.breach.status === "safe" && <Badge tone="green">not breached</Badge>}
                    {reused.has(e.id) && <Badge tone="amber">reused</Badge>}
                    {e.sharedWith.length > 0 && <Badge tone="blue">shared · {e.sharedWith.length}</Badge>}
                    {e.tags.map((t) => (
                      <Badge key={t}>{t}</Badge>
                    ))}
                  </div>
                  <div className="truncate text-sm text-zinc-400">
                    {e.username}
                    {e.username && hostOf(e.url) && " · "}
                    {hostOf(e.url)}
                  </div>
                </button>
                <div className="flex shrink-0 gap-1">
                  {e.username && <Button size="sm" variant="ghost" onClick={() => copy(e.username, "Username", clearSecs)}>User</Button>}
                  {e.password && <Button size="sm" variant="ghost" onClick={() => copy(e.password, "Password", clearSecs)}>Password</Button>}
                  {link && (
                    <a href={link} target="_blank" rel="noopener noreferrer" className="rounded-lg px-2.5 py-1.5 text-xs text-zinc-300 hover:bg-zinc-800">
                      Open ↗
                    </a>
                  )}
                  {!LOCAL_ONLY && <Button size="sm" variant="ghost" onClick={() => setSharing(e)}>Share</Button>}
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {editing && <EntryForm entry={editing === "new" ? null : editing} onClose={() => setEditing(null)} />}
      {sharing && <ShareModal entry={sharing} onClose={() => setSharing(null)} />}
    </div>
  );
}
