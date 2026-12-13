import { useState, type FormEvent } from "react";
import { newEntry, upsertEntry, deleteEntry } from "../core/account";
import type { VaultEntry } from "../crypto/vault";
import { pwnedCount } from "../crypto/hibp";
import { useUnlocked } from "../context/SessionContext";
import { useClipboard } from "../hooks/useClipboard";
import { Alert, Button, Field, Input, Modal, SecretInput, errorMessage, inputClass } from "./ui";
import { StrengthMeter, useStrength } from "./Strength";
import { GeneratorPanel } from "./Generator";

export function EntryForm({ entry, onClose }: { entry: VaultEntry | null; onClose: () => void }) {
  const { run, session } = useUnlocked();
  const { toast } = useClipboard();
  const [e, setE] = useState<VaultEntry>(() => entry ?? newEntry());
  const [tags, setTags] = useState((entry?.tags ?? []).join(", "));
  const [showGen, setShowGen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const strength = useStrength(e.password, [e.username, e.title, e.url]);
  const set = <K extends keyof VaultEntry>(k: K, v: VaultEntry[K]) => setE((x) => ({ ...x, [k]: v }));

  const submit = async (ev: FormEvent) => {
    ev.preventDefault();
    if (!e.title.trim()) return setError("Give it a title.");
    setBusy(true);
    setError(null);
    try {
      const next: VaultEntry = {
        ...e,
        title: e.title.trim(),
        url: e.url.trim(),
        tags: [...new Set(tags.split(",").map((t) => t.trim().toLowerCase()).filter(Boolean))].slice(0, 20),
      };
      if (entry && entry.password !== next.password) next.breach = { status: "unchecked", count: 0, checkedAt: null };
      // Check new/changed passwords against known breaches right away (k-anonymity).
      if (next.password && next.breach.status === "unchecked") {
        try {
          const count = await pwnedCount(next.password);
          next.breach = { status: count > 0 ? "breached" : "safe", count, checkedAt: Date.now() };
        } catch {
          /* offline — leave unchecked */
        }
      }
      const failed = await run((s) => upsertEntry(s, next));
      if (failed.length) toast(`Saved, but couldn't update the share for: ${failed.join(", ")} (key changed?)`, "err");
      else toast(entry ? "Saved" : "Added");
      onClose();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    setBusy(true);
    try {
      await run((s) => deleteEntry(s, e.id));
      toast("Deleted");
      onClose();
    } catch (err) {
      setError(errorMessage(err));
      setBusy(false);
    }
  };

  const tagSuggestions = [...new Set(session.vault.entries.flatMap((x) => x.tags))];

  return (
    <Modal title={entry ? "Edit entry" : "New entry"} onClose={onClose} wide>
      <form onSubmit={submit} className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Title">{(id) => <Input id={id} value={e.title} onChange={(x) => set("title", x.target.value)} maxLength={200} autoFocus required />}</Field>
          <Field label="Website">{(id) => <Input id={id} value={e.url} onChange={(x) => set("url", x.target.value)} placeholder="https://example.com" maxLength={2000} inputMode="url" />}</Field>
          <Field label="Username / email">{(id) => <Input id={id} value={e.username} onChange={(x) => set("username", x.target.value)} maxLength={500} autoComplete="off" />}</Field>
          <Field label="Password">
            {(id) => (
              <div className="space-y-2">
                <div className="flex gap-2">
                  <div className="flex-1">
                    <SecretInput id={id} value={e.password} onChange={(x) => set("password", x.target.value)} maxLength={1000} autoComplete="new-password" />
                  </div>
                  <Button type="button" onClick={() => setShowGen((v) => !v)} title="Generate">⚄</Button>
                </div>
                <StrengthMeter result={strength} />
              </div>
            )}
          </Field>
        </div>
        {showGen && (
          <div className="rounded-lg border border-zinc-800 p-4">
            <GeneratorPanel onUse={(pw) => (set("password", pw), setShowGen(false))} />
          </div>
        )}
        <Field label="Tags" hint={tagSuggestions.length ? `Existing: ${tagSuggestions.slice(0, 8).join(", ")}` : "Comma-separated, e.g. work, finance"}>
          {(id) => <Input id={id} value={tags} onChange={(x) => setTags(x.target.value)} />}
        </Field>
        <Field label="Notes">
          {(id) => <textarea id={id} value={e.notes} onChange={(x) => set("notes", x.target.value)} rows={3} maxLength={10000} className={inputClass} />}
        </Field>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={e.favorite} onChange={(x) => set("favorite", x.target.checked)} className="h-4 w-4 accent-emerald-500" />
          Favorite
        </label>
        {e.sharedWith.length > 0 && <Alert tone="blue">Shared with {e.sharedWith.join(", ")}. Saving updates their copy too.</Alert>}
        {error && <Alert>{error}</Alert>}
        <div className="flex items-center justify-between gap-2 pt-2">
          {entry ? (
            confirmDelete ? (
              <div className="flex gap-2">
                <Button type="button" variant="danger" onClick={remove} busy={busy}>Really delete</Button>
                <Button type="button" variant="ghost" onClick={() => setConfirmDelete(false)}>Keep</Button>
              </div>
            ) : (
              <Button type="button" variant="ghost" className="text-red-400" onClick={() => setConfirmDelete(true)}>Delete</Button>
            )
          ) : (
            <span />
          )}
          <div className="flex gap-2">
            <Button type="button" variant="ghost" onClick={onClose}>Cancel</Button>
            <Button type="submit" variant="primary" busy={busy}>Save</Button>
          </div>
        </div>
      </form>
    </Modal>
  );
}
