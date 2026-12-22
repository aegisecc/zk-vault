import { useEffect, useState, type FormEvent } from "react";
import { changePassword, deleteAccount, regenerateRecoveryCode, saveVault, setContactVerified } from "../core/account";
import { fingerprint } from "../crypto/keys";
import { useUnlocked } from "../context/SessionContext";
import { useClipboard } from "../hooks/useClipboard";
import { Alert, Badge, Button, Card, Field, Input, SecretInput, errorMessage } from "../components/ui";
import { Fingerprint } from "../components/ShareModal";
import { RecoveryCodeModal } from "../components/RecoveryCode";
import { useNewMasterPassword } from "./Auth";
import { LOCAL_ONLY, localServer, saveFile } from "../platform";
import { exportBackup } from "../core/localServer";

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <Card className="space-y-4 p-5">
      <h2 className="font-semibold">{title}</h2>
      {children}
    </Card>
  );
}

export function SettingsPage() {
  const { session, run, lock } = useUnlocked();
  const { toast } = useClipboard();
  const [myFp, setMyFp] = useState("");
  const settings = session.vault.settings;

  useEffect(() => {
    if (LOCAL_ONLY) return;
    void fingerprint(session.publicKey).then(setMyFp);
  }, [session.publicKey]);

  const update = async (patch: Partial<typeof settings>) => {
    Object.assign(session.vault.settings, patch);
    try {
      await run((s) => saveVault(s));
    } catch (e) {
      toast(errorMessage(e), "err");
    }
  };

  // ----- change password -----
  const [current, setCurrent] = useState("");
  const pw = useNewMasterPassword(session.username);
  const [pwBusy, setPwBusy] = useState(false);
  const [pwMsg, setPwMsg] = useState<{ tone: "red" | "green"; text: string } | null>(null);
  const submitPassword = async (e: FormEvent) => {
    e.preventDefault();
    setPwMsg(null);
    setPwBusy(true);
    try {
      const problem = await pw.validate();
      if (problem) return setPwMsg({ tone: "red", text: problem });
      await run((s) => changePassword(s, current, pw.password));
      setCurrent("");
      pw.reset();
      setPwMsg({ tone: "green", text: "Master password changed. Your other devices were signed out." });
    } catch (err) {
      setPwMsg({ tone: "red", text: errorMessage(err) });
    } finally {
      setPwBusy(false);
    }
  };

  // ----- recovery code -----
  const [rcPassword, setRcPassword] = useState("");
  const [rcBusy, setRcBusy] = useState(false);
  const [rcError, setRcError] = useState<string | null>(null);
  const [newCode, setNewCode] = useState<string | null>(null);
  const submitRc = async (e: FormEvent) => {
    e.preventDefault();
    setRcError(null);
    setRcBusy(true);
    try {
      setNewCode(await run((s) => regenerateRecoveryCode(s, rcPassword)));
      setRcPassword("");
    } catch (err) {
      setRcError(errorMessage(err));
    } finally {
      setRcBusy(false);
    }
  };

  // ----- delete -----
  const [delPassword, setDelPassword] = useState("");
  const [delConfirm, setDelConfirm] = useState("");
  const [delError, setDelError] = useState<string | null>(null);
  const submitDelete = async (e: FormEvent) => {
    e.preventDefault();
    setDelError(null);
    try {
      await run((s) => deleteAccount(s, delPassword));
      lock("Account deleted.");
    } catch (err) {
      setDelError(errorMessage(err));
    }
  };

  const contacts = Object.entries(session.vault.contacts).sort(([a], [b]) => a.localeCompare(b));

  return (
    <div className="space-y-5">
      <h1 className="text-xl font-semibold">Settings</h1>

      <Section title="Security">
        <label className="flex items-center justify-between gap-4 text-sm">
          <span>
            Auto-lock after inactivity
            <span className="block text-xs text-zinc-500">Keys are wiped from memory and you'll need your master password again.</span>
          </span>
          <select
            value={settings.autoLockMinutes}
            onChange={(e) => update({ autoLockMinutes: Number(e.target.value) })}
            className="rounded-lg border border-zinc-700 bg-zinc-900 px-2 py-1.5"
          >
            {[1, 5, 10, 15, 30, 60].map((m) => (
              <option key={m} value={m}>{m} min</option>
            ))}
          </select>
        </label>
        <label className="flex items-center justify-between gap-4 text-sm">
          <span>
            Lock when the tab is hidden
            <span className="block text-xs text-zinc-500">Strictest option: switching tabs or minimising locks the vault.</span>
          </span>
          <input type="checkbox" checked={settings.lockOnHidden} onChange={(e) => update({ lockOnHidden: e.target.checked })} className="h-4 w-4 accent-emerald-500" />
        </label>
        <label className="flex items-center justify-between gap-4 text-sm">
          <span>Clear clipboard after copying</span>
          <select
            value={settings.clipboardClearSeconds}
            onChange={(e) => update({ clipboardClearSeconds: Number(e.target.value) })}
            className="rounded-lg border border-zinc-700 bg-zinc-900 px-2 py-1.5"
          >
            {[10, 20, 30, 60, 90].map((s) => (
              <option key={s} value={s}>{s} s</option>
            ))}
          </select>
        </label>
      </Section>

      {LOCAL_ONLY && (
        <Section title="Backup">
          <p className="text-sm text-zinc-400">
            Your vault lives only on this phone. Export an encrypted backup regularly and keep it somewhere else (cloud drive,
            computer). It's useless without your master password or recovery code, and you can restore it from the sign-in screen.
          </p>
          <Button onClick={async () => {
            try {
              const text = await exportBackup(localServer().store, session.username);
              saveFile(`zk-vault-backup-${session.username}-${new Date().toISOString().slice(0, 10)}.json`, text, "application/json");
            } catch (e) {
              toast(errorMessage(e), "err");
            }
          }}>Export encrypted backup</Button>
        </Section>
      )}

      {!LOCAL_ONLY && (
        <>
      <Section title="Your sharing identity">
        <p className="text-sm text-zinc-400">
          People who share with you should compare this fingerprint with what their app shows for <strong>{session.username}</strong>.
          If they match, nobody (including the server) is in the middle.
        </p>
        <Fingerprint value={myFp} />
      </Section>

      <Section title="Contacts">
        {contacts.length === 0 ? (
          <p className="text-sm text-zinc-500">Keys of people you share with get pinned here the first time you see them.</p>
        ) : (
          <ul className="space-y-2">
            {contacts.map(([name, c]) => (
              <li key={name} className="space-y-1 rounded-lg bg-zinc-950 p-3">
                <div className="flex items-center justify-between text-sm">
                  <span className="flex items-center gap-2">
                    {name} {c.verified ? <Badge tone="green">verified</Badge> : <Badge>unverified</Badge>}
                  </span>
                  <Button size="sm" variant="ghost" onClick={async () => {
                    setContactVerified(session, name, !c.verified);
                    await run((s) => saveVault(s));
                  }}>
                    Mark {c.verified ? "unverified" : "verified"}
                  </Button>
                </div>
                <Fingerprint value={c.fingerprint} />
              </li>
            ))}
          </ul>
        )}
      </Section>

        </>
      )}

      <Section title="Change master password">
        <form onSubmit={submitPassword} className="space-y-3">
          <Field label="Current master password">{(id) => <SecretInput id={id} value={current} onChange={(e) => setCurrent(e.target.value)} autoComplete="current-password" required />}</Field>
          {pw.fields}
          {pwMsg && <Alert tone={pwMsg.tone}>{pwMsg.text}</Alert>}
          <Button type="submit" variant="primary" busy={pwBusy}>Change password</Button>
        </form>
      </Section>

      <Section title="Recovery code">
        <p className="text-sm text-zinc-400">Lost your recovery code, or think someone saw it? Make a new one. The old one stops working immediately.</p>
        <form onSubmit={submitRc} className="flex flex-wrap items-end gap-2">
          <div className="min-w-56 flex-1">
            <Field label="Master password">{(id) => <SecretInput id={id} value={rcPassword} onChange={(e) => setRcPassword(e.target.value)} autoComplete="current-password" required />}</Field>
          </div>
          <Button type="submit" busy={rcBusy}>Generate new code</Button>
        </form>
        {rcError && <Alert>{rcError}</Alert>}
      </Section>

      <Section title="Delete account">
        <p className="text-sm text-zinc-400">{LOCAL_ONLY ? "Permanently deletes your vault from this phone. Backups you exported still work. This cannot be undone." : "Permanently deletes your vault and every share you've sent from the server. This cannot be undone."}</p>
        <form onSubmit={submitDelete} className="space-y-3">
          <Field label="Master password">{(id) => <SecretInput id={id} value={delPassword} onChange={(e) => setDelPassword(e.target.value)} autoComplete="current-password" required />}</Field>
          <Field label={`Type "${session.username}" to confirm`}>{(id) => <Input id={id} value={delConfirm} onChange={(e) => setDelConfirm(e.target.value)} autoComplete="off" />}</Field>
          {delError && <Alert>{delError}</Alert>}
          <Button type="submit" variant="danger" disabled={delConfirm !== session.username}>Delete my account</Button>
        </form>
      </Section>

      {newCode && <RecoveryCodeModal code={newCode} username={session.username} onDone={() => setNewCode(null)} />}
    </div>
  );
}
