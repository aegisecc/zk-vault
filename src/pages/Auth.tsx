import { useState, type FormEvent, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ApiError } from "../core/api";
import { MIN_PASSWORD_LENGTH, login, recover, register, type Session } from "../core/account";
import { pwnedCount } from "../crypto/hibp";
import { Alert, Button, Card, Field, Input, SecretInput, errorMessage } from "../components/ui";
import { StrengthMeter, loadStrength, useStrength } from "../components/Strength";
import { RecoveryCodeModal } from "../components/RecoveryCode";
import { useSession } from "../context/SessionContext";
import { LOCAL_ONLY, localServer } from "../platform";
import { importBackup } from "../core/localServer";

/** Offline app only: load an exported encrypted backup onto this device. */
function RestoreBackup({ onRestored }: { onRestored: (username: string) => void }) {
  const [pending, setPending] = useState<string | null>(null);
  const [msg, setMsg] = useState<{ tone: "red" | "green" | "amber"; text: string } | null>(null);

  const load = async (text: string, overwrite: boolean) => {
    try {
      const u = await importBackup(localServer().store, text, overwrite);
      setPending(null);
      setMsg({ tone: "green", text: `Restored "${u}". Unlock it with that account's master password.` });
      onRestored(u);
    } catch (e) {
      const m = errorMessage(e);
      if (m.includes("already exists")) {
        setPending(text);
        setMsg({ tone: "amber", text: `${m}. Replace it with the backup? The current copy on this phone will be lost.` });
      } else setMsg({ tone: "red", text: m });
    }
  };

  return (
    <div className="space-y-2 border-t border-zinc-800 pt-4">
      <label className="block cursor-pointer text-center text-sm text-zinc-400 hover:text-white">
        Restore from encrypted backup…
        <input
          type="file"
          accept=".json,application/json"
          className="sr-only"
          onChange={async (e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) await load(await f.text(), false);
          }}
        />
      </label>
      {msg && <Alert tone={msg.tone}>{msg.text}</Alert>}
      {pending && (
        <div className="flex gap-2">
          <Button type="button" variant="danger" size="sm" onClick={() => load(pending, true)}>Replace</Button>
          <Button type="button" size="sm" onClick={() => (setPending(null), setMsg(null))}>Cancel</Button>
        </div>
      )}
    </div>
  );
}

function Shell({ title, subtitle, children }: { title: string; subtitle: string; children: ReactNode }) {
  return (
    <div className="flex min-h-full items-center justify-center p-4">
      <div className="w-full max-w-sm space-y-6">
        <div className="text-center">
          <img src="/favicon.svg" alt="" className="mx-auto mb-3 h-12 w-12" />
          <h1 className="text-2xl font-semibold">{title}</h1>
          <p className="mt-1 text-sm text-zinc-400">{subtitle}</p>
        </div>
        <Card className="p-6">{children}</Card>
        <p className="text-center text-xs text-zinc-500">
          End-to-end encrypted. Your master password and data never leave this device unencrypted.
        </p>
      </div>
    </div>
  );
}

const friendly = (e: unknown) => {
  if (e instanceof ApiError) {
    if (e.status === 429) return "Too many attempts. Wait a bit and try again.";
    if (e.code === "invalid_credentials") return "Wrong username or password.";
  }
  if (e instanceof TypeError && /fetch/i.test(e.message)) return "Can't reach the server. Check your connection and try again.";
  return errorMessage(e);
};

export function LoginPage() {
  const { api, start, lockReason, lastUsername } = useSession();
  const [username, setUsername] = useState(lastUsername);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const nav = useNavigate();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      start(await login(api, username, password));
      setPassword("");
      nav("/vault");
    } catch (err) {
      setError(friendly(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Shell title={lastUsername ? "Unlock your vault" : "Sign in"} subtitle="Zero-knowledge password manager">
      <form onSubmit={submit} className="space-y-4">
        {lockReason && <Alert tone="blue">{lockReason}</Alert>}
        <Field label="Username">{(id) => <Input id={id} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoCapitalize="off" required autoFocus={!lastUsername} />}</Field>
        <Field label="Master password">
          {(id) => <SecretInput id={id} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required autoFocus={!!lastUsername} />}
        </Field>
        {error && <Alert>{error}</Alert>}
        <Button type="submit" variant="primary" className="w-full" busy={busy}>
          {busy ? "Deriving key…" : "Unlock"}
        </Button>
        <div className="flex justify-between text-sm">
          <Link to="/register" className="text-emerald-400 hover:underline">Create account</Link>
          <Link to="/recover" className="text-zinc-400 hover:underline">Forgot password?</Link>
        </div>
      </form>
      {LOCAL_ONLY && <div className="mt-4"><RestoreBackup onRestored={setUsername} /></div>}
    </Shell>
  );
}

/** Shared by register / recover / change-password: strength + breach checks for a new master password. */
export function useNewMasterPassword(username: string) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const inputs = [username, "zk", "vault", "password", "manager"];
  const strength = useStrength(password, inputs);

  const validate = async (): Promise<string | null> => {
    if (password.length < MIN_PASSWORD_LENGTH) return `Use at least ${MIN_PASSWORD_LENGTH} characters.`;
    if (password !== confirm) return "Passwords don't match.";
    // Compute directly (not the debounced UI value) so a fast submit can't race the meter.
    const check = await loadStrength();
    if (check(password, inputs).score < 3) return "That password is too guessable. Try a longer passphrase of unrelated words.";
    try {
      const n = await pwnedCount(password);
      if (n > 0) return `This password appeared in ${n.toLocaleString()} data breaches. Choose a different one.`;
    } catch {
      /* breach API unreachable — don't block on it */
    }
    return null;
  };

  const fields = (
    <>
      <Field label="Master password" hint="A long passphrase of 4+ random words works well. It can't be recovered without your recovery code.">
        {(id) => <SecretInput id={id} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required minLength={MIN_PASSWORD_LENGTH} />}
      </Field>
      <StrengthMeter result={strength} />
      <Field label="Confirm master password">
        {(id) => <SecretInput id={id} value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="new-password" required />}
      </Field>
    </>
  );
  return { password, fields, validate, reset: () => (setPassword(""), setConfirm("")) };
}

function useFinishWithCode() {
  const { start } = useSession();
  const nav = useNavigate();
  const [pending, setPending] = useState<{ session: Session; code: string } | null>(null);
  const modal = pending && (
    <RecoveryCodeModal
      code={pending.code}
      username={pending.session.username}
      onDone={() => {
        start(pending.session);
        setPending(null);
        nav("/vault");
      }}
    />
  );
  return { setPending, modal };
}

export function RegisterPage() {
  const { api } = useSession();
  const [username, setUsername] = useState("");
  const pw = useNewMasterPassword(username);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { setPending, modal } = useFinishWithCode();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const problem = await pw.validate();
      if (problem) return setError(problem);
      const { session, recoveryCode } = await register(api, username, pw.password);
      pw.reset();
      setPending({ session, code: recoveryCode });
    } catch (err) {
      setError(err instanceof ApiError && err.code === "username_taken" ? "That username is taken." : friendly(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Shell title="Create your vault" subtitle="Everything is encrypted before it leaves this device">
      <form onSubmit={submit} className="space-y-4">
        <Field label="Username" hint="3–32 characters: a–z, 0–9, . _ -">
          {(id) => <Input id={id} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoCapitalize="off" required pattern="[A-Za-z0-9][A-Za-z0-9._\-]{2,31}" autoFocus />}
        </Field>
        {pw.fields}
        {error && <Alert>{error}</Alert>}
        <Button type="submit" variant="primary" className="w-full" busy={busy}>
          {busy ? "Generating keys…" : "Create account"}
        </Button>
        <p className="text-center text-sm">
          <Link to="/login" className="text-zinc-400 hover:underline">I already have an account</Link>
        </p>
      </form>
      {modal}
    </Shell>
  );
}

export function RecoverPage() {
  const { api, lastUsername } = useSession();
  const [username, setUsername] = useState(lastUsername);
  const [code, setCode] = useState("");
  const pw = useNewMasterPassword(username);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { setPending, modal } = useFinishWithCode();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const problem = await pw.validate();
      if (problem) return setError(problem);
      const r = await recover(api, username, code, pw.password);
      pw.reset();
      setCode("");
      setPending({ session: r.session, code: r.recoveryCode });
    } catch (err) {
      setError(err instanceof ApiError && err.code === "invalid_credentials" ? "Wrong username or recovery code." : friendly(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Shell title="Recover your account" subtitle="Use your recovery code to set a new master password">
      <form onSubmit={submit} className="space-y-4">
        <Field label="Username">{(id) => <Input id={id} value={username} onChange={(e) => setUsername(e.target.value)} autoCapitalize="off" required />}</Field>
        <Field label="Recovery code" hint="32 characters; dashes and case don't matter.">
          {(id) => <Input id={id} value={code} onChange={(e) => setCode(e.target.value)} className="font-mono" autoComplete="off" spellCheck={false} required />}
        </Field>
        {pw.fields}
        {error && <Alert>{error}</Alert>}
        <Alert tone="amber">All your other devices will be signed out, and you'll get a new recovery code.</Alert>
        <Button type="submit" variant="primary" className="w-full" busy={busy}>Reset master password</Button>
        <p className="text-center text-sm">
          <Link to="/login" className="text-zinc-400 hover:underline">Back to sign in</Link>
        </p>
      </form>
      {modal}
    </Shell>
  );
}
