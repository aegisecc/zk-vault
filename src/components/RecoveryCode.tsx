import { useState } from "react";
import { Alert, Button, Modal } from "./ui";
import { useClipboard } from "../hooks/useClipboard";

/** Shown exactly once after the code is generated. The user must confirm they saved it. */
export function RecoveryCodeModal({ code, username, onDone }: { code: string; username: string; onDone: () => void }) {
  const [saved, setSaved] = useState(false);
  const { copy } = useClipboard();

  const download = () => {
    const text = `ZK Vault recovery code\nAccount: ${username}\nCreated: ${new Date().toISOString()}\n\n${code}\n\nAnyone with this code AND access to your account's server data can reset your master password.\nKeep it offline (printed, or in a safe). It will not be shown again.\n`;
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `zk-vault-recovery-${username}.txt`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <Modal title="Save your recovery code">
      <div className="space-y-4">
        <p className="text-sm text-zinc-300">
          This is the <strong>only</strong> way back in if you forget your master password. We can't reset it for you — we never
          see your password or your data.
        </p>
        <div className="rounded-lg border border-emerald-500/40 bg-zinc-950 p-4 text-center font-mono text-lg tracking-wider text-emerald-300 select-all break-words">
          {code}
        </div>
        <div className="flex gap-2">
          <Button onClick={() => copy(code, "Recovery code", 60)}>Copy</Button>
          <Button onClick={download}>Download .txt</Button>
          <Button onClick={() => window.print()}>Print</Button>
        </div>
        <Alert tone="amber">It will not be shown again. Using it replaces it with a new one.</Alert>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} className="h-4 w-4 accent-emerald-500" />
          I've stored my recovery code somewhere safe
        </label>
        <Button variant="primary" className="w-full" disabled={!saved} onClick={onDone}>
          Continue
        </Button>
      </div>
    </Modal>
  );
}
