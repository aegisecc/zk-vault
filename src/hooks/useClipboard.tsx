import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";

interface Toast {
  id: number;
  text: string;
  tone: "ok" | "err";
}

interface Ctx {
  copy: (text: string, label: string, clearAfterSeconds?: number) => Promise<void>;
  toast: (text: string, tone?: Toast["tone"]) => void;
}

const ClipCtx = createContext<Ctx | null>(null);

/** Copy-to-clipboard that wipes the clipboard after N seconds, plus a tiny toast system. */
export function ClipboardProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const timer = useRef<number>(0);
  const lastCopied = useRef<string | null>(null);

  const toast = useCallback((text: string, tone: Toast["tone"] = "ok") => {
    const id = Date.now() + Math.random();
    setToasts((t) => [...t, { id, text, tone }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3500);
  }, []);

  const clear = useCallback(async () => {
    if (lastCopied.current === null) return;
    try {
      // Only wipe if it's still what we put there (readText may be denied — then wipe anyway).
      const current = await navigator.clipboard.readText().catch(() => lastCopied.current);
      if (current === lastCopied.current) await navigator.clipboard.writeText("");
    } catch {
      /* page not focused; nothing we can do */
    }
    lastCopied.current = null;
  }, []);

  const copy = useCallback(
    async (text: string, label: string, clearAfterSeconds = 30) => {
      try {
        await navigator.clipboard.writeText(text);
        lastCopied.current = text;
        clearTimeout(timer.current);
        timer.current = window.setTimeout(clear, clearAfterSeconds * 1000);
        toast(`${label} copied — clipboard clears in ${clearAfterSeconds}s`);
      } catch {
        toast("Couldn't access the clipboard", "err");
      }
    },
    [clear, toast],
  );

  useEffect(() => () => clearTimeout(timer.current), []);

  return (
    <ClipCtx.Provider value={{ copy, toast }}>
      {children}
      <div className="pointer-events-none fixed bottom-4 left-1/2 z-50 flex -translate-x-1/2 flex-col items-center gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            role="status"
            className={`rounded-lg px-4 py-2 text-sm shadow-lg ${t.tone === "ok" ? "bg-zinc-100 text-zinc-900" : "bg-red-600 text-white"}`}
          >
            {t.text}
          </div>
        ))}
      </div>
    </ClipCtx.Provider>
  );
}

export function useClipboard() {
  const c = useContext(ClipCtx);
  if (!c) throw new Error("useClipboard outside provider");
  return c;
}
