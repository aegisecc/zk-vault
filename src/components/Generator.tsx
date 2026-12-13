import { useCallback, useEffect, useState } from "react";
import { DEFAULT_GENERATOR, generatePassword, generatorEntropy, type GeneratorOptions } from "../crypto/generator";
import { Button } from "./ui";
import { useClipboard } from "../hooks/useClipboard";

export function GeneratorPanel({ onUse }: { onUse?: (pw: string) => void }) {
  const [opts, setOpts] = useState<GeneratorOptions>(DEFAULT_GENERATOR);
  const [value, setValue] = useState("");
  const { copy } = useClipboard();

  const regen = useCallback(() => {
    try {
      setValue(generatePassword(opts));
    } catch {
      setValue("");
    }
  }, [opts]);
  useEffect(regen, [regen]);

  const bits = generatorEntropy(opts);
  const toggle = (k: keyof Omit<GeneratorOptions, "length">) => setOpts((o) => ({ ...o, [k]: !o[k] }));
  const noneSelected = !opts.upper && !opts.lower && !opts.digits && !opts.symbols;

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2 rounded-lg border border-zinc-700 bg-zinc-950 p-3">
        <code className="flex-1 break-all font-mono text-sm text-emerald-300">{value || "—"}</code>
        <Button size="sm" onClick={regen} aria-label="Regenerate">↻</Button>
      </div>
      <div className="flex items-center justify-between text-xs text-zinc-400">
        <span>
          ~{bits} bits of entropy ·{" "}
          <span className={bits >= 100 ? "text-emerald-400" : bits >= 70 ? "text-lime-400" : "text-amber-400"}>
            {bits >= 100 ? "excellent" : bits >= 70 ? "strong" : "weak — increase length"}
          </span>
        </span>
      </div>
      <label className="block space-y-1">
        <span className="flex justify-between text-sm text-zinc-300">
          Length <span className="font-mono">{opts.length}</span>
        </span>
        <input
          type="range"
          min={8}
          max={128}
          value={opts.length}
          onChange={(e) => setOpts((o) => ({ ...o, length: Number(e.target.value) }))}
          className="w-full accent-emerald-500"
        />
      </label>
      <div className="grid grid-cols-2 gap-2 text-sm">
        {(
          [
            ["upper", "Uppercase A–Z"],
            ["lower", "Lowercase a–z"],
            ["digits", "Digits 0–9"],
            ["symbols", "Symbols !@#"],
            ["avoidAmbiguous", "Avoid look-alikes (O0Il1)"],
          ] as const
        ).map(([k, label]) => (
          <label key={k} className="flex items-center gap-2">
            <input type="checkbox" checked={opts[k]} onChange={() => toggle(k)} className="h-4 w-4 accent-emerald-500" />
            {label}
          </label>
        ))}
      </div>
      {noneSelected && <p className="text-xs text-red-400">Pick at least one character set.</p>}
      <div className="flex gap-2">
        <Button onClick={() => copy(value, "Password")} disabled={!value}>Copy</Button>
        {onUse && <Button variant="primary" onClick={() => onUse(value)} disabled={!value}>Use this password</Button>}
      </div>
    </div>
  );
}
