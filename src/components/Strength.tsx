import { useEffect, useState } from "react";

export interface StrengthResult {
  score: 0 | 1 | 2 | 3 | 4;
  warning: string | null;
  suggestions: string[];
  crackTime: string;
}

type Checker = (pw: string, inputs: string[]) => StrengthResult;
let checkerPromise: Promise<Checker> | null = null;

/** zxcvbn's dictionaries are large, so load them on first use. */
export function loadStrength(): Promise<Checker> {
  checkerPromise ??= Promise.all([
    import("@zxcvbn-ts/core"),
    import("@zxcvbn-ts/language-common"),
    import("@zxcvbn-ts/language-en"),
  ]).then(([core, common, en]) => {
    const z = new core.ZxcvbnFactory({
      translations: en.translations,
      graphs: common.adjacencyGraphs,
      dictionary: { ...common.dictionary, ...en.dictionary },
    });
    return (pw, inputs) => {
      const r = z.check(pw, inputs);
      return {
        score: r.score,
        warning: r.feedback.warning,
        suggestions: r.feedback.suggestions,
        crackTime: String(r.crackTimes.offlineSlowHashingXPerSecond.display),
      };
    };
  });
  return checkerPromise;
}

export function useStrength(password: string, userInputs: string[] = []): StrengthResult | null {
  const [res, setRes] = useState<StrengthResult | null>(null);
  const key = userInputs.join("\u0000");
  useEffect(() => {
    if (!password) {
      setRes(null);
      return;
    }
    let live = true;
    const t = setTimeout(() => {
      loadStrength().then((check) => live && setRes(check(password, key ? key.split("\u0000") : [])));
    }, 120);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [password, key]);
  return res;
}

const LABELS = ["Very weak", "Weak", "Fair", "Strong", "Very strong"];
const COLORS = ["bg-red-500", "bg-orange-500", "bg-amber-400", "bg-lime-400", "bg-emerald-500"];

export function StrengthMeter({ result }: { result: StrengthResult | null }) {
  if (!result) return null;
  return (
    <div className="space-y-1" aria-live="polite">
      <div className="flex gap-1">
        {[0, 1, 2, 3].map((i) => (
          <div key={i} className={`h-1.5 flex-1 rounded ${i < Math.max(1, result.score) ? COLORS[result.score] : "bg-zinc-800"}`} />
        ))}
      </div>
      <div className="flex justify-between text-xs text-zinc-400">
        <span>{LABELS[result.score]}</span>
        <span>Offline crack: {result.crackTime}</span>
      </div>
      {result.warning && <div className="text-xs text-amber-300">{result.warning}</div>}
    </div>
  );
}
