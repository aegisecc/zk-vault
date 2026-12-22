// Differences between the web build (talks to server/) and the standalone Android
// build (on-device storage, native helpers via a WebMessage bridge).

import { createLocalServer, indexedDbStore } from "./core/localServer";

/** Set by `vite build --mode app` (see .env.app). */
export const LOCAL_ONLY = import.meta.env.VITE_LOCAL_ONLY === "1";

let local: ReturnType<typeof createLocalServer> | null = null;
export function localServer() {
  local ??= createLocalServer(indexedDbStore());
  return local;
}

/** fetch implementation for the Api client. */
export const apiFetch: typeof fetch = LOCAL_ONLY ? (...a) => localServer().fetch(...a) : (...a) => fetch(...a);

// ----- native bridge (Android WebViewCompat.addWebMessageListener) -----

interface NativeBridge {
  postMessage(msg: string): void;
}
const native = (): NativeBridge | undefined => (globalThis as { zkNative?: NativeBridge }).zkNative;
export const isNativeApp = () => !!native();

/** Copy text; on Android it's flagged sensitive so it isn't shown in clipboard previews. */
export async function writeClipboard(text: string): Promise<void> {
  const n = native();
  if (n) return n.postMessage(JSON.stringify({ type: "copy", text, sensitive: true }));
  await navigator.clipboard.writeText(text);
}

export async function clearClipboard(expected: string): Promise<void> {
  const n = native();
  if (n) return n.postMessage(JSON.stringify({ type: "clearClipboard" }));
  const current = await navigator.clipboard.readText().catch(() => expected);
  if (current === expected) await navigator.clipboard.writeText("");
}

/** Save a file: Android shows the system "save to…" picker; browsers download. */
export function saveFile(name: string, content: string, mime = "text/plain") {
  const n = native();
  if (n) return n.postMessage(JSON.stringify({ type: "saveFile", name, content, mime }));
  const url = URL.createObjectURL(new Blob([content], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
