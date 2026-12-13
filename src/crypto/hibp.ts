// Have I Been Pwned "range" API with k-anonymity: only the first 5 hex chars of the
// SHA-1 hash leave the device, and Add-Padding hides the true response size.

import { toHex, utf8 } from "./encoding";

const ENDPOINT = "https://api.pwnedpasswords.com/range/";

export async function sha1Hex(s: string): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-1", utf8(s)))).toUpperCase();
}

/** Returns how many times the password appears in known breaches (0 = not found). */
export async function pwnedCount(password: string, fetchImpl: typeof fetch = fetch): Promise<number> {
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  const res = await fetchImpl(ENDPOINT + prefix, {
    headers: { "Add-Padding": "true" },
    credentials: "omit",
    referrerPolicy: "no-referrer",
    cache: "no-store",
  });
  if (!res.ok) throw new Error(`breach check failed (HTTP ${res.status})`);
  const body = await res.text();
  for (const line of body.split("\n")) {
    const [sfx, count] = line.trim().split(":");
    if (sfx === suffix) return Number.parseInt(count, 10) || 0; // padding rows have count 0
  }
  return 0;
}
