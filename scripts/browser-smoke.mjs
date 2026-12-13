// Browser smoke test against a running production server (strict CSP active).
// Usage: node scripts/browser-smoke.mjs [baseUrl] [screenshotDir]
// Uses the locally installed Edge/Chrome via playwright-core (no browser download).

import { chromium } from "playwright-core";
import { mkdirSync } from "node:fs";

const base = process.argv[2] ?? "http://127.0.0.1:8787";
const shots = process.argv[3] ?? "smoke-shots";
mkdirSync(shots, { recursive: true });
const run = Date.now().toString(36);
const ALICE = `alice-${run}`;
const BOB = `bob-${run}`;
const PW_A = "violet tractor ocean pebble 42";
const PW_B = "marble kitten glacier sunrise 17";

const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? "msedge", headless: true });
const problems = [];

async function newPage(name) {
  const ctx = await browser.newContext({ permissions: ["clipboard-read", "clipboard-write"], baseURL: base, viewport: { width: 1200, height: 850 } });
  const page = await ctx.newPage();
  page.on("console", (m) => {
    if (m.type() === "error") problems.push(`[${name}] console: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`[${name}] pageerror: ${e.message}`));
  return page;
}

async function registerUser(page, user, pw) {
  await page.goto("/register");
  await page.getByLabel("Username").fill(user);
  await page.getByLabel("Master password", { exact: true }).fill(pw);
  await page.getByLabel("Confirm master password").fill(pw);
  await page.getByRole("button", { name: "Create account" }).click();
  await page.getByText("Save your recovery code").waitFor({ timeout: 30000 });
  const code = (await page.locator(".select-all").innerText()).trim();
  if (!/^([0-9A-Z]{4}-){7}[0-9A-Z]{4}$/.test(code)) throw new Error(`bad recovery code shown: ${code}`);
  await page.getByLabel("I've stored my recovery code somewhere safe").check();
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("heading", { name: "Vault" }).waitFor();
  return code;
}

const step = (s) => console.log(`✓ ${s}`);

try {
  const a = await newPage("alice");
  await registerUser(a, ALICE, PW_A);
  step("alice registered (Argon2 in browser, CSP allows wasm)");
  await a.screenshot({ path: `${shots}/1-empty-vault.png` });

  // weak master password is rejected
  const w = await newPage("weak");
  await w.goto("/register");
  await w.getByLabel("Username").fill(`weak-${run}`);
  await w.getByLabel("Master password", { exact: true }).fill("password1234");
  await w.getByLabel("Confirm master password").fill("password1234");
  await w.getByRole("button", { name: "Create account" }).click();
  await w.getByRole("alert").waitFor();
  step(`weak master password rejected: "${(await w.getByRole("alert").innerText()).slice(0, 70)}"`);

  // add entry with generated password
  await a.getByRole("button", { name: "+ Add" }).click();
  await a.getByLabel("Title").fill("GitHub");
  await a.getByLabel("Website").fill("github.com");
  await a.getByLabel("Username / email").fill("alice@example.com");
  await a.getByTitle("Generate").click();
  await a.getByRole("button", { name: "Use this password" }).click();
  await a.getByLabel("Tags").fill("work, dev");
  await a.getByRole("button", { name: "Save" }).click();
  await a.getByText("GitHub").first().waitFor();
  step("entry added with generated password");

  // add a known-breached password
  await a.getByRole("button", { name: "+ Add" }).click();
  await a.getByLabel("Title").fill("Old forum");
  await a.getByLabel("Password", { exact: true }).fill("password123");
  await a.getByRole("button", { name: "Save" }).click();
  await a.getByText(/breached ×/).waitFor({ timeout: 20000 });
  step("breached password flagged via HIBP k-anonymity");

  // copy password
  await a.locator("li", { hasText: "GitHub" }).getByRole("button", { name: "Password" }).click();
  await a.getByText(/Password copied/).waitFor();
  step("copy-to-clipboard with auto-clear toast");
  await a.screenshot({ path: `${shots}/2-vault.png` });

  // lock + unlock
  await a.getByRole("button", { name: /Lock/ }).click();
  await a.getByText("Unlock your vault").waitFor();
  await a.getByLabel("Master password").fill(PW_A);
  await a.getByRole("button", { name: "Unlock" }).click();
  await a.getByText("GitHub").first().waitFor();
  step("lock wipes session; unlock decrypts vault again");

  // bob registers; alice shares
  const b = await newPage("bob");
  await registerUser(b, BOB, PW_B);
  await a.locator("li", { hasText: "GitHub" }).getByRole("button", { name: "Share" }).click();
  await a.getByLabel("Share with user").fill(BOB);
  await a.getByRole("button", { name: "Look up" }).click();
  await a.getByText("first time").waitFor();
  await a.getByLabel(/I've compared this fingerprint/).check();
  await a.screenshot({ path: `${shots}/3-share.png` });
  await a.getByRole("button", { name: `Share with ${BOB}` }).click();
  await a.getByText(`Shared with ${BOB}`).first().waitFor();
  await a.keyboard.press("Escape");
  step("alice shared GitHub with bob (fingerprint shown)");

  await b.getByRole("link", { name: "Shared" }).click();
  await b.getByText(`from ${ALICE}`).waitFor();
  await b.getByText("GitHub").first().waitFor();
  await b.screenshot({ path: `${shots}/4-bob-inbox.png` });
  step("bob decrypted the shared entry");

  // settings page renders fingerprint
  await a.getByRole("link", { name: "Settings" }).click();
  await a.getByText("Your sharing identity").waitFor();
  await a.screenshot({ path: `${shots}/5-settings.png`, fullPage: true });
  step("settings page renders");

  // response headers
  const res = await a.request.get("/");
  const csp = res.headers()["content-security-policy"];
  if (!csp?.includes("script-src 'self' 'wasm-unsafe-eval'")) throw new Error("CSP missing");
  step("strict CSP header present on app");

  // javascript: URL is never rendered as a link
  await a.getByRole("link", { name: "Vault" }).click();
  await a.getByRole("button", { name: "+ Add" }).click();
  await a.getByLabel("Title").fill("Evil link");
  await a.getByLabel("Website").fill("javascript:alert(1)");
  await a.getByRole("button", { name: "Save" }).click();
  await a.getByText("Evil link").waitFor();
  const evilLinks = await a.locator("li", { hasText: "Evil link" }).getByRole("link").count();
  if (evilLinks !== 0) throw new Error("javascript: URL rendered as link");
  step("javascript: URLs are not rendered as links");
} catch (e) {
  problems.push(`FAILED: ${e.stack ?? e}`);
  for (const [i, p] of browser.contexts().flatMap((c) => c.pages()).entries()) {
    await p.screenshot({ path: `${shots}/failure-${i}.png` }).catch(() => {});
    const alerts = await p.getByRole("alert").allInnerTexts().catch(() => []);
    if (alerts.length) problems.push(`page ${i} alerts: ${alerts.join(" | ")}`);
  }
} finally {
  await browser.close();
}

// HIBP isn't reachable from every network; that's tolerated by the app, so don't fail on it.
const real = problems.filter((p) => !/pwnedpasswords/.test(p));
if (real.length) {
  console.error("\nProblems:\n" + real.join("\n"));
  process.exit(1);
}
console.log("\nBrowser smoke test passed.");
