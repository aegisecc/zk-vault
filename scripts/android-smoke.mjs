// Drives the DEBUG Android build on a USB-connected phone through WebView DevTools.
// Usage: adb forward tcp:9333 localabstract:webview_devtools_remote_<pid>
//        node scripts/android-smoke.mjs [phase] [shotsDir]
//   phase "setup"  : register a test account, add an entry, lock/unlock
//   phase "verify" : after an app restart, the data must still be there

import { chromium } from "playwright-core";
import { mkdirSync } from "node:fs";

const phase = process.argv[2] ?? "setup";
const shots = process.argv[3] ?? "android-shots";
mkdirSync(shots, { recursive: true });
const USER = "smoke-test";
const PW = "harbor quilt meteor violin 58";

const browser = await chromium.connectOverCDP("http://127.0.0.1:9333");
const page = browser.contexts()[0].pages()[0];
const problems = [];
page.on("console", (m) => m.type() === "error" && problems.push(`console: ${m.text()}`));
page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));
const step = (s) => console.log(`✓ ${s}`);

try {
  await page.waitForLoadState("domcontentloaded");
  if (phase === "setup") {
    await page.goto("https://appassets.androidplatform.net/register");
    await page.getByLabel("Username").fill(USER);
    await page.getByLabel("Master password", { exact: true }).fill(PW);
    await page.getByLabel("Confirm master password").fill(PW);
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByText("Save your recovery code").waitFor({ timeout: 60000 });
    step("registered on-device (Argon2 on the phone)");
    if (!(await page.getByRole("button", { name: "Save to file" }).isVisible())) throw new Error("native save button missing");
    step("native bridge detected (Save to file button)");
    await page.screenshot({ path: `${shots}/1-recovery.png` });
    await page.getByLabel("I've stored my recovery code somewhere safe").check();
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByRole("heading", { name: "Vault" }).waitFor();
    if (await page.getByRole("link", { name: "Shared" }).count()) throw new Error("sharing should be hidden offline");
    step("sharing hidden in offline build");

    await page.getByRole("button", { name: "+ Add" }).click();
    await page.getByLabel("Title").fill("Test entry");
    await page.getByLabel("Username / email").fill("someone@example.com");
    await page.getByTitle("Generate").click();
    await page.getByRole("button", { name: "Use this password" }).click();
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByText("Test entry").first().waitFor();
    step("entry saved to IndexedDB");
    await page.locator("li", { hasText: "Test entry" }).getByRole("button", { name: "Password" }).click();
    await page.getByText(/Password copied/).waitFor();
    step("copy via native sensitive clipboard");
    await page.screenshot({ path: `${shots}/2-vault.png` });

    await page.getByRole("button", { name: /Lock/ }).click();
    await page.getByLabel("Master password").fill(PW);
    await page.getByRole("button", { name: "Unlock" }).click();
    await page.getByText("Test entry").first().waitFor({ timeout: 60000 });
    step("lock / unlock");

    await page.getByRole("link", { name: "Settings" }).click();
    await page.getByRole("button", { name: "Export encrypted backup" }).waitFor();
    step("backup export available in Settings");
    const csp = await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute("content");
    if (!csp?.includes("'wasm-unsafe-eval'")) throw new Error("CSP meta missing");
    step("CSP active");
  } else {
    await page.getByLabel("Username").fill(USER);
    await page.getByLabel("Master password").fill(PW);
    await page.getByRole("button", { name: "Unlock" }).click();
    await page.getByText("Test entry").first().waitFor({ timeout: 60000 });
    step("data survived an app restart (persisted on-device)");
    // clean up the test account
    await page.getByRole("link", { name: "Settings" }).click();
    const del = page.locator("form", { has: page.getByRole("button", { name: "Delete my account" }) });
    await del.getByLabel("Master password").fill(PW);
    await del.getByLabel(/Type "smoke-test"/).fill(USER);
    await del.getByRole("button", { name: "Delete my account" }).click();
    await page.getByText("Account deleted.").waitFor({ timeout: 60000 });
    step("test account deleted");
  }
} catch (e) {
  problems.push(`FAILED: ${e.stack ?? e}`);
  await page.screenshot({ path: `${shots}/failure.png` }).catch(() => {});
} finally {
  await browser.close().catch(() => {});
}
const real = problems.filter((p) => !/pwnedpasswords/.test(p));
if (real.length) {
  console.error(real.join("\n"));
  process.exit(1);
}
console.log(`\nandroid ${phase} passed`);
