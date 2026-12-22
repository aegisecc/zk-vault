/// <reference types="vitest/config" />
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// The Android app has no HTTP server to send headers, so the CSP goes in a <meta> tag.
const APP_CSP = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self' https://api.pwnedpasswords.com",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join("; ");

const appCsp = (): Plugin => ({
  name: "zkv-app-csp",
  transformIndexHtml: (html) =>
    html.replace("<head>", `<head>\n    <meta http-equiv="Content-Security-Policy" content="${APP_CSP}" />`),
});

export default defineConfig(({ mode }) => ({
  plugins: [react(), tailwindcss(), ...(mode === "app" ? [appCsp()] : [])],
  server: {
    port: 5173,
    proxy: { "/api": "http://127.0.0.1:8787" },
  },
  build: {
    sourcemap: false,
    assetsInlineLimit: 0, // keep everything as files so the strict CSP applies
    chunkSizeWarningLimit: 1500, // zxcvbn dictionaries, lazy-loaded
    outDir: mode === "app" ? "android/app/src/main/assets/www" : "dist",
    emptyOutDir: true,
  },
  test: {
    environment: "node",
    include: ["tests/**/*.test.{ts,js}"],
    testTimeout: 120_000,
    hookTimeout: 60_000,
  },
}));
