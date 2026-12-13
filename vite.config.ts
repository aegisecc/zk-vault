/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: { "/api": "http://127.0.0.1:8787" },
  },
  build: {
    sourcemap: false,
    assetsInlineLimit: 0, // keep everything as files so the strict CSP applies
  },
  test: {
    environment: "node",
    include: ["tests/**/*.test.{ts,js}"],
    testTimeout: 120_000,
    hookTimeout: 60_000,
  },
});
