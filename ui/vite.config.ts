import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import path from "node:path";

// Built files are embedded in the `sentinel` binary and served from its root.
// In dev, API calls go to a running `sentinel` (e.g. `sentinel demo`).
const sentinel = "http://127.0.0.1:7878";
// Sentinel refuses POSTs from other origins, and the dev page's origin is this
// server's, so requests are passed on as coming from Sentinel's own page.
const toSentinel = { target: sentinel, changeOrigin: true, headers: { origin: sentinel } };

export default defineConfig({
  base: "/",
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": path.resolve(import.meta.dirname, "src") } },
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": toSentinel,
      "/auth": toSentinel,
    },
  },
});
