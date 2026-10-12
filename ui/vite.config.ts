import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Built files are embedded in the `sentinel` binary and served from its root.
// In dev, API calls go to a running `sentinel` (e.g. `sentinel demo`).
export default defineConfig({
  base: "/",
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": { target: "http://127.0.0.1:7878", changeOrigin: true },
      "/auth": { target: "http://127.0.0.1:7878", changeOrigin: true },
    },
  },
});
