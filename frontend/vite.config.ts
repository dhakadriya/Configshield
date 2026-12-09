import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// `npm run build` writes straight into the Python package, so `pip install` ships the dashboard.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "../configshield/dashboard/static", emptyOutDir: true, chunkSizeWarningLimit: 1200 },
  server: { proxy: { "/api": "http://127.0.0.1:8080" } },
});
