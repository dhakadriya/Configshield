import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// `npm run build` writes straight into the Python package so `pip install` ships the dashboard.
// Set VITE_BACKEND_URL in .env.local to point at a non-default backend port or remote host.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const backendUrl = env.VITE_BACKEND_URL || "http://127.0.0.1:8080";

  return {
    plugins: [react(), tailwindcss()],
    build: {
      outDir: "../configshield/dashboard/static",
      emptyOutDir: true,
      chunkSizeWarningLimit: 1200,
    },
    server: {
      // Proxy all /api requests to the Python backend.
      // Override VITE_BACKEND_URL in .env.local if your backend runs on a different port.
      proxy: {
        "/api": {
          target: backendUrl,
          changeOrigin: true,
        },
      },
    },
  };
});
