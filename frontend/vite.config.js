import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Security: bind strictly to 127.0.0.1 so the dev server is never exposed on the LAN.
export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8000",
        changeOrigin: false,
      },
      "/ws": {
        target: "ws://127.0.0.1:8000",
        ws: true,
      },
    },
  },
});
