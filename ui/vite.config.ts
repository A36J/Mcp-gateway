import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// In dev, the gateway and the dev IdP are proxied so the page is same-origin.
const gateway = process.env.MCPGW_URL ?? "http://localhost:8080";
const idp = process.env.MCPGW_DEV_IDP_ORIGIN ?? "http://localhost:9000";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      "/api": gateway,
      "/v0.1": gateway,
      "/dev-idp": { target: idp, rewrite: (p) => p.replace(/^\/dev-idp/, "/idp") },
    },
  },
});
