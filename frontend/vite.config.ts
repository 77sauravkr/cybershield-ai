import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

const api = process.env.VITE_API_PROXY ?? "http://localhost:8000";
const proxy = { "^/api/": { target: api }, "^/ws/": { target: api, ws: true } };

/** Adds `integrity` to the scripts and styles named in index.html, so that a file changed on the way is refused.
 * It reads the finished files: Vite still edits the scripts after index.html has been made. */
const integrity = (): Plugin => ({
  name: "integrity",
  apply: "build",
  enforce: "post",
  writeBundle({ dir = "dist" }) {
    const html = readFileSync(`${dir}/index.html`, "utf8");
    writeFileSync(`${dir}/index.html`, html.replace(/(?:src|href)="\/(assets\/[^"]+\.(?:js|css))"/g, (link, file: string) =>
      `${link} integrity="sha384-${createHash("sha384").update(readFileSync(`${dir}/${file}`)).digest("base64")}"`));
  },
});

/** The policy of the real web server, so that the preview and the browser tests find what it would block. */
const csp = /set \$csp "([^"]+)"/.exec(readFileSync(new URL("./nginx.conf.template", import.meta.url), "utf8"))?.[1] ?? "";

export default defineConfig({
  plugins: [react(), tailwindcss(), integrity()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  server: { port: 5173, strictPort: true, proxy },
  preview: { port: 5173, strictPort: true, proxy, headers: { "Content-Security-Policy": csp } },
  build: { target: "es2022", sourcemap: false, chunkSizeWarningLimit: 700 },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["tests/unit/setup.ts"],
    include: ["tests/unit/**/*.test.{ts,tsx}"],
    coverage: { provider: "v8", include: ["src/components/**", "src/hooks/**", "src/services/**", "src/stores/**"], reporter: ["text", "lcov"], thresholds: { lines: 80, statements: 80, functions: 80, branches: 80 } },
  },
});
