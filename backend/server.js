import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import express from "express";
import { createServer as createViteServer } from "vite";
import apiRouter from "./routes/index.js";
import { closeAllSseClients } from "./services/sse.js";
import { wipeSession } from "./store/sessionStore.js";

dotenv.config();

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

async function startServer() {
  const app = express();
  app.set("trust proxy", 1);
  app.use(express.json({ limit: "5mb" }));

  // Mount all REST and SSE backend routes under /api
  app.use("/api", apiRouter);

  const isProd = process.env.NODE_ENV === "production";
  if (!isProd) {
    const vite = await createViteServer({
      configFile: path.resolve(ROOT_DIR, "vite.config.js"),
      server: {
        middlewareMode: true,
        hmr: false,
        ws: false
      },
      appType: "spa"
    });
    // Serve a clean no-WebSocket client shim so Vite never opens a failing
    // ws:// connection behind HTTPS proxies when HMR is disabled.
    app.get("/@vite/client", (_req, res) => {
      res.type("application/javascript").send(
        [
          "const sheets = new Map();",
          "export function updateStyle(id, content) {",
          "  let style = sheets.get(id);",
          "  if (!style) {",
          "    style = document.createElement('style');",
          "    style.setAttribute('type', 'text/css');",
          "    style.setAttribute('data-vite-dev-id', id);",
          "    document.head.appendChild(style);",
          "    sheets.set(id, style);",
          "  }",
          "  style.textContent = content;",
          "}",
          "export function removeStyle(id) {",
          "  const style = sheets.get(id);",
          "  if (style) {",
          "    style.remove();",
          "    sheets.delete(id);",
          "  }",
          "}",
          "export function injectQuery(url) { return url; }",
          "export function createHotContext() {",
          "  return {",
          "    data: {},",
          "    accept() {},",
          "    dispose() {},",
          "    prune() {},",
          "    invalidate() {},",
          "    decline() {},",
          "    on() {},",
          "    off() {},",
          "    send() {}",
          "  };",
          "}",
          "export class ErrorOverlay extends HTMLElement {}"
        ].join("\n")
      );
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(ROOT_DIR, "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      res.sendFile(path.resolve(distDir, "index.html"));
    });
  }

  const port = Number(process.env.PORT) || 3000;
  const server = app.listen(port, "0.0.0.0", () => {
    console.log(`NessusPulse server listening on http://localhost:${port} (in-memory session mode)`);
  });

  const shutdown = () => {
    wipeSession();
    closeAllSseClients();
    server.close(() => {
      process.exit(0);
    });
    setTimeout(() => process.exit(0), 2000).unref();
  };

  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

startServer().catch((err) => {
  console.error("Failed to start server:", err);
  process.exit(1);
});
