import express, { type Express } from "express";
import fs from "fs";
import { type Server } from "http";
import { nanoid } from "nanoid";
import path from "path";
import { createServer as createViteServer } from "vite";
import viteConfig from "../../vite.config";

export async function setupVite(app: Express, server: Server) {
  const resolvedViteConfig = viteConfig;
  const serverOptions = {
    middlewareMode: true,
    hmr: { server },
    allowedHosts: true as const,
  };

  const vite = await createViteServer({
    ...resolvedViteConfig,
    configFile: false,
    server: serverOptions,
    appType: "custom",
  });

  app.use(vite.middlewares);
  app.use("*", async (req, res, next) => {
    const url = req.originalUrl ?? "/";
    const requestPath = url.split("?")[0] ?? "/";

    if (
      requestPath.startsWith("/assets/") ||
      requestPath.startsWith("/api/") ||
      path.extname(requestPath)
    ) {
      res.sendStatus(404);
      return;
    }

    try {
      const clientTemplate = path.resolve(
        import.meta.dirname,
        "../..",
        "client",
        "index.html"
      );

      // always reload the index.html file from disk incase it changes
      let template = await fs.promises.readFile(clientTemplate, "utf-8");
      template = template.replace(
        `src="/src/main.tsx"`,
        `src="/src/main.tsx?v=${nanoid()}"`
      );
      const page = await vite.transformIndexHtml(url, template);
      res.status(200).set({ "Content-Type": "text/html" }).end(page);
    } catch (e) {
      vite.ssrFixStacktrace(e as Error);
      next(e);
    }
  });
}

export function serveStatic(app: Express) {
  const distPath =
    process.env["NODE_ENV"] === "development"
      ? path.resolve(import.meta.dirname, "../..", "dist", "public")
      : path.resolve(import.meta.dirname, "public");
  if (!fs.existsSync(distPath)) {
    console.error(
      `Could not find the build directory: ${distPath}, make sure to build the client first`
    );
  }

  app.use(
    "/assets",
    express.static(path.resolve(distPath, "assets"), {
      fallthrough: false,
      setHeaders: (res, filePath) => {
        if (filePath.endsWith(".js")) {
          res.setHeader("Content-Type", "text/javascript; charset=UTF-8");
        }
      },
    }),
  );
  app.use(express.static(distPath));

  // Only page routes fall through to the SPA entry point.
  app.use("*", (req, res) => {
    const requestPath = req.originalUrl.split("?")[0] ?? "/";
    if (
      requestPath.startsWith("/assets/") ||
      requestPath.startsWith("/api/") ||
      path.extname(requestPath)
    ) {
      res.sendStatus(404);
      return;
    }
    res.sendFile(path.resolve(distPath, "index.html"));
  });
}
