import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getDb } from "../db.js";
import { resolveBundledWorkflowsDir } from "../installer/paths.js";
import YAML from "yaml";

import type { RunInfo, StepInfo } from "../installer/status.js";
import { getRunEvents } from "../installer/events.js";
import { getMedicStatus, getRecentMedicChecks } from "../medic/medic.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

interface WorkflowDef {
  id: string;
  name: string;
  steps: Array<{ id: string; agent: string }>;
}

function loadWorkflows(): WorkflowDef[] {
  const dir = resolveBundledWorkflowsDir();
  const results: WorkflowDef[] = [];
  try {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const ymlPath = path.join(dir, entry.name, "workflow.yml");
      if (!fs.existsSync(ymlPath)) continue;
      const parsed = YAML.parse(fs.readFileSync(ymlPath, "utf-8"));
      results.push({
        id: parsed.id ?? entry.name,
        name: parsed.name ?? entry.name,
        steps: (parsed.steps ?? []).map((s: any) => ({ id: s.id, agent: s.agent })),
      });
    }
  } catch { /* empty */ }
  return results;
}

function getRuns(workflowId?: string): Array<RunInfo & { steps: StepInfo[] }> {
  const db = getDb();
  const runs = workflowId
    ? db.prepare("SELECT * FROM runs WHERE workflow_id = ? ORDER BY created_at DESC").all(workflowId) as RunInfo[]
    : db.prepare("SELECT * FROM runs ORDER BY created_at DESC").all() as RunInfo[];
  return runs.map((r) => {
    const steps = db.prepare("SELECT * FROM steps WHERE run_id = ? ORDER BY step_index ASC").all(r.id) as StepInfo[];
    return { ...r, steps };
  });
}

function getRunById(id: string): (RunInfo & { steps: StepInfo[] }) | null {
  const db = getDb();
  const run = db.prepare("SELECT * FROM runs WHERE id = ?").get(id) as RunInfo | undefined;
  if (!run) return null;
  const steps = db.prepare("SELECT * FROM steps WHERE run_id = ? ORDER BY step_index ASC").all(run.id) as StepInfo[];
  return { ...run, steps };
}

/**
 * Parses the CORS_ORIGINS environment variable into an array of allowed origins.
 * Supports comma-separated list of origins.
 * Returns an empty array if CORS_ORIGINS is not set or is empty.
 */
function getAllowedOrigins(): string[] {
  const corsOrigins = process.env.CORS_ORIGINS;
  if (!corsOrigins || corsOrigins.trim() === "") {
    return [];
  }
  return corsOrigins
    .split(",")
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0);
}

/**
 * Checks if a request origin is allowed based on CORS_ORIGINS configuration.
 * @param origin - The origin header from the request
 * @returns true if the origin is allowed, false otherwise
 */
function isOriginAllowed(origin: string | null | undefined): boolean {
  if (!origin) {
    return false;
  }

  const allowedOrigins = getAllowedOrigins();
  if (allowedOrigins.length === 0) {
    // If no CORS_ORIGINS is configured, allow all origins (development mode)
    return true;
  }

  // Check if the origin is in the allowed list
  return allowedOrigins.includes(origin);
}

function json(res: http.ServerResponse, data: unknown, status = 200) {
  // Get the Origin header from the request
  const origin = res.req?.headers.origin;
  
  // Prepare base headers
  const headers: http.OutgoingHttpHeaders = {
    "Content-Type": "application/json",
  };

  // Handle preflight OPTIONS requests
  if (res.req?.method === "OPTIONS") {
    // Get preflight headers
    const requestMethod = res.req.headers["access-control-request-method"];
    const requestHeaders = res.req.headers["access-control-request-headers"];
    
    // Check if the origin is allowed for preflight
    if (isOriginAllowed(origin)) {
      headers["Access-Control-Allow-Origin"] = origin;
      headers["Vary"] = "Origin";
      headers["Access-Control-Allow-Methods"] = "GET,HEAD,PUT,PATCH,POST,DELETE";
      headers["Access-Control-Allow-Headers"] = requestHeaders || "*";
      headers["Access-Control-Max-Age"] = "86400";
      headers["Access-Control-Allow-Credentials"] = "true";
      
      // For preflight, return 204 No Content
      res.writeHead(204, headers);
      res.end();
      return;
    } else {
      // For unauthorized preflight, return 403 Forbidden
      res.writeHead(403, headers);
      res.end(JSON.stringify({ error: "CORS preflight failed" }));
      return;
    }
  }

  // Add CORS headers only if the origin is allowed (for non-OPTIONS requests)
  if (isOriginAllowed(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Vary"] = "Origin";
  }

  res.writeHead(status, headers);
  res.end(JSON.stringify(data));
}

function serveHTML(res: http.ServerResponse) {
  const htmlPath = path.join(__dirname, "index.html");
  // In dist, index.html won't exist—serve from src
  const srcHtmlPath = path.resolve(__dirname, "..", "..", "src", "server", "index.html");
  const filePath = fs.existsSync(htmlPath) ? htmlPath : srcHtmlPath;
  res.writeHead(200, { "Content-Type": "text/html" });
  res.end(fs.readFileSync(filePath, "utf-8"));
}

export function startDashboard(port = 3333): http.Server {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", `http://localhost:${port}`);
    const p = url.pathname;

    if (p === "/api/workflows") {
      return json(res, loadWorkflows());
    }

    const eventsMatch = p.match(/^\/api\/runs\/([^/]+)\/events$/);
    if (eventsMatch) {
      return json(res, getRunEvents(eventsMatch[1]));
    }

    const storiesMatch = p.match(/^\/api\/runs\/([^/]+)\/stories$/);
    if (storiesMatch) {
      const db = getDb();
      const stories = db.prepare(
        "SELECT * FROM stories WHERE run_id = ? ORDER BY story_index ASC"
      ).all(storiesMatch[1]);
      return json(res, stories);
    }

    const runMatch = p.match(/^\/api\/runs\/(.+)$/);
    if (runMatch) {
      const run = getRunById(runMatch[1]);
      return run ? json(res, run) : json(res, { error: "not found" }, 404);
    }

    if (p === "/api/runs") {
      const wf = url.searchParams.get("workflow") ?? undefined;
      return json(res, getRuns(wf));
    }

    // Medic API
    if (p === "/api/medic/status") {
      return json(res, getMedicStatus());
    }

    if (p === "/api/medic/checks") {
      const limit = parseInt(url.searchParams.get("limit") ?? "20", 10);
      return json(res, getRecentMedicChecks(limit));
    }

    // Serve fonts
    if (p.startsWith("/fonts/")) {
      const fontName = path.basename(p);
      const fontPath = path.resolve(__dirname, "..", "..", "assets", "fonts", fontName);
      const srcFontPath = path.resolve(__dirname, "..", "..", "src", "..", "assets", "fonts", fontName);
      const resolvedFont = fs.existsSync(fontPath) ? fontPath : srcFontPath;
      if (fs.existsSync(resolvedFont)) {
        // Get the Origin header from the request
        const origin = res.req?.headers.origin;
        
        // Prepare base headers
        const headers: http.OutgoingHttpHeaders = {
          "Content-Type": "font/woff2", 
          "Cache-Control": "public, max-age=31536000"
        };

        // Add CORS headers only if the origin is allowed
        if (isOriginAllowed(origin)) {
          headers["Access-Control-Allow-Origin"] = origin;
          headers["Vary"] = "Origin";
        }

        res.writeHead(200, headers);
        return res.end(fs.readFileSync(resolvedFont));
      }
    }

    // Serve logo
    if (p === "/logo.jpeg") {
      const logoPath = path.resolve(__dirname, "..", "..", "assets", "logo.jpeg");
      const srcLogoPath = path.resolve(__dirname, "..", "..", "src", "..", "assets", "logo.jpeg");
      const resolvedLogo = fs.existsSync(logoPath) ? logoPath : srcLogoPath;
      if (fs.existsSync(resolvedLogo)) {
        // Get the Origin header from the request
        const origin = res.req?.headers.origin;
        
        // Prepare base headers
        const headers: http.OutgoingHttpHeaders = {
          "Content-Type": "image/jpeg", 
          "Cache-Control": "public, max-age=86400"
        };

        // Add CORS headers only if the origin is allowed
        if (isOriginAllowed(origin)) {
          headers["Access-Control-Allow-Origin"] = origin;
          headers["Vary"] = "Origin";
        }

        res.writeHead(200, headers);
        return res.end(fs.readFileSync(resolvedLogo));
      }
    }

    // Serve frontend
    serveHTML(res);
  });

  server.listen(port, () => {
    console.log(`Antfarm Dashboard: http://localhost:${port}`);
  });

  return server;
}
