/**
 * Security regression test for CORS configuration vulnerability
 * Verifies that CORS headers are properly restricted and not using wildcard in production
 */
import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { startDashboard } from "../dist/server/dashboard.js";

describe("CORS Security", () => {
  let server: http.Server;
  let port: number;

  before(async () => {
    // Use a random port for testing
    port = 0;
    server = startDashboard(port);
    // Wait for server to start and get assigned port
    await new Promise<void>((resolve) => {
      server.on("listening", () => {
        const address = server.address();
        if (address && typeof address === "object") {
          port = address.port;
        }
        resolve();
      });
    });
  });

  after(() => {
    server.close();
  });

  async function makeRequest(
    path: string,
    origin?: string
  ): Promise<{ status: number; headers: http.IncomingHttpHeaders; body: unknown }> {
    return new Promise((resolve, reject) => {
      const options: http.RequestOptions = {
        hostname: "localhost",
        port,
        path,
        method: "GET",
        headers: origin ? { Origin: origin } : {},
      };

      const req = http.request(options, (res) => {
        let data = "";
        res.on("data", (chunk) => {
          data += chunk;
        });
        res.on("end", () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: data ? JSON.parse(data) : null,
          });
        });
      });

      req.on("error", reject);
      req.end();
    });
  }

  describe("should reject requests from unauthorized origins in production mode", () => {
    it("should not include CORS header for malicious origin", async () => {
      // Simulate production mode by setting CORS_ORIGINS
      const originalCorsOrigins = process.env.CORS_ORIGINS;
      process.env.CORS_ORIGINS = "http://localhost:3000";

      try {
        const response = await makeRequest("/api/workflows", "https://malicious-site.com");
        // Should not have Access-Control-Allow-Origin header for unauthorized origin
        assert.strictEqual(
          response.headers["access-control-allow-origin"],
          undefined,
          "CORS header should not be set for unauthorized origin"
        );
      } finally {
        // Restore original value
        if (originalCorsOrigins) {
          process.env.CORS_ORIGINS = originalCorsOrigins;
        } else {
          delete process.env.CORS_ORIGINS;
        }
      }
    });

    it("should include CORS header for configured allowed origin", async () => {
      const originalCorsOrigins = process.env.CORS_ORIGINS;
      process.env.CORS_ORIGINS = "http://localhost:3000,http://localhost:5173";

      try {
        const response = await makeRequest("/api/workflows", "http://localhost:3000");
        assert.strictEqual(
          response.headers["access-control-allow-origin"],
          "http://localhost:3000",
          "CORS header should be set for authorized origin"
        );
      } finally {
        if (originalCorsOrigins) {
          process.env.CORS_ORIGINS = originalCorsOrigins;
        } else {
          delete process.env.CORS_ORIGINS;
        }
      }
    });
  });

  describe("development mode with localhost allowance", () => {
    it("should allow localhost origins by default in development", async () => {
      // Ensure CORS_ORIGINS is not set (development mode)
      const originalCorsOrigins = process.env.CORS_ORIGINS;
      delete process.env.CORS_ORIGINS;

      try {
        const response = await makeRequest("/api/workflows", "http://localhost:3000");
        assert.strictEqual(
          response.headers["access-control-allow-origin"],
          "http://localhost:3000",
          "localhost origins should be allowed by default in development"
        );
      } finally {
        if (originalCorsOrigins) {
          process.env.CORS_ORIGINS = originalCorsOrigins;
        }
      }
    });

    it("should not expose wildcard * header in production", async () => {
      // If CORS_ORIGINS is explicitly set to empty or specific origins,
      // wildcard should never be returned
      const originalCorsOrigins = process.env.CORS_ORIGINS;
      process.env.CORS_ORIGINS = "http://localhost:3000";

      try {
        const response = await makeRequest("/api/workflows", "http://localhost:3000");
        assert.notStrictEqual(
          response.headers["access-control-allow-origin"],
          "*",
          "Wildcard CORS header should never be returned in production"
        );
      } finally {
        if (originalCorsOrigins) {
          process.env.CORS_ORIGINS = originalCorsOrigins;
        } else {
          delete process.env.CORS_ORIGINS;
        }
      }
    });
  });

  describe("API endpoint security", () => {
    it("should reject cross-origin requests to /api/runs without proper origin", async () => {
      const originalCorsOrigins = process.env.CORS_ORIGINS;
      process.env.CORS_ORIGINS = "http://localhost:3000";

      try {
        const response = await makeRequest("/api/runs", "https://attacker.com");
        assert.strictEqual(
          response.headers["access-control-allow-origin"],
          undefined,
          "API should not allow cross-origin access from unauthorized origins"
        );
      } finally {
        if (originalCorsOrigins) {
          process.env.CORS_ORIGINS = originalCorsOrigins;
        } else {
          delete process.env.CORS_ORIGINS;
        }
      }
    });
  });
});
