/**
 * CORS header security tests for dashboard server
 * Verifies that CORS headers are properly restricted to authorized origins only.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { startDashboard } from "../dist/server/dashboard.js";
import os from "node:os";

let server: http.Server;
let serverPort = 0;

// Store original env
let originalEnv: string | undefined;

beforeEach(async () => {
  // Reset environment variable to ensure clean state
  originalEnv = process.env.CORS_ORIGINS;
  delete process.env.CORS_ORIGINS;
  
  // Start dashboard server on random port
  server = startDashboard(0);
  serverPort = (server.address() as { port: number }).port;
});

afterEach(() => {
  // Restore original environment variable
  if (originalEnv !== undefined) {
    process.env.CORS_ORIGINS = originalEnv;
  } else {
    delete process.env.CORS_ORIGINS;
  }
  
  server.close();
});

// Helper function to make HTTP requests
async function makeRequest(options: http.RequestOptions & { path: string; headers?: http.OutgoingHttpHeaders }) {
  return new Promise<{ statusCode: number; headers: http.IncomingHttpHeaders }>((resolve, reject) => {
    const req = http.request({
      ...options,
      port: serverPort,
      method: options.method || "GET",
    }, (res) => {
      resolve({ statusCode: res.statusCode!, headers: res.headers });
    });

    req.on("error", reject);
    req.end();
  });
}

describe("CORS header security", () => {
  // Test cases for unauthorized origins
  const unauthorizedOrigins = [
    "http://evil.com",
    "https://malicious-site.org",
    "http://localhost:3000", // Different port
    "http://127.0.0.1:3000", // IP address
    "http://example.com",
    "https://attacker.net",
  ];

  // Test cases for authorized origins
  const authorizedOrigins = [
    "http://localhost:3333", // Same host and port
    "http://127.0.0.1:3333", // Same host IP and port
    "http://[::1]:3333", // IPv6 localhost
  ];

  describe("unauthorized origins", () => {
    for (const origin of unauthorizedOrigins) {
      it(`should reject CORS headers for unauthorized origin: ${origin}`, async () => {
        // Set CORS_ORIGINS to a specific allowed origin
        process.env.CORS_ORIGINS = "http://allowed.com";
        
        // Add debugging
        console.log(`Testing unauthorized origin: ${origin}`);
        console.log(`CORS_ORIGINS env var: ${process.env.CORS_ORIGINS}`);
        
        const response = await makeRequest({
          path: "/api/workflows",
          headers: { Origin: origin },
          method: "GET",
        });

        // Unauthorized origins should NOT receive Access-Control-Allow-Origin header
        assert.strictEqual(response.headers["access-control-allow-origin"], undefined);
        assert.strictEqual(response.headers.vary, undefined);
      });
    }
  });

  describe("authorized origins", () => {
    for (const origin of authorizedOrigins) {
      it(`should allow CORS headers for authorized origin: ${origin}`, async () => {
        // Set CORS_ORIGINS to include this authorized origin
        const allowedOrigins = ["http://allowed.com", origin];
        process.env.CORS_ORIGINS = allowedOrigins.join(",");
        
        // Add debugging
        console.log(`Testing authorized origin: ${origin}`);
        console.log(`CORS_ORIGINS env var: ${process.env.CORS_ORIGINS}`);
        
        const response = await makeRequest({
          path: "/api/workflows",
          headers: { Origin: origin },
          method: "GET",
        });

        // Authorized origins should receive proper CORS headers
        assert.strictEqual(response.headers["access-control-allow-origin"], origin);
        assert.strictEqual(response.headers.vary, "Origin");
      });
    }
  });

  describe("development mode (no CORS_ORIGINS set)", () => {
    it("should allow all origins when CORS_ORIGINS is not set", async () => {
      originalEnv = process.env.CORS_ORIGINS;
      delete process.env.CORS_ORIGINS;

      // Add debugging
      console.log(`Testing development mode - CORS_ORIGINS not set`);
      console.log(`CORS_ORIGINS env var: ${process.env.CORS_ORIGINS}`);
      
      // Test with an unauthorized origin
      const response = await makeRequest({
        path: "/api/workflows",
        headers: { Origin: "http://evil.com" },
        method: "GET",
      });

      // Should allow all origins in development mode
      assert.strictEqual(response.headers["access-control-allow-origin"], "http://evil.com");
      assert.strictEqual(response.headers.vary, "Origin");

      process.env.CORS_ORIGINS = originalEnv;
    });

    it("should allow all origins when CORS_ORIGINS is empty", async () => {
      originalEnv = process.env.CORS_ORIGINS;
      process.env.CORS_ORIGINS = "";

      // Add debugging
      console.log(`Testing development mode - CORS_ORIGINS empty`);
      console.log(`CORS_ORIGINS env var: ${process.env.CORS_ORIGINS}`);
      
      // Test with an unauthorized origin
      const response = await makeRequest({
        path: "/api/workflows",
        headers: { Origin: "http://evil.com" },
        method: "GET",
      });

      // Should allow all origins when CORS_ORIGINS is empty
      assert.strictEqual(response.headers["access-control-allow-origin"], "http://evil.com");
      assert.strictEqual(response.headers.vary, "Origin");

      process.env.CORS_ORIGINS = originalEnv;
    });
  });

  describe("wildcard origin behavior", () => {
    it("should never return wildcard '*' in production mode", async () => {
      // Set CORS_ORIGINS to a specific allowed origin
      process.env.CORS_ORIGINS = "http://allowed.com";

      // Test with an authorized origin
      const response = await makeRequest({
        path: "/api/workflows",
        headers: { Origin: "http://allowed.com" },
        method: "GET",
      });

      // Should never return '*' - only specific origins
      assert.notStrictEqual(response.headers["access-control-allow-origin"], "*");
      assert.strictEqual(response.headers["access-control-allow-origin"], "http://allowed.com");
      assert.strictEqual(response.headers.vary, "Origin");
    });

    it("should never return wildcard '*' for unauthorized origins", async () => {
      // Set CORS_ORIGINS to a specific allowed origin
      process.env.CORS_ORIGINS = "http://allowed.com";

      // Test with an unauthorized origin
      const response = await makeRequest({
        path: "/api/workflows",
        headers: { Origin: "http://evil.com" },
        method: "GET",
      });

      // Should never return '*' for unauthorized origins
      assert.strictEqual(response.headers["access-control-allow-origin"], undefined);
      assert.strictEqual(response.headers.vary, undefined);
    });
  });

  describe("cross-origin requests to /api/runs", () => {
    it("should reject cross-origin requests from unauthorized origins", async () => {
      // Set CORS_ORIGINS to a specific allowed origin
      process.env.CORS_ORIGINS = "http://allowed.com";

      // Test with an unauthorized origin
      const response = await makeRequest({
        path: "/api/runs",
        headers: { Origin: "http://evil.com" },
        method: "GET",
      });

      // Should not receive CORS headers
      assert.strictEqual(response.headers["access-control-allow-origin"], undefined);
      assert.strictEqual(response.headers.vary, undefined);
    });

    it("should allow cross-origin requests from authorized origins", async () => {
      // Set CORS_ORIGINS to include this authorized origin
      const allowedOrigins = ["http://allowed.com", "http://evil.com"];
      process.env.CORS_ORIGINS = allowedOrigins.join(",");

      // Test with an authorized origin
      const response = await makeRequest({
        path: "/api/runs",
        headers: { Origin: "http://evil.com" },
        method: "GET",
      });

      // Should receive proper CORS headers
      assert.strictEqual(response.headers["access-control-allow-origin"], "http://evil.com");
      assert.strictEqual(response.headers.vary, "Origin");
    });
  });

  describe("OPTIONS preflight requests", () => {
    it("should handle preflight requests from authorized origins", async () => {
      // Set CORS_ORIGINS to include this authorized origin
      const allowedOrigins = ["http://allowed.com", "http://evil.com"];
      process.env.CORS_ORIGINS = allowedOrigins.join(",");

      // Test preflight request
      const response = await makeRequest({
        path: "/api/workflows",
        headers: {
          Origin: "http://evil.com",
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "Content-Type",
        },
        method: "OPTIONS",
      });

      // Should receive proper preflight CORS headers
      assert.strictEqual(response.headers["access-control-allow-origin"], "http://evil.com");
      assert.strictEqual(response.headers.vary, "Origin");
      assert.strictEqual(response.headers["access-control-allow-methods"], "GET,HEAD,PUT,PATCH,POST,DELETE");
      assert.strictEqual(response.headers["access-control-allow-headers"], "Content-Type");
      assert.strictEqual(response.headers["access-control-max-age"], "86400");
    });

    it("should reject preflight requests from unauthorized origins", async () => {
      // Set CORS_ORIGINS to a specific allowed origin
      process.env.CORS_ORIGINS = "http://allowed.com";

      // Test preflight request from unauthorized origin
      const response = await makeRequest({
        path: "/api/workflows",
        headers: {
          Origin: "http://evil.com",
          "Access-Control-Request-Method": "POST",
          "Access-Control-Request-Headers": "Content-Type",
        },
        method: "OPTIONS",
      });

      // Should not receive CORS headers
      assert.strictEqual(response.headers["access-control-allow-origin"], undefined);
      assert.strictEqual(response.headers.vary, undefined);
    });
  });
});
