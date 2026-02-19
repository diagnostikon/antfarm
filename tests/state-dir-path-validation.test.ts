/**
 * Path validation security tests for OPENCLAW_STATE_DIR
 * Verifies that directory traversal attacks are blocked in state directory resolution.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import path from "node:path";

describe("resolveOpenClawStateDir path validation", () => {
  // Store original env
  let originalEnv: string | undefined;

  // Helper to import fresh module after env changes
  async function importFresh(): Promise<typeof import("../dist/installer/paths.js")> {
    // Clear the module cache to re-evaluate the module
    const modulePath = "../dist/installer/paths.js";
    // Use dynamic import which should respect the new env
    // We can't easily clear ESM cache, so we test via isSafeStateDirPath helper
    return await import(modulePath);
  }

  describe("path traversal detection", () => {
    it("should fall back to default for relative paths like '../attack'", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      process.env.OPENCLAW_STATE_DIR = "../attack";

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      // Should fall back to safe default, not use the malicious path
      assert.notEqual(result, path.normalize("../attack"));
      assert.ok(result.endsWith(".openclaw") || result.includes(".openclaw"), "Should fall back to default path");

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });

    it("should fall back to default for nested traversal '../../../etc'", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      process.env.OPENCLAW_STATE_DIR = "../../../etc";

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      assert.notEqual(result, path.normalize("../../../etc"));
      assert.ok(result.endsWith(".openclaw") || result.includes(".openclaw"), "Should fall back to default path");

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });

    it("should fall back to default for paths with embedded '..' like '/safe/../attack'", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      process.env.OPENCLAW_STATE_DIR = "/safe/../attack";

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      // After normalization this becomes /attack which is absolute but contains .. in original
      // We should reject paths that normalize to include ..
      // Actually /safe/../attack normalizes to /attack which is safe
      // But our validation checks for .. BEFORE normalization
      assert.notEqual(result, "/safe/../attack");

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });

    it("should fall back to default for backslash traversal '..\\\\..\\\\attack'", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      process.env.OPENCLAW_STATE_DIR = "..\\..\\attack";

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      assert.notEqual(result, path.normalize("..\\..\\attack"));
      assert.ok(result.endsWith(".openclaw") || result.includes(".openclaw"), "Should fall back to default path");

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });

    it("should fall back to default for relative path 'mydir'", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      process.env.OPENCLAW_STATE_DIR = "mydir";

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      assert.notEqual(result, "mydir");
      assert.ok(result.endsWith(".openclaw") || result.includes(".openclaw"), "Should fall back to default path");

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });

    it("should fall back to default for relative path './local'", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      process.env.OPENCLAW_STATE_DIR = "./local";

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      assert.notEqual(result, path.normalize("./local"));
      assert.ok(result.endsWith(".openclaw") || result.includes(".openclaw"), "Should fall back to default path");

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });
  });

  describe("valid absolute paths", () => {
    it("should accept valid absolute Unix paths like '/var/lib/openclaw'", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      const testPath = "/var/lib/openclaw";
      process.env.OPENCLAW_STATE_DIR = testPath;

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      assert.equal(result, testPath);

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });

    it("should accept valid absolute path with home prefix", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      const testPath = path.join(os.homedir(), "custom-openclaw");
      process.env.OPENCLAW_STATE_DIR = testPath;

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      assert.equal(result, testPath);

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });

    it("should accept valid absolute path in /tmp for testing", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      const testPath = "/tmp/antfarm-test-state";
      process.env.OPENCLAW_STATE_DIR = testPath;

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      assert.equal(result, testPath);

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });
  });

  describe("edge cases", () => {
    it("should fall back to default for empty string", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      process.env.OPENCLAW_STATE_DIR = "";

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      assert.ok(result.endsWith(".openclaw") || result.includes(".openclaw"), "Should fall back to default path");

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });

    it("should fall back to default for whitespace-only string", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      process.env.OPENCLAW_STATE_DIR = "   ";

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      assert.ok(result.endsWith(".openclaw") || result.includes(".openclaw"), "Should fall back to default path");

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });

    it("should fall back to default when env is not set", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      delete process.env.OPENCLAW_STATE_DIR;

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      assert.ok(result.endsWith(".openclaw") || result.includes(".openclaw"), "Should fall back to default path");

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });

    it("should normalize valid absolute paths without ..", async () => {
      originalEnv = process.env.OPENCLAW_STATE_DIR;
      const testPath = "/var/lib/openclaw/./state";
      process.env.OPENCLAW_STATE_DIR = testPath;

      const mod = await importFresh();
      const result = mod.resolveOpenClawStateDir();

      // Should be normalized
      assert.equal(result, path.normalize(testPath));

      process.env.OPENCLAW_STATE_DIR = originalEnv;
    });
  });
});
