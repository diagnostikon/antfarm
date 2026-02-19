/**
 * Path traversal security tests
 * Verifies that directory traversal attacks are blocked in agent provisioning.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { validateRelativePath } from "../dist/installer/agent-provision.js";

describe("validateRelativePath", () => {
  describe("path traversal detection", () => {
    it("should reject '../' path traversal attempts", () => {
      assert.throws(
        () => validateRelativePath("../etc/passwd"),
        /path traversal detected/
      );
    });

    it("should reject '..' at start of path", () => {
      assert.throws(
        () => validateRelativePath("../../etc/passwd"),
        /path traversal detected/
      );
    });

    it("should reject nested traversal like '../../../etc/passwd'", () => {
      assert.throws(
        () => validateRelativePath("../../../etc/passwd"),
        /path traversal detected/
      );
    });

    it("should reject absolute paths starting with '/'", () => {
      assert.throws(
        () => validateRelativePath("/etc/passwd"),
        /path traversal detected/
      );
    });

    it("should reject absolute paths starting with '\\'", () => {
      assert.throws(
        () => validateRelativePath("\\etc\\passwd"),
        /path traversal detected/
      );
    });

    it("should reject Windows-style absolute paths (C:\\\\)", () => {
      assert.throws(
        () => validateRelativePath("C:\\Windows\\System32\\config\\SAM"),
        /path traversal detected/
      );
    });

    it("should reject Windows-style absolute paths with forward slash", () => {
      assert.throws(
        () => validateRelativePath("C:/Windows/System32/config/SAM"),
        /path traversal detected/
      );
    });

    it("should reject encoded traversal variations", () => {
      assert.throws(
        () => validateRelativePath("..\\..\\windows\\system32\\drivers\\etc\\hosts"),
        /path traversal detected/
      );
    });

    it("should reject mixed separator traversal", () => {
      assert.throws(
        () => validateRelativePath("..\/../secret"),
        /path traversal detected/
      );
    });

    it("should allow triple dots that resolves safely", () => {
      // ... is just a filename literal, .../../file normalizes to file
      const result = validateRelativePath(".../../file");
      assert.equal(result, "file");
    });

    it("should reject paths that normalize to escape", () => {
      // a/b/../../../c normalizes to ../c which escapes
      assert.throws(
        () => validateRelativePath("a/b/../../../c"),
        /path traversal detected/
      );
    });
  });

  describe("valid relative paths", () => {
    it("should allow simple relative paths", () => {
      const result = validateRelativePath("agents/planner/AGENTS.md");
      assert.equal(result, "agents/planner/AGENTS.md");
    });

    it("should allow relative paths with single dot", () => {
      const result = validateRelativePath("./agents/planner/AGENTS.md");
      assert.equal(result, "agents/planner/AGENTS.md");
    });

    it("should allow valid traversal within tree (agents/../sensitive becomes sensitive)", () => {
      // This is NOT a traversal attack - it resolves to a valid subpath
      const result = validateRelativePath("agents/../sensitive/file.txt");
      assert.equal(result, "sensitive/file.txt");
    });

    it("should allow paths that normalize safely", () => {
      // a/../b normalizes to b which is fine
      const result = validateRelativePath("a/../b");
      assert.equal(result, "b");
    });

    it("should allow paths with trailing '..' that stays within tree", () => {
      // agents/secrets/.. normalizes to agents/ which is valid
      const result = validateRelativePath("agents/secrets/..");
      assert.equal(result, "agents");
    });

    it("should allow paths with dashes and underscores", () => {
      const result = validateRelativePath("my-agents/my_agent/README.md");
      assert.equal(result, "my-agents/my_agent/README.md");
    });

    it("should allow paths with numbers", () => {
      const result = validateRelativePath("agents/v1.0/config.json");
      assert.equal(result, "agents/v1.0/config.json");
    });

    it("should allow deeply nested relative paths", () => {
      const result = validateRelativePath("a/b/c/d/e/f/file.txt");
      assert.equal(result, "a/b/c/d/e/f/file.txt");
    });

    it("should normalize paths with redundant segments", () => {
      const result = validateRelativePath("agents/./planner/../developer/config.js");
      assert.equal(result, "agents/developer/config.js");
    });

    it("should allow paths starting with dotfiles", () => {
      const result = validateRelativePath("agents/.config/config.yaml");
      assert.equal(result, "agents/.config/config.yaml");
    });

    it("should allow filename with multiple dots", () => {
      const result = validateRelativePath("agents/notes...txt");
      assert.equal(result, "agents/notes...txt");
    });
  });

  describe("edge cases", () => {
    it("should reject empty string", () => {
      assert.throws(
        () => validateRelativePath(""),
        /path traversal detected/
      );
    });

    it("should reject paths with only whitespace", () => {
      assert.throws(
        () => validateRelativePath("   "),
        /path traversal detected/
      );
    });

    it("should allow relative path starting with dot", () => {
      const result = validateRelativePath(".config");
      assert.equal(result, ".config");
    });

    it("should normalize current directory references", () => {
      const result = validateRelativePath("./file.txt");
      assert.equal(result, "file.txt");
    });
  });
});
