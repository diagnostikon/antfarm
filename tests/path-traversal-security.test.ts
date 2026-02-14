/**
 * Security regression test for path traversal vulnerability in agent-provision.ts
 * Verifies that relativePath inputs are validated and sanitized to prevent directory traversal attacks
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { provisionAgents } from "../dist/installer/agent-provision.js";
import type { WorkflowSpec } from "../dist/installer/types.js";

describe("Path Traversal Security - agent-provision.ts", () => {
  const createMockWorkflow = (relativePath: string): WorkflowSpec => ({
    id: "test-workflow",
    name: "Test Workflow",
    agents: [
      {
        id: "test-agent",
        name: "Test Agent",
        role: "coding",
        model: "test-model",
        workspace: {
          baseDir: "test-agent",
          files: {
            "AGENTS.md": relativePath,
          },
          skills: [],
        },
      },
    ],
    steps: [],
  });

  describe("should reject paths with directory traversal ..", () => {
    it("should reject simple path traversal with ../", async () => {
      const workflow = createMockWorkflow("../etc/passwd");
      await assert.rejects(
        provisionAgents({
          workflow,
          workflowDir: "/tmp/test-workflow",
          overwriteFiles: true,
          installSkill: false,
        }),
        /path traversal detected/,
        "Should reject path containing ../"
      );
    });

    it("should reject nested path traversal ../../../etc/passwd", async () => {
      const workflow = createMockWorkflow("../../../etc/passwd");
      await assert.rejects(
        provisionAgents({
          workflow,
          workflowDir: "/tmp/test-workflow",
          overwriteFiles: true,
          installSkill: false,
        }),
        /path traversal detected/,
        "Should reject deeply nested path traversal"
      );
    });

    it("should reject path traversal with mixed paths", async () => {
      const workflow = createMockWorkflow("agents/../../etc/passwd");
      await assert.rejects(
        provisionAgents({
          workflow,
          workflowDir: "/tmp/test-workflow",
          overwriteFiles: true,
          installSkill: false,
        }),
        /path traversal detected/,
        "Should reject mixed path traversal"
      );
    });
  });

  describe("should reject absolute paths", () => {
    it("should reject Unix absolute paths /etc/passwd", async () => {
      const workflow = createMockWorkflow("/etc/passwd");
      await assert.rejects(
        provisionAgents({
          workflow,
          workflowDir: "/tmp/test-workflow",
          overwriteFiles: true,
          installSkill: false,
        }),
        /path traversal detected/,
        "Should reject Unix absolute paths"
      );
    });

    it("should reject absolute paths to sensitive files", async () => {
      const workflow = createMockWorkflow("/root/.ssh/id_rsa");
      await assert.rejects(
        provisionAgents({
          workflow,
          workflowDir: "/tmp/test-workflow",
          overwriteFiles: true,
          installSkill: false,
        }),
        /path traversal detected/,
        "Should reject absolute path to sensitive files"
      );
    });
  });

  describe("should allow valid relative paths", () => {
    it("should allow simple relative paths without throwing path traversal error", async () => {
      const workflow: WorkflowSpec = {
        id: "test-workflow-valid",
        name: "Test Workflow",
        agents: [
          {
            id: "test-agent",
            name: "Test Agent",
            role: "coding",
            model: "test-model",
            workspace: {
              baseDir: "test-agent",
              files: {
                "AGENTS.md": "agents/test-agent/AGENTS.md",
              },
              skills: [],
            },
          },
        ],
        steps: [],
      };

      try {
        await provisionAgents({
          workflow,
          workflowDir: "/tmp/test-workflow",
          overwriteFiles: true,
          installSkill: false,
        });
      } catch (err) {
        const isPathTraversalError = (err as Error).message.includes("path traversal detected");
        assert.strictEqual(isPathTraversalError, false, "Should not throw path traversal error for valid relative path");
      }
    });
  });
});
