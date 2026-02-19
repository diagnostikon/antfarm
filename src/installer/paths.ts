import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Bundled workflows ship with antfarm (in the repo's workflows/ directory)
export function resolveBundledWorkflowsDir(): string {
  // From dist/installer/paths.js -> ../../workflows
  return path.resolve(__dirname, "..", "..", "workflows");
}

export function resolveBundledWorkflowDir(workflowId: string): string {
  return path.join(resolveBundledWorkflowsDir(), workflowId);
}

/**
 * Validates that a path is safe for use as a state directory.
 * Rejects relative paths and paths containing path traversal sequences.
 * @param dirPath - The path to validate
 * @returns true if the path is safe, false otherwise
 */
function isSafeStateDirPath(dirPath: string): boolean {
  // Reject empty paths
  if (!dirPath || dirPath.trim() === "") {
    return false;
  }

  // Normalize the path to resolve any . or .. sequences
  const normalized = path.normalize(dirPath);

  // Reject paths that escape via ..
  if (normalized.includes("..")) {
    return false;
  }

  // Reject relative paths - require absolute paths
  // On Unix, absolute paths start with /
  // On Windows, absolute paths start with \\ (UNC) or X:\ (drive letter)
  if (!path.isAbsolute(normalized)) {
    return false;
  }

  return true;
}

export function resolveOpenClawStateDir(): string {
  const env = process.env.OPENCLAW_STATE_DIR?.trim();
  if (env && isSafeStateDirPath(env)) {
    return path.normalize(env);
  }
  return path.join(os.homedir(), ".openclaw");
}

export function resolveOpenClawConfigPath(): string {
  const env = process.env.OPENCLAW_CONFIG_PATH?.trim();
  if (env) {
    return env;
  }
  return path.join(resolveOpenClawStateDir(), "openclaw.json");
}

export function resolveAntfarmRoot(): string {
  return path.join(resolveOpenClawStateDir(), "antfarm");
}

export function resolveWorkflowRoot(): string {
  return path.join(resolveAntfarmRoot(), "workflows");
}

export function resolveWorkflowDir(workflowId: string): string {
  return path.join(resolveWorkflowRoot(), workflowId);
}

export function resolveWorkflowWorkspaceRoot(): string {
  return path.join(resolveOpenClawStateDir(), "workspaces", "workflows");
}

export function resolveWorkflowWorkspaceDir(workflowId: string): string {
  return path.join(resolveWorkflowWorkspaceRoot(), workflowId);
}

export function resolveRunRoot(): string {
  return path.join(resolveAntfarmRoot(), "runs");
}

export function resolveAntfarmCli(): string {
  // From dist/installer/paths.js -> ../../dist/cli/cli.js
  return path.resolve(__dirname, "..", "cli", "cli.js");
}
