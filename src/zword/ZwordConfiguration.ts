import { accessSync, constants, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";

import { err, ok, type Result } from "../domain/result.js";
import {
  ZWORD_COMMAND_REMEDIATION,
  ZWORD_NOT_CONFIGURED_REMEDIATION,
} from "./ZwordProviderMetadata.js";

export const DEFAULT_ZWORD_OPERATION_TIMEOUT_MS = 120_000;
export const DEFAULT_ZWORD_PREPARE_BUDGET_MS = 60_000;
export const DEFAULT_ZWORD_IMPORT_TIMEOUT_MS = 60_000;
export const ZWORD_MAX_FUNCTION_TEXT_BYTES = 1024 * 1024;
export const ZWORD_MAX_INVENTORY_ROWS = 65_536;
export const ZWORD_MAX_STRING_ROWS = 65_536;
export const ZWORD_PAGE_LIMIT = 256;
export const ZWORD_MAX_MCP_FRAME_BYTES = 16 * 1024 * 1024;
export const ZWORD_IMPORT_OUTPUT_BYTES = 1024 * 1024;

export interface ZwordConfiguration {
  readonly command: string;
  readonly mcpCommand: string;
  readonly storeRoot: string;
  readonly operationTimeoutMs: number;
  readonly prepareBudgetMs: number;
  readonly importTimeoutMs: number;
  readonly platform: NodeJS.Platform;
}

export interface ZwordConfigurationFailure {
  readonly code:
    | "not_configured"
    | "executable_missing"
    | "open_options_invalid";
  readonly reason: string;
  readonly setting: string | null;
  readonly remediation: string;
}

const positiveMs = (
  raw: string | undefined,
  fallback: number,
): number | null => {
  if (raw === undefined || raw.length === 0) return fallback;
  if (!/^[1-9]\d*$/u.test(raw)) return null;
  const value = Number(raw);
  return Number.isSafeInteger(value) && value <= 2_147_483_647 ? value : null;
};

const isUsableExecutable = (
  filePath: string,
  platform: NodeJS.Platform,
): boolean => {
  try {
    const stats = statSync(filePath);
    if (!stats.isFile()) return false;
    if (platform !== "win32") accessSync(filePath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
};

export const defaultZwordStoreRoot = (
  environment: Readonly<NodeJS.ProcessEnv>,
  platform: NodeJS.Platform,
): string => {
  if (platform === "win32") {
    const localAppData = environment.LOCALAPPDATA;
    if (localAppData !== undefined && isAbsolute(localAppData))
      return join(localAppData, "rea-zword", "stores");
  }
  return join(tmpdir(), "rea-zword-stores");
};

const siblingMcpExecutable = (
  cliCommand: string,
  platform: NodeJS.Platform,
): string => {
  const dir = dirname(cliCommand);
  return join(dir, platform === "win32" ? "zword-mcp.exe" : "zword-mcp");
};

export const readZwordConfiguration = (
  environment: Readonly<NodeJS.ProcessEnv>,
  platform: NodeJS.Platform,
): Result<ZwordConfiguration, ZwordConfigurationFailure> => {
  const command = environment.REA_ZWORD_COMMAND;
  if (command === undefined || command.length === 0)
    return err({
      code: "not_configured",
      reason: "REA_ZWORD_COMMAND is not set.",
      setting: "REA_ZWORD_COMMAND",
      remediation: ZWORD_NOT_CONFIGURED_REMEDIATION,
    });
  if (!isAbsolute(command))
    return err({
      code: "open_options_invalid",
      reason: `REA_ZWORD_COMMAND must be an absolute path; received ${command}.`,
      setting: "REA_ZWORD_COMMAND",
      remediation: ZWORD_COMMAND_REMEDIATION,
    });
  if (!isUsableExecutable(command, platform))
    return err({
      code: "executable_missing",
      reason: `Zword CLI executable is missing or not executable: ${command}.`,
      setting: "REA_ZWORD_COMMAND",
      remediation: ZWORD_COMMAND_REMEDIATION,
    });

  const explicitMcp = environment.REA_ZWORD_MCP_COMMAND;
  if (
    explicitMcp !== undefined &&
    explicitMcp.length > 0 &&
    !isAbsolute(explicitMcp)
  )
    return err({
      code: "open_options_invalid",
      reason: `REA_ZWORD_MCP_COMMAND must be an absolute path; received ${explicitMcp}.`,
      setting: "REA_ZWORD_MCP_COMMAND",
      remediation: ZWORD_COMMAND_REMEDIATION,
    });
  const mcpCommand =
    explicitMcp !== undefined && explicitMcp.length > 0
      ? explicitMcp
      : siblingMcpExecutable(command, platform);
  if (!isUsableExecutable(mcpCommand, platform))
    return err({
      code: "executable_missing",
      reason: `Zword MCP server executable is missing or not executable: ${mcpCommand}.`,
      setting: "REA_ZWORD_MCP_COMMAND",
      remediation: ZWORD_COMMAND_REMEDIATION,
    });

  const configuredStoreRoot = environment.REA_ZWORD_STORE_ROOT;
  if (
    configuredStoreRoot !== undefined &&
    configuredStoreRoot.length > 0 &&
    !isAbsolute(configuredStoreRoot)
  )
    return err({
      code: "open_options_invalid",
      reason: `REA_ZWORD_STORE_ROOT must be an absolute directory; received ${configuredStoreRoot}.`,
      setting: "REA_ZWORD_STORE_ROOT",
      remediation:
        "Set REA_ZWORD_STORE_ROOT to an absolute owner-controlled directory, or unset it to use the default.",
    });

  const operationTimeoutMs = positiveMs(
    environment.REA_ZWORD_TIMEOUT_MS,
    DEFAULT_ZWORD_OPERATION_TIMEOUT_MS,
  );
  if (operationTimeoutMs === null)
    return err({
      code: "open_options_invalid",
      reason: `REA_ZWORD_TIMEOUT_MS must be a positive integer millisecond value; received ${String(environment.REA_ZWORD_TIMEOUT_MS)}.`,
      setting: "REA_ZWORD_TIMEOUT_MS",
      remediation:
        "Correct REA_ZWORD_TIMEOUT_MS or unset it to use the default.",
    });

  const prepareBudgetMs = positiveMs(
    environment.REA_ZWORD_PREPARE_BUDGET_MS,
    DEFAULT_ZWORD_PREPARE_BUDGET_MS,
  );
  if (prepareBudgetMs === null)
    return err({
      code: "open_options_invalid",
      reason: `REA_ZWORD_PREPARE_BUDGET_MS must be a positive integer millisecond value; received ${String(environment.REA_ZWORD_PREPARE_BUDGET_MS)}.`,
      setting: "REA_ZWORD_PREPARE_BUDGET_MS",
      remediation:
        "Correct REA_ZWORD_PREPARE_BUDGET_MS or unset it to use the default.",
    });

  const importTimeoutMs = positiveMs(
    environment.REA_ZWORD_IMPORT_TIMEOUT_MS,
    DEFAULT_ZWORD_IMPORT_TIMEOUT_MS,
  );
  if (importTimeoutMs === null)
    return err({
      code: "open_options_invalid",
      reason: `REA_ZWORD_IMPORT_TIMEOUT_MS must be a positive integer millisecond value; received ${String(environment.REA_ZWORD_IMPORT_TIMEOUT_MS)}.`,
      setting: "REA_ZWORD_IMPORT_TIMEOUT_MS",
      remediation:
        "Correct REA_ZWORD_IMPORT_TIMEOUT_MS or unset it to use the default.",
    });

  return ok({
    command,
    mcpCommand,
    storeRoot:
      configuredStoreRoot !== undefined && configuredStoreRoot.length > 0
        ? configuredStoreRoot
        : defaultZwordStoreRoot(environment, platform),
    operationTimeoutMs,
    prepareBudgetMs,
    importTimeoutMs,
    platform,
  });
};
