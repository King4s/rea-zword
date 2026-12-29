import { accessSync, constants, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";

import { MAX_NODE_TIMER_DELAY_MS } from "../domain/analysisResourceLimits.js";
import { err, ok, type Result } from "../domain/result.js";
import {
  ZWORD_COMMAND_REMEDIATION,
  ZWORD_NOT_CONFIGURED_REMEDIATION,
} from "./ZwordProviderMetadata.js";

export const DEFAULT_ZWORD_OPERATION_TIMEOUT_MS = 120_000;
export const DEFAULT_ZWORD_PREPARE_BUDGET_MS = 60_000;
export const DEFAULT_ZWORD_IMPORT_TIMEOUT_MS = 60_000;
export const MINIMUM_ZWORD_TIMEOUT_MS = 1;
export const MAXIMUM_ZWORD_TIMEOUT_MS = MAX_NODE_TIMER_DELAY_MS;
export const DEFAULT_ZWORD_CONCURRENCY = 4;
export const MINIMUM_ZWORD_CONCURRENCY = 1;
export const MAXIMUM_ZWORD_CONCURRENCY = 8;
export const ZWORD_MAX_FUNCTION_TEXT_BYTES = 1024 * 1024;
export const ZWORD_MAX_INVENTORY_ROWS = 65_536;
export const ZWORD_MAX_STRING_ROWS = 65_536;
export const ZWORD_MAX_REFERENCE_ROWS = 4_096;
export const ZWORD_MAX_PINNED_BLOCKS = 4_096;
export const ZWORD_PAGE_LIMIT = 256;
export const ZWORD_MAX_MCP_FRAME_BYTES = 16 * 1024 * 1024;
export const ZWORD_IMPORT_OUTPUT_BYTES = 1024 * 1024;

export interface ZwordConfiguration {
  readonly command: string;
  readonly mcpCommand: string;
  /** Persistent shared store directory when REA_ZWORD_STORE_DIR is set; null means ephemeral per-session store. */
  readonly storeDir: string | null;
  /** Parent directory for ephemeral per-session stores when storeDir is null. */
  readonly storeRoot: string;
  /** Optional ZWORD_STATE_DIR for authenticated installation key storage. */
  readonly stateDir: string | null;
  /** Optional ZWORD_SYMBOL_PATH passed as --symbol-path to zword-mcp for PE PDB lookup. */
  readonly symbolPath: string | null;
  readonly maxConcurrency: number;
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

  const configuredStoreDir = environment.REA_ZWORD_STORE_DIR;
  if (
    configuredStoreDir !== undefined &&
    configuredStoreDir.length > 0 &&
    !isAbsolute(configuredStoreDir)
  )
    return err({
      code: "open_options_invalid",
      reason: `REA_ZWORD_STORE_DIR must be an absolute directory; received ${configuredStoreDir}.`,
      setting: "REA_ZWORD_STORE_DIR",
      remediation:
        "Set REA_ZWORD_STORE_DIR to an absolute owner-only directory, or unset it for ephemeral per-session stores.",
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

  const configuredStateDir = environment.ZWORD_STATE_DIR;
  if (
    configuredStateDir !== undefined &&
    configuredStateDir.length > 0 &&
    !isAbsolute(configuredStateDir)
  )
    return err({
      code: "open_options_invalid",
      reason: `ZWORD_STATE_DIR must be an absolute directory; received ${configuredStateDir}.`,
      setting: "ZWORD_STATE_DIR",
      remediation:
        "Set ZWORD_STATE_DIR to an absolute owner-only directory, or unset it to use Zword's default.",
    });

  const rawConcurrency = environment.REA_ZWORD_CONCURRENCY;
  const maxConcurrency =
    rawConcurrency === undefined || rawConcurrency.length === 0
      ? DEFAULT_ZWORD_CONCURRENCY
      : /^[1-9]\d*$/u.test(rawConcurrency)
        ? Number(rawConcurrency)
        : Number.NaN;
  if (
    !Number.isSafeInteger(maxConcurrency) ||
    maxConcurrency < MINIMUM_ZWORD_CONCURRENCY ||
    maxConcurrency > MAXIMUM_ZWORD_CONCURRENCY
  )
    return err({
      code: "open_options_invalid",
      reason: `REA_ZWORD_CONCURRENCY must be an integer from ${String(MINIMUM_ZWORD_CONCURRENCY)} to ${String(MAXIMUM_ZWORD_CONCURRENCY)}; received ${String(rawConcurrency)}.`,
      setting: "REA_ZWORD_CONCURRENCY",
      remediation:
        "Correct REA_ZWORD_CONCURRENCY or unset it to use the default.",
    });

  const rawTimeoutMs = environment.REA_ZWORD_TIMEOUT_MS;
  const operationTimeoutMs =
    rawTimeoutMs === undefined || rawTimeoutMs.length === 0
      ? DEFAULT_ZWORD_OPERATION_TIMEOUT_MS
      : /^[1-9]\d*$/u.test(rawTimeoutMs)
        ? Number(rawTimeoutMs)
        : Number.NaN;
  if (
    !Number.isSafeInteger(operationTimeoutMs) ||
    operationTimeoutMs < MINIMUM_ZWORD_TIMEOUT_MS ||
    operationTimeoutMs > MAXIMUM_ZWORD_TIMEOUT_MS
  )
    return err({
      code: "open_options_invalid",
      reason: `REA_ZWORD_TIMEOUT_MS must be a positive integer millisecond value; received ${String(rawTimeoutMs)}.`,
      setting: "REA_ZWORD_TIMEOUT_MS",
      remediation:
        "Correct REA_ZWORD_TIMEOUT_MS or unset it to use the default.",
    });

  const rawPrepareBudgetMs = environment.REA_ZWORD_PREPARE_BUDGET_MS;
  const prepareBudgetMs =
    rawPrepareBudgetMs === undefined || rawPrepareBudgetMs.length === 0
      ? DEFAULT_ZWORD_PREPARE_BUDGET_MS
      : /^[1-9]\d*$/u.test(rawPrepareBudgetMs)
        ? Number(rawPrepareBudgetMs)
        : Number.NaN;
  if (
    !Number.isSafeInteger(prepareBudgetMs) ||
    prepareBudgetMs < MINIMUM_ZWORD_TIMEOUT_MS ||
    prepareBudgetMs > MAXIMUM_ZWORD_TIMEOUT_MS
  )
    return err({
      code: "open_options_invalid",
      reason: `REA_ZWORD_PREPARE_BUDGET_MS must be a positive integer millisecond value; received ${String(rawPrepareBudgetMs)}.`,
      setting: "REA_ZWORD_PREPARE_BUDGET_MS",
      remediation:
        "Correct REA_ZWORD_PREPARE_BUDGET_MS or unset it to use the default.",
    });

  const rawImportTimeoutMs = environment.REA_ZWORD_IMPORT_TIMEOUT_MS;
  const importTimeoutMs =
    rawImportTimeoutMs === undefined || rawImportTimeoutMs.length === 0
      ? DEFAULT_ZWORD_IMPORT_TIMEOUT_MS
      : /^[1-9]\d*$/u.test(rawImportTimeoutMs)
        ? Number(rawImportTimeoutMs)
        : Number.NaN;
  if (
    !Number.isSafeInteger(importTimeoutMs) ||
    importTimeoutMs < MINIMUM_ZWORD_TIMEOUT_MS ||
    importTimeoutMs > MAXIMUM_ZWORD_TIMEOUT_MS
  )
    return err({
      code: "open_options_invalid",
      reason: `REA_ZWORD_IMPORT_TIMEOUT_MS must be a positive integer millisecond value; received ${String(rawImportTimeoutMs)}.`,
      setting: "REA_ZWORD_IMPORT_TIMEOUT_MS",
      remediation:
        "Correct REA_ZWORD_IMPORT_TIMEOUT_MS or unset it to use the default.",
    });

  const symbolPath = environment.ZWORD_SYMBOL_PATH?.trim();

  return ok({
    command,
    mcpCommand,
    storeDir:
      configuredStoreDir !== undefined && configuredStoreDir.length > 0
        ? configuredStoreDir
        : null,
    storeRoot:
      configuredStoreRoot !== undefined && configuredStoreRoot.length > 0
        ? configuredStoreRoot
        : defaultZwordStoreRoot(environment, platform),
    stateDir:
      configuredStateDir !== undefined && configuredStateDir.length > 0
        ? configuredStateDir
        : null,
    symbolPath:
      symbolPath !== undefined && symbolPath.length > 0 ? symbolPath : null,
    maxConcurrency,
    operationTimeoutMs,
    prepareBudgetMs,
    importTimeoutMs,
    platform,
  });
};
