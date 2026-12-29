import { randomUUID } from "node:crypto";
import { statSync } from "node:fs";

import { errorMessage } from "../kernel/errorMessage.js";
import type { RetainedResourceScope } from "../ports/AnalysisProvider.js";
import type {
  DoctorProviderCheck,
  DoctorProviderInspection,
} from "../ports/DoctorProviderInspection.js";
import { runOwnedCommand } from "../process/OwnedCommand.js";
import { readZwordConfiguration } from "./ZwordConfiguration.js";
import {
  ZWORD_PROVIDER_ID,
  ZWORD_UNVERIFIED_VERSION_REMEDIATION,
  ZWORD_VERIFIED_VERSION,
} from "./ZwordProviderMetadata.js";

export const ZWORD_REGISTRATION_SETTINGS = [
  "REA_ZWORD_COMMAND",
  "REA_ZWORD_MCP_COMMAND",
  "REA_ZWORD_STORE_DIR",
  "REA_ZWORD_STORE_ROOT",
  "REA_ZWORD_CONCURRENCY",
  "REA_ZWORD_TIMEOUT_MS",
  "REA_ZWORD_PREPARE_BUDGET_MS",
  "REA_ZWORD_IMPORT_TIMEOUT_MS",
  "ZWORD_STATE_DIR",
  "ZWORD_SYMBOL_PATH",
] as const;

export const ZWORD_DOCTOR_SETTINGS = [...ZWORD_REGISTRATION_SETTINGS] as const;

const VERSION_PATTERN = /^zword\s+(\d+\.\d+\.\d+)/u;

const directoryCheck = (
  name: string,
  path: string | null,
  hint: string,
): DoctorProviderCheck => {
  if (path === null) {
    return {
      name,
      ok: true,
      classification: "healthy",
      code: null,
      detail: `${hint} not configured (using default).`,
      remediation: null,
    };
  }
  try {
    const stats = statSync(path);
    return stats.isDirectory()
      ? {
          name,
          ok: true,
          classification: "healthy",
          code: null,
          detail: `${hint} ${path} exists.`,
          remediation: null,
        }
      : {
          name,
          ok: false,
          classification: "config_drift",
          code: "open_options_invalid",
          detail: `${hint} ${path} is not a directory.`,
          remediation: `Point ${name} to a directory.`,
        };
  } catch {
    return {
      name,
      ok: true,
      classification: "healthy",
      code: null,
      detail: `${hint} ${path} will be created on first use.`,
      remediation: null,
    };
  }
};

export const inspectZwordProvider = async (
  environment: Readonly<NodeJS.ProcessEnv>,
  platform: NodeJS.Platform,
  options: {
    readonly resourceScope?: RetainedResourceScope;
    readonly signal?: AbortSignal;
  } = {},
): Promise<DoctorProviderInspection> => {
  const configured =
    environment.REA_ZWORD_COMMAND !== undefined &&
    environment.REA_ZWORD_COMMAND.length > 0;
  const config = readZwordConfiguration(environment, platform);
  if (!config.ok) {
    return {
      id: ZWORD_PROVIDER_ID,
      configured,
      available: false,
      providerVersion: null,
      registrationEnvironment: {},
      checks: [
        {
          name: "installation",
          ok: false,
          classification:
            config.error.code === "open_options_invalid"
              ? "config_drift"
              : "missing_analysis_engine",
          code: config.error.code,
          detail: config.error.reason,
          remediation: config.error.remediation,
        },
      ],
    };
  }

  let version: string | null = null;
  let versionCheck: DoctorProviderCheck;
  try {
    const snapshot = await runOwnedCommand(
      {
        command: config.value.command,
        arguments: ["--version"],
        hostEnvironment: environment,
        expectedCommand: null,
        runId: randomUUID(),
      },
      {
        timeoutMs: 15_000,
        diagnosticBytes: { stdout: 4096, stderr: 4096 },
      },
      { signal: options.signal },
    );
    const line = snapshot.stdout.text.trim();
    const match = VERSION_PATTERN.exec(line);
    if (snapshot.exitCode === 0 && match !== null) {
      version = match[1]!;
      const verified = version === ZWORD_VERIFIED_VERSION;
      versionCheck = {
        name: "version",
        ok: true,
        classification: "healthy",
        code: null,
        detail: verified
          ? `Zword ${version} matches the verified release.`
          : `Zword ${version} differs from verified release ${ZWORD_VERIFIED_VERSION}.`,
        remediation: verified ? null : ZWORD_UNVERIFIED_VERSION_REMEDIATION,
      };
    } else {
      versionCheck = {
        name: "version",
        ok: false,
        classification: "runtime_failure",
        code: "version_unresolved",
        detail: `Could not parse Zword --version output (exit ${String(snapshot.exitCode)}).`,
        remediation: "Verify REA_ZWORD_COMMAND points to zword, not zword-mcp.",
      };
    }
  } catch (cause: unknown) {
    versionCheck = {
      name: "version",
      ok: false,
      classification: "runtime_failure",
      code: "version_unresolved",
      detail: `Failed to execute Zword --version: ${errorMessage(cause)}`,
      remediation: "Verify REA_ZWORD_COMMAND is executable.",
    };
  }

  return {
    id: ZWORD_PROVIDER_ID,
    configured,
    available: true,
    providerVersion: version,
    registrationEnvironment: Object.fromEntries(
      ZWORD_REGISTRATION_SETTINGS.flatMap((name) => {
        const value = environment[name];
        return value !== undefined && value.length > 0 ? [[name, value]] : [];
      }),
    ),
    checks: [
      {
        name: "installation",
        ok: true,
        classification: "healthy",
        code: null,
        detail: `REA_ZWORD_COMMAND ${config.value.command} and MCP ${config.value.mcpCommand} are executable.`,
        remediation: null,
      },
      versionCheck,
      directoryCheck("store", config.value.storeDir, "Shared persistent store"),
      directoryCheck("state", config.value.stateDir, "Authenticated state dir"),
      {
        name: "symbols",
        ok: true,
        classification: "healthy",
        code: null,
        detail:
          config.value.symbolPath === null
            ? "ZWORD_SYMBOL_PATH not set (no local PDB search paths configured)."
            : `ZWORD_SYMBOL_PATH configured: ${config.value.symbolPath}`,
        remediation: null,
      },
    ],
  };
};
