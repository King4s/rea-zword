import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";

import {
  DEFAULT_REGEX_MATCHING_DEADLINE,
  resolveRegexMatchingDeadline,
  type RegexMatchingDeadline,
} from "../config/regexMatchingDeadline.js";
import {
  DEFAULT_REGEX_WORKER_HEAP_REQUEST,
  resolveRegexWorkerHeapRequest,
  type RegexWorkerHeapRequest,
} from "../config/regexWorkerHeapRequest.js";
import { cancelledBy } from "../domain/analysisErrorCore.js";
import {
  createAnalysisProfile,
  type AnalysisProfileCommitment,
} from "../domain/analysisProfile.js";
import type {
  BinaryArchitecture,
  BinaryTarget,
} from "../domain/binaryTargetTypes.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import { err, ok } from "../domain/result.js";
import { errorMessage } from "../kernel/errorMessage.js";
import { sha256Hex } from "../kernel/sha256Hex.js";
import { HOST_PLATFORM } from "../platform/HostPlatform.js";
import type {
  AnalysisClient,
  AnalysisProfileResolutionOptions,
  AnalysisProviderCandidate,
  CapabilityDescriptor,
  ProviderAvailability,
  ProviderTargetSupport,
} from "../ports/AnalysisProvider.js";
import { capturedProviderOutput } from "../process/capturedProviderOutput.js";
import {
  OwnedCommandFailure,
  runOwnedCommand,
} from "../process/OwnedCommand.js";
import { snapshotEnvironment } from "../process/snapshotEnvironment.js";
import { classifyProviderFailure } from "../providers/classifyProviderFailure.js";
import {
  readZwordConfiguration,
  type ZwordConfiguration,
} from "./ZwordConfiguration.js";
import { zwordCommandDialect, ZwordMcpSession } from "./ZwordMcpSession.js";
import { zwordCapabilities } from "./ZwordProviderCapabilities.js";
import {
  ZWORD_PROVIDER_ID,
  ZWORD_PROVIDER_IDENTITY,
  ZWORD_RELEASE_VERIFICATION_EXPLANATION,
  ZWORD_UNVERIFIED_VERSION_REMEDIATION,
  ZWORD_VERIFIED_VERSION,
} from "./ZwordProviderMetadata.js";
import { ZwordSessionClient } from "./ZwordSessionClient.js";

const ZWORD_SUPPORTED_ARCHITECTURES = new Set<BinaryArchitecture>([
  "x86",
  "x86_64",
  "arm64",
  "arm",
  "mips",
  "riscv",
  "powerpc",
  "m68k",
  "xtensa",
]);

const ZWORD_VERSION_PATTERN = /^zword\s+(\d+\.\d+\.\d+)/u;

export interface ZwordProviderOptions {
  readonly platform?: NodeJS.Platform;
  readonly regexMatchingDeadline?: RegexMatchingDeadline;
  readonly regexWorkerHeapRequest?: RegexWorkerHeapRequest;
}

export class ZwordProvider implements AnalysisProviderCandidate {
  readonly #environment: Readonly<NodeJS.ProcessEnv>;
  readonly #platform: NodeJS.Platform;
  readonly #deadline: RegexMatchingDeadline;
  readonly #heapRequest: RegexWorkerHeapRequest;
  readonly #sessions = new Set<ZwordMcpSession>();

  constructor(
    environment: Readonly<NodeJS.ProcessEnv>,
    options: ZwordProviderOptions = {},
  ) {
    this.#platform = options.platform ?? HOST_PLATFORM.platform;
    this.#environment = snapshotEnvironment(environment, this.#platform);
    this.#deadline =
      options.regexMatchingDeadline ??
      resolveRegexMatchingDeadline(this.#environment) ??
      DEFAULT_REGEX_MATCHING_DEADLINE;
    this.#heapRequest =
      options.regexWorkerHeapRequest ??
      resolveRegexWorkerHeapRequest(this.#environment) ??
      DEFAULT_REGEX_WORKER_HEAP_REQUEST;
  }

  identity() {
    return ZWORD_PROVIDER_IDENTITY;
  }

  inspectAvailability(): ProviderAvailability {
    const config = readZwordConfiguration(this.#environment, this.#platform);
    if (!config.ok)
      return {
        status: "unavailable",
        code: config.error.code,
        reason: config.error.reason,
        remediation: config.error.remediation,
        diagnostics: { setting: config.error.setting },
      };
    return {
      status: "available",
      code: null,
      reason: null,
      diagnostics: {
        command: config.value.command,
        mcp_command: config.value.mcpCommand,
        store_dir: config.value.storeDir,
        store_root: config.value.storeRoot,
        persistent_store: config.value.storeDir !== null,
        symbol_path: config.value.symbolPath,
        max_concurrency: config.value.maxConcurrency,
      },
    };
  }

  capabilities(): readonly CapabilityDescriptor[] {
    return zwordCapabilities(
      this.inspectAvailability(),
      this.#deadline,
      this.#heapRequest,
    );
  }

  inspectTargetSupport(target: BinaryTarget): ProviderTargetSupport {
    const diagnostics = {
      format: target.format,
      architecture: target.architecture ?? null,
      kind: target.kind,
    };
    if (target.kind !== "executable")
      return {
        status: "unsupported",
        code: "target_kind_unsupported",
        reason: "Zword provider requires a native executable target.",
        diagnostics,
      };
    if (
      target.format !== "pe" &&
      target.format !== "elf" &&
      target.format !== "mach-o"
    )
      return {
        status: "unsupported",
        code: "target_format_unsupported",
        reason: "Select a PE, ELF, or thin Mach-O binary.",
        diagnostics,
      };
    if (
      target.format === "pe" &&
      (target.managed || target.executableRole === "non-executable")
    )
      return {
        status: "unsupported",
        code: target.managed
          ? "managed_target_unsupported"
          : "target_role_unsupported",
        reason: "Zword provider requires a native executable PE image.",
        diagnostics,
      };
    if (!ZWORD_SUPPORTED_ARCHITECTURES.has(target.architecture))
      return {
        status: "unsupported",
        code: "architecture_unsupported",
        reason: `Architecture ${target.architecture} is not enabled for the Zword provider.`,
        diagnostics,
      };
    return { status: "supported", code: null, reason: null, diagnostics };
  }

  async resolveAnalysisProfile(
    _target: BinaryTarget,
    options?: AnalysisProfileResolutionOptions,
  ) {
    const config = readZwordConfiguration(this.#environment, this.#platform);
    if (!config.ok)
      return err(
        new ProviderAdapterError(
          ZWORD_PROVIDER_ID,
          "resolve_analysis_profile",
          {
            userMessage: `${config.error.reason} ${config.error.remediation}`,
          },
        ),
      );
    try {
      const snapshot = await runOwnedCommand(
        {
          command: config.value.command,
          arguments: ["--version"],
          hostEnvironment: this.#environment,
          expectedCommand: null,
          runId: randomUUID(),
        },
        {
          timeoutMs: 15_000,
          diagnosticBytes: { stdout: 4096, stderr: 4096 },
        },
        { signal: options?.signal },
      );
      if (snapshot.exitCode !== 0)
        return err(
          new ProviderAdapterError(
            ZWORD_PROVIDER_ID,
            "resolve_analysis_profile",
            {
              capturedOutput: capturedProviderOutput(snapshot),
              userMessage: "Zword --version exited with a non-zero status.",
            },
          ),
        );
      const versionLine = snapshot.stdout.text.trim();
      const match = ZWORD_VERSION_PATTERN.exec(versionLine);
      if (match === null)
        return err(
          new ProviderAdapterError(
            ZWORD_PROVIDER_ID,
            "resolve_analysis_profile",
            {
              diagnostics: { stdout: versionLine.slice(0, 200) },
              userMessage:
                "Could not parse Zword version output. Check REA_ZWORD_COMMAND points to zword.",
            },
          ),
        );
      const version = match[1]!;
      const exeBytes = await readFile(config.value.command);
      const sha256 = sha256Hex(exeBytes);
      const verified = version === ZWORD_VERIFIED_VERSION;
      return ok({
        releaseVerification: {
          status: verified ? ("verified" as const) : ("unverified" as const),
          basis: "reported_version" as const,
          reported_version: version,
          verified_version: ZWORD_VERIFIED_VERSION,
          explanation: ZWORD_RELEASE_VERIFICATION_EXPLANATION,
          remediation: verified ? null : ZWORD_UNVERIFIED_VERSION_REMEDIATION,
        },
        profile: createAnalysisProfile(
          { ...ZWORD_PROVIDER_IDENTITY, version },
          {
            command: config.value.command,
            mcp_command: config.value.mcpCommand,
            build: versionLine,
            sha256,
            transport: "zword-mcp-stdio",
            cache_policy: "live",
            persistent_store: config.value.storeDir !== null,
            symbol_path: config.value.symbolPath,
            max_concurrency: config.value.maxConcurrency,
            value_flow: "explicitly-unavailable-v1",
          },
        ),
      });
    } catch (cause: unknown) {
      if (cause instanceof OwnedCommandFailure)
        return err(
          classifyProviderFailure(
            cause,
            zwordCommandDialect("resolve_analysis_profile"),
          ),
        );
      if (options?.signal?.aborted)
        return err(cancelledBy("zword:profile", options.signal));
      return err(
        new ProviderAdapterError(
          ZWORD_PROVIDER_ID,
          "resolve_analysis_profile",
          {
            cause,
            userMessage: `Could not verify Zword installation: ${errorMessage(cause)}`,
          },
        ),
      );
    }
  }

  hasPendingOwnedResources(): boolean {
    for (const session of this.#sessions) {
      if (session.hasPendingCleanup) return true;
    }
    return false;
  }

  async closeOwnedResources() {
    let firstError: unknown;
    for (const session of [...this.#sessions]) {
      const closed = await session.close();
      if (closed.ok) this.#sessions.delete(session);
      else firstError ??= closed.error;
    }
    if (firstError !== undefined)
      return err(
        firstError instanceof Error
          ? (firstError as never)
          : new ProviderAdapterError(ZWORD_PROVIDER_ID, "close", {
              cause: firstError,
            }),
      );
    return ok(null);
  }

  createClient(
    target: BinaryTarget,
    profile?: AnalysisProfileCommitment,
  ): AnalysisClient {
    const config = readZwordConfiguration(this.#environment, this.#platform);
    if (!config.ok)
      return {
        execute: async (operation) =>
          err(
            new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
              userMessage: `${config.error.reason} ${config.error.remediation}`,
            }),
          ),
        close: async () => ok(null),
      };
    if (profile === undefined || profile.provider.id !== ZWORD_PROVIDER_ID)
      throw new Error("Zword requires its resolved analysis profile.");
    const session = new ZwordMcpSession(
      target,
      config.value as ZwordConfiguration,
      this.#environment,
    );
    this.#sessions.add(session);
    const client = new ZwordSessionClient(target, profile, session, {
      regexMatchingDeadline: this.#deadline,
      regexWorkerHeapRequest: this.#heapRequest,
      prepareBudgetMs: config.value.prepareBudgetMs,
    });
    const originalClose = client.close.bind(client);
    client.close = async () => {
      const closed = await originalClose();
      if (closed.ok) this.#sessions.delete(session);
      return closed;
    };
    return client;
  }
}
