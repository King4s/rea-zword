import { randomUUID } from "node:crypto";
import { mkdir, rm } from "node:fs/promises";
import { join } from "node:path";

import { SdkError, SdkErrorCode } from "@modelcontextprotocol/client";
import { z } from "zod";

import type { AnalysisError } from "../domain/analysisErrorBase.js";
import {
  AnalysisCancelledError,
  AnalysisResourceConstraintError,
  AnalysisTimeoutError,
  cancelledBy,
  carriedReason,
  isAborted,
} from "../domain/analysisErrorCore.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { ownedJsonObjectSchema } from "../domain/jsonValue.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import { ProviderCleanupError } from "../domain/providerCleanupError.js";
import { err, ok, type Result } from "../domain/result.js";
import { errorMessage } from "../kernel/errorMessage.js";
import { capturedProviderOutput } from "../process/capturedProviderOutput.js";
import {
  OwnedCommandFailure,
  runOwnedCommand,
} from "../process/OwnedCommand.js";
import { OwnedMcpStdioTransport } from "../process/OwnedMcpStdioTransport.js";
import { spawnOwnedProviderProcess } from "../process/ProviderProcess.js";
import { snapshotEnvironment } from "../process/snapshotEnvironment.js";
import {
  classifyProviderFailure,
  type ProviderFailureDialect,
} from "../providers/classifyProviderFailure.js";
import {
  decodeMcpJsonText,
  mcpTextBlocks,
  mcpToolResultSchema,
} from "../providers/McpToolResult.js";
import { StructuredContentMcpClient } from "../providers/StructuredContentMcpClient.js";
import {
  ZWORD_IMPORT_OUTPUT_BYTES,
  ZWORD_MAX_MCP_FRAME_BYTES,
  type ZwordConfiguration,
} from "./ZwordConfiguration.js";
import {
  rwCanDispatchReader,
  rwCanDispatchWriter,
  rwFinish,
  rwStartReader,
  rwStartWriter,
} from "./zwordKernel.js";
import { ZWORD_PROVIDER_ID } from "./ZwordProviderMetadata.js";

const STDERR_TAIL_BYTES = 16_384;
const PREPARING_POLL_BACKOFF_MS = 100;

const importReplySchema = z.object({
  binary_id: z.string().regex(/^[0-9a-f]{64}$/iu),
  size: z.number().int().nonnegative().optional(),
});

export interface ZwordCallOptions {
  readonly signal?: AbortSignal | undefined;
  readonly timeoutMs?: number | undefined;
  readonly pollPreparing?: boolean | undefined;
  /** Serialize exclusively against in-flight reads (used for mutations like annotate). */
  readonly exclusive?: boolean | undefined;
}

export interface ZwordMcpRunner {
  ensureReady(
    operation: string,
    signal?: AbortSignal,
  ): Promise<Result<string, AnalysisError>>;
  callTool(
    operation: string,
    toolName: string,
    args: Readonly<Record<string, JsonValue>>,
    options?: ZwordCallOptions,
  ): Promise<Result<Record<string, JsonValue>, AnalysisError>>;
  close(): Promise<Result<null, AnalysisError>>;
  readonly hasPendingCleanup: boolean;
  readonly storeDir?: string | null;
  readonly isPersistentStore?: boolean;
}

export const zwordCommandDialect = (
  operation: string,
): ProviderFailureDialect => ({
  providerId: ZWORD_PROVIDER_ID,
  operation,
  recognise: (cause, details) => {
    if (!(cause instanceof OwnedCommandFailure)) return undefined;
    const captured =
      cause.snapshot === null
        ? details.capturedOutput
        : capturedProviderOutput(cause.snapshot);
    const merged =
      captured === undefined
        ? details
        : { ...details, capturedOutput: captured };
    if (cause.reason === "timeout")
      return new AnalysisTimeoutError(operation, 0, {
        ...merged,
        cause,
        userMessage: `Zword ${operation} timed out: ${cause.message}`,
      });
    if (cause.reason === "cancelled") {
      const { cause: _cause, ...cancelDetails } = merged;
      return cancelledBy(
        operation,
        carriedReason(cause.cancellation?.reason ?? cause),
        cancelDetails,
      );
    }
    if (cause.reason === "output-limit")
      return new AnalysisResourceConstraintError(
        operation,
        "transport",
        `Zword ${operation} exceeded its output limit: ${cause.message}`,
        {},
        {
          cause,
          ...(captured === undefined ? {} : { capturedOutput: captured }),
          retryable: false,
          remediationAction:
            "Reduce the requested output size or retry against a smaller target.",
        },
      );
    return new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
      ...merged,
      cause,
      userMessage: `Zword ${operation} failed: ${cause.message}`,
    });
  },
  unclassified: (cause, details) =>
    new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
      ...details,
      cause,
      userMessage: `Zword ${operation} failed: ${errorMessage(cause)}`,
    }),
});

const parseToolReply = (
  operation: string,
  toolName: string,
  raw: unknown,
): Result<Record<string, JsonValue>, AnalysisError> => {
  const parsed = mcpToolResultSchema.safeParse(raw);
  if (!parsed.success)
    return err(
      new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
        cause: parsed.error,
        userMessage: `Zword MCP tool ${toolName} returned an unexpected response envelope.`,
      }),
    );
  const { isError, structuredContent, content } = parsed.data;
  const blocks = mcpTextBlocks(content);
  if (isError === true)
    return err(
      new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
        diagnostics: {
          tool: toolName,
          reason: blocks.join("\n").slice(0, 2000),
        },
        userMessage: `Zword MCP tool ${toolName} failed: ${blocks.join(" ").slice(0, 500) || "unknown error"}`,
      }),
    );
  if (structuredContent !== undefined) {
    const validated = ownedJsonObjectSchema.safeParse(structuredContent);
    if (!validated.success)
      return err(
        new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
          cause: validated.error,
          userMessage: `Zword MCP tool ${toolName} returned invalid structuredContent.`,
        }),
      );
    return ok(validated.data);
  }
  const text = blocks.length === 1 ? blocks[0] : undefined;
  if (text === undefined)
    return err(
      new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
        userMessage: `Zword MCP tool ${toolName} omitted JSON output.`,
      }),
    );
  const decoded = decodeMcpJsonText(text);
  if (!decoded.ok)
    return err(
      new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
        cause: decoded.error.cause,
        userMessage: `Zword MCP tool ${toolName} returned malformed JSON text.`,
      }),
    );
  const object = ownedJsonObjectSchema.safeParse(decoded.value);
  if (!object.success)
    return err(
      new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
        cause: object.error,
        userMessage: `Zword MCP tool ${toolName} returned a non-object JSON payload.`,
      }),
    );
  return ok(object.data);
};

interface QueuedTask {
  readonly exclusive: boolean;
  readonly run: () => Promise<void>;
}

const waitMs = (ms: number, signal: AbortSignal): Promise<void> =>
  new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });

export class ZwordMcpSession implements ZwordMcpRunner {
  readonly #sessionAbort = new AbortController();
  #storeDir: string | undefined;
  readonly #isPersistentStore: boolean;
  #transport: OwnedMcpStdioTransport | undefined;
  #client: StructuredContentMcpClient | undefined;
  #binaryId: string | undefined;
  #starting: Promise<Result<string, AnalysisError>> | undefined;
  #stderr = Buffer.alloc(0);
  #stderrBytes = 0;
  #closing = false;
  #closed = false;
  #pendingCleanup = false;
  #activeCount = 0;
  #activeExclusive = false;
  readonly #queue: QueuedTask[] = [];

  constructor(
    private readonly target: BinaryTarget,
    private readonly config: ZwordConfiguration,
    private readonly environment: Readonly<NodeJS.ProcessEnv>,
  ) {
    this.#isPersistentStore = config.storeDir !== null;
    if (config.storeDir !== null) this.#storeDir = config.storeDir;
  }

  get hasPendingCleanup(): boolean {
    return this.#pendingCleanup;
  }

  get storeDir(): string | null {
    return this.#storeDir ?? this.config.storeDir;
  }

  get isPersistentStore(): boolean {
    return this.#isPersistentStore;
  }

  #childEnvironment(): Readonly<NodeJS.ProcessEnv> {
    const base = snapshotEnvironment(this.environment, this.config.platform);
    const overrides: NodeJS.ProcessEnv = {};
    if (this.config.stateDir !== null)
      overrides.ZWORD_STATE_DIR = this.config.stateDir;
    if (this.config.symbolPath !== null)
      overrides.ZWORD_SYMBOL_PATH = this.config.symbolPath;
    return Object.keys(overrides).length === 0
      ? base
      : { ...base, ...overrides };
  }

  #retainStderr(chunk: unknown): void {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    this.#stderrBytes += bytes.length;
    if (bytes.length >= STDERR_TAIL_BYTES) {
      this.#stderr = Buffer.from(
        bytes.subarray(bytes.length - STDERR_TAIL_BYTES),
      );
      return;
    }
    const total = this.#stderr.length + bytes.length;
    if (total <= STDERR_TAIL_BYTES) {
      this.#stderr =
        this.#stderr.length === 0
          ? Buffer.from(bytes)
          : Buffer.concat([this.#stderr, bytes], total);
      return;
    }
    const keep = STDERR_TAIL_BYTES - bytes.length;
    const next = Buffer.allocUnsafe(STDERR_TAIL_BYTES);
    this.#stderr.copy(next, 0, this.#stderr.length - keep);
    bytes.copy(next, keep);
    this.#stderr = next;
  }

  async ensureReady(
    operation: string,
    signal?: AbortSignal,
  ): Promise<Result<string, AnalysisError>> {
    if (this.#closing || this.#closed)
      return err(
        new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
          userMessage: "This Zword session is closed.",
        }),
      );
    if (isAborted(signal)) return err(cancelledBy(operation, signal));
    if (this.#binaryId !== undefined && this.#client !== undefined)
      return ok(this.#binaryId);
    this.#starting ??= this.#start(operation).then((result) => {
      if (!result.ok) this.#starting = undefined;
      return result;
    });
    if (signal === undefined) return this.#starting;
    return await new Promise<Result<string, AnalysisError>>((resolve) => {
      const onAbort = () => resolve(err(cancelledBy(operation, signal)));
      signal.addEventListener("abort", onAbort, { once: true });
      void this.#starting!.then((result) => {
        signal.removeEventListener("abort", onAbort);
        if (!signal.aborted) resolve(result);
      });
    });
  }

  async #start(operation: string): Promise<Result<string, AnalysisError>> {
    const startSignal = this.#sessionAbort.signal;
    const storeDir =
      this.config.storeDir ?? join(this.config.storeRoot, randomUUID());
    this.#storeDir = storeDir;
    this.#pendingCleanup = true;
    const childEnv = this.#childEnvironment();
    try {
      await mkdir(this.#isPersistentStore ? storeDir : this.config.storeRoot, {
        recursive: true,
      });
      const importSnapshot = await runOwnedCommand(
        {
          command: this.config.command,
          arguments: ["import", this.target.path, "--store", storeDir],
          hostEnvironment: childEnv,
          expectedCommand: null,
          runId: randomUUID(),
        },
        {
          timeoutMs: this.config.importTimeoutMs,
          diagnosticBytes: {
            stdout: ZWORD_IMPORT_OUTPUT_BYTES,
            stderr: STDERR_TAIL_BYTES,
          },
        },
        { signal: startSignal },
      );
      if (importSnapshot.exitCode !== 0)
        return err(
          new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
            capturedOutput: capturedProviderOutput(importSnapshot),
            userMessage: `Zword failed to import ${this.target.path} (exit ${String(importSnapshot.exitCode)}).`,
          }),
        );
      const parsedImport = importReplySchema.safeParse(
        JSON.parse(importSnapshot.stdout.text.trim()),
      );
      if (!parsedImport.success)
        return err(
          new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
            cause: parsedImport.error,
            userMessage: "Zword import did not return a valid binary_id.",
          }),
        );
      const binaryId = parsedImport.data.binary_id.toLowerCase();
      if (binaryId !== this.target.sha256.toLowerCase())
        return err(
          new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
            diagnostics: {
              expected_sha256: this.target.sha256.toLowerCase(),
              imported_binary_id: binaryId,
            },
            userMessage:
              "Zword imported bytes whose SHA-256 binary_id does not match the opened target.",
          }),
        );

      const mcpArgs = [
        "--store",
        storeDir,
        "--tools",
        "all",
        "--jobs",
        String(this.config.maxConcurrency),
        "--structured-content",
        "--no-local-session",
        ...(this.config.symbolPath === null
          ? []
          : ["--symbol-path", this.config.symbolPath]),
      ];

      const transport = new OwnedMcpStdioTransport(
        {
          command: this.config.mcpCommand,
          arguments: mcpArgs,
          hostEnvironment: childEnv,
          expectedCommand: null,
        },
        {
          provider: ZWORD_PROVIDER_ID,
          operation: "zword_mcp_close",
          label: "Zword MCP",
          maxFrameBytes: ZWORD_MAX_MCP_FRAME_BYTES,
          gracefulInputCloseMs: 2_000,
          maxDiagnosticBytes: { stdout: 0, stderr: 0 },
          onStderr: (chunk) => this.#retainStderr(chunk),
          capturedOutput: () => ({
            stdout: "",
            stderr: this.#stderr.toString("utf8"),
            exit_code: null,
            signal: null,
            truncated: this.#stderrBytes > this.#stderr.length,
          }),
        },
        spawnOwnedProviderProcess,
      );
      const client = new StructuredContentMcpClient({
        name: "rea-zword-provider",
        version: "1.0.0",
      });
      this.#transport = transport;
      this.#client = client;
      await client.connect(transport);
      this.#binaryId = binaryId;
      return ok(binaryId);
    } catch (cause: unknown) {
      await this.#cleanupResources();
      if (cause instanceof OwnedCommandFailure)
        return err(
          classifyProviderFailure(cause, zwordCommandDialect(operation)),
        );
      if (startSignal.aborted) return err(cancelledBy(operation, startSignal));
      return err(
        new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
          cause,
          userMessage: `Failed to start Zword MCP session: ${errorMessage(cause)}`,
        }),
      );
    }
  }

  /**
   * Enqueue a tool call with bounded read concurrency and exclusive write barriers.
   * Deadlines start immediately on enqueue and aborted queued calls reject immediately.
   */
  #enqueue<T>(
    operation: string,
    signal: AbortSignal,
    timeoutMs: number,
    exclusive: boolean,
    work: (effectiveSignal: AbortSignal) => Promise<Result<T, AnalysisError>>,
  ): Promise<Result<T, AnalysisError>> {
    if (this.#closing || this.#closed)
      return Promise.resolve(
        err(
          new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
            userMessage: "This Zword session is closed.",
          }),
        ),
      );
    if (signal.aborted)
      return Promise.resolve(err(cancelledBy(operation, signal)));

    return new Promise<Result<T, AnalysisError>>((resolve) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        signal.removeEventListener("abort", onAbort);
        const index = this.#queue.indexOf(task);
        if (index !== -1) this.#queue.splice(index, 1);
        resolve(
          err(
            new AnalysisTimeoutError(operation, timeoutMs, {
              userMessage: `Zword ${operation} exceeded ${String(timeoutMs)} ms deadline.`,
            }),
          ),
        );
      }, timeoutMs);
      const localAbort = new AbortController();
      const onAbort = () => {
        localAbort.abort(signal.reason);
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const index = this.#queue.indexOf(task);
        if (index !== -1) this.#queue.splice(index, 1);
        resolve(err(cancelledBy(operation, signal)));
      };
      signal.addEventListener("abort", onAbort, { once: true });

      const task: QueuedTask = {
        exclusive,
        run: async () => {
          if (settled) return;
          const combined = AbortSignal.any([
            this.#sessionAbort.signal,
            signal,
            localAbort.signal,
          ]);
          try {
            const result = await work(combined);
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              signal.removeEventListener("abort", onAbort);
              resolve(result);
            }
          } catch (cause: unknown) {
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              signal.removeEventListener("abort", onAbort);
              resolve(
                err(
                  classifyProviderFailure(
                    cause,
                    zwordCommandDialect(operation),
                  ),
                ),
              );
            }
          }
        },
      };

      this.#queue.push(task);
      this.#drain();
    });
  }

  #drain(): void {
    while (this.#queue.length > 0) {
      const next = this.#queue[0]!;
      if (next.exclusive) {
        if (
          !rwCanDispatchWriter(
            this.#activeCount,
            this.#activeExclusive,
            this.config.maxConcurrency,
          )
        )
          return;
        this.#queue.shift();
        this.#activeCount = rwStartWriter(
          this.#activeCount,
          this.#activeExclusive,
        );
        this.#activeExclusive = true;
        void next.run().finally(() => {
          this.#activeCount = rwFinish(
            this.#activeCount,
            this.#activeExclusive,
          );
          this.#activeExclusive = false;
          this.#drain();
        });
        return;
      }
      if (
        !rwCanDispatchReader(
          this.#activeCount,
          this.#activeExclusive,
          this.config.maxConcurrency,
        )
      )
        return;
      this.#queue.shift();
      this.#activeCount = rwStartReader(
        this.#activeCount,
        this.#activeExclusive,
        this.config.maxConcurrency,
      );
      void next.run().finally(() => {
        this.#activeCount = rwFinish(this.#activeCount, false);
        this.#drain();
      });
    }
  }

  async callTool(
    operation: string,
    toolName: string,
    args: Readonly<Record<string, JsonValue>>,
    options: ZwordCallOptions = {},
  ): Promise<Result<Record<string, JsonValue>, AnalysisError>> {
    const timeoutMs = options.timeoutMs ?? this.config.operationTimeoutMs;
    const startedAt = Date.now();
    const signal =
      options.signal === undefined
        ? this.#sessionAbort.signal
        : AbortSignal.any([this.#sessionAbort.signal, options.signal]);
    return this.#enqueue(
      operation,
      signal,
      timeoutMs,
      options.exclusive === true,
      async (callSignal) => {
        const ready = await this.ensureReady(operation, callSignal);
        if (!ready.ok) return ready;
        const client = this.#client;
        if (client === undefined)
          return err(
            new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
              userMessage: "Zword MCP client is not connected.",
            }),
          );
        for (;;) {
          const remainingMs = Math.max(
            1_000,
            timeoutMs - (Date.now() - startedAt),
          );
          try {
            const raw = await client.request(
              {
                method: "tools/call",
                params: {
                  name: toolName,
                  arguments: { binary_id: ready.value, ...args },
                },
              },
              { signal: callSignal, timeout: remainingMs },
            );
            const parsed = parseToolReply(operation, toolName, raw);
            if (!parsed.ok) return parsed;
            if (
              options.pollPreparing !== false &&
              parsed.value.status === "preparing" &&
              Date.now() - startedAt < timeoutMs - PREPARING_POLL_BACKOFF_MS
            ) {
              await waitMs(PREPARING_POLL_BACKOFF_MS, callSignal);
              if (callSignal.aborted)
                return err(cancelledBy(operation, callSignal));
              continue;
            }
            return parsed;
          } catch (cause: unknown) {
            if (
              cause instanceof SdkError &&
              cause.code === SdkErrorCode.RequestTimeout
            )
              return err(
                new AnalysisTimeoutError(operation, timeoutMs, {
                  cause,
                  userMessage: `Zword MCP tool ${toolName} timed out after ${String(timeoutMs)} ms.`,
                }),
              );
            if (callSignal.aborted || cause instanceof AnalysisCancelledError)
              return err(cancelledBy(operation, callSignal));
            return err(
              new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
                cause,
                userMessage: `Zword MCP tool ${toolName} failed: ${errorMessage(cause)}`,
              }),
            );
          }
        }
      },
    );
  }

  async #cleanupResources(): Promise<Result<null, AnalysisError>> {
    const failures: unknown[] = [];
    const client = this.#client;
    const transport = this.#transport;
    this.#client = undefined;
    this.#transport = undefined;
    this.#binaryId = undefined;
    if (client !== undefined) {
      try {
        await client.close();
      } catch (cause: unknown) {
        failures.push(cause);
      }
    } else if (transport !== undefined) {
      try {
        await transport.close();
      } catch (cause: unknown) {
        failures.push(cause);
      }
    }
    const storeDir = this.#storeDir;
    if (storeDir !== undefined && !this.#isPersistentStore) {
      try {
        await rm(storeDir, { recursive: true, force: true });
        this.#storeDir = undefined;
        this.#pendingCleanup = false;
      } catch (cause: unknown) {
        this.#pendingCleanup = true;
        failures.push(cause);
      }
    } else {
      this.#pendingCleanup = false;
    }
    if (failures.length === 0) return ok(null);
    return err(
      new ProviderCleanupError(
        ZWORD_PROVIDER_ID,
        storeDir === undefined ? ["zword-mcp"] : ["zword-mcp", storeDir],
        { reason: failures.map((f) => errorMessage(f)).join("; ") },
        {
          cause:
            failures.length === 1 ? failures[0] : new AggregateError(failures),
        },
      ),
    );
  }

  async close(): Promise<Result<null, AnalysisError>> {
    if (this.#closed) return ok(null);
    this.#closing = true;
    this.#sessionAbort.abort(new Error("Zword session closed"));
    const result = await this.#cleanupResources();
    if (result.ok) this.#closed = true;
    return result;
  }
}
