import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { DEFAULT_REGEX_MATCHING_DEADLINE } from "../config/regexMatchingDeadline.js";
import { DEFAULT_REGEX_WORKER_HEAP_REQUEST } from "../config/regexWorkerHeapRequest.js";
import { createAnalysisProfile } from "../domain/analysisProfile.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { ProviderCleanupError } from "../domain/providerCleanupError.js";
import { err, ok, type Result } from "../domain/result.js";
import type { AnalysisError } from "../domain/analysisErrorBase.js";
import { readZwordConfiguration } from "./ZwordConfiguration.js";
import type { ZwordMcpRunner } from "./ZwordMcpSession.js";
import { ZwordProvider } from "./ZwordProvider.js";
import {
  ZWORD_OPERATIONS,
  ZWORD_PROVIDER_IDENTITY,
} from "./ZwordProviderMetadata.js";
import { ZwordSessionClient } from "./ZwordSessionClient.js";

const SAMPLE_TARGET: BinaryTarget = {
  path: "C:\\samples\\app.exe",
  sha256: "a".repeat(64),
  kind: "executable",
  format: "pe",
  architecture: "x86_64",
  managed: false,
} as BinaryTarget;

const SAMPLE_PROFILE = createAnalysisProfile(
  { ...ZWORD_PROVIDER_IDENTITY, version: "0.2.7" },
  { command: "C:\\zword\\zword.exe" },
);

const tempDirs: string[] = [];
afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

const makeFakeExeDir = (includeMcp: boolean): string => {
  const dir = mkdtempSync(join(tmpdir(), "rea-zword-test-"));
  tempDirs.push(dir);
  writeFileSync(
    join(dir, process.platform === "win32" ? "zword.exe" : "zword"),
    "stub",
    {
      mode: 0o755,
    },
  );
  if (includeMcp) {
    writeFileSync(
      join(dir, process.platform === "win32" ? "zword-mcp.exe" : "zword-mcp"),
      "stub",
      { mode: 0o755 },
    );
  }
  return dir;
};

const createMockRunner = (
  options: {
    failCloseOnce?: boolean;
    delayMs?: number;
  } = {},
): ZwordMcpRunner & { closedCount: number } => {
  let pendingCleanup = false;
  let closedCount = 0;
  let failedOnce = false;
  return {
    get closedCount() {
      return closedCount;
    },
    get hasPendingCleanup() {
      return pendingCleanup;
    },
    async ensureReady() {
      return ok(SAMPLE_TARGET.sha256);
    },
    async callTool(_op, toolName, args, callOpts) {
      if (options.delayMs) {
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, options.delayMs);
          callOpts?.signal?.addEventListener(
            "abort",
            () => {
              clearTimeout(timer);
              resolve();
            },
            { once: true },
          );
        });
      }
      if (callOpts?.signal?.aborted) {
        return err(
          new ProviderCleanupError("zword", ["mock"], { reason: "aborted" }),
        );
      }
      let reply: Record<string, JsonValue>;
      switch (toolName) {
        case "prepare_binary":
          reply = { status: "ready" };
          break;
        case "list_functions":
          reply = {
            functions: [
              { address: "0x140001000", name: "main", end: "0x140001040" },
              { address: "0x140001050", name: "helper", end: "0x140001070" },
            ],
            next_offset: null,
            index: { discovery_status: "complete" },
          };
          break;
        case "function_at":
          reply = {
            function: {
              address: String(args.address),
              name: String(args.address) === "0x140001000" ? "main" : "helper",
            },
          };
          break;
        case "decompile":
          reply = {
            address: String(args.address),
            status: "complete",
            complete_text: true,
            pseudocode: "int main() { return helper(); }\n",
            decompilation: {
              artifact_id: "dec-1",
              graph_artifact_id: "graph-1",
              status: "complete",
            },
          };
          break;
        case "read_pinned_function":
          reply = {
            blocks: [
              {
                start: "0x140001000",
                successors: [],
                instructions: [
                  {
                    address: "0x140001000",
                    bytes: "e84b000000",
                    text: "call 0x140001050",
                    size: 5,
                  },
                  {
                    address: "0x140001005",
                    bytes: "c3",
                    text: "ret",
                    size: 1,
                  },
                ],
              },
            ],
          };
          break;
        case "callers":
          reply = {
            status: "partial",
            callers: [{ address: "0x140001000", name: "main", via: "call" }],
          };
          break;
        case "callees":
          reply = {
            status: "complete",
            callees: [{ address: "0x140001050", name: "helper", via: "call" }],
          };
          break;
        case "xrefs":
          reply = {
            status: "partial",
            references: [
              {
                source: "0x140001000",
                kind: "call",
                function: { address: "0x140001000", name: "main" },
              },
            ],
          };
          break;
        case "search_strings":
          reply = {
            status: "complete",
            strings: [
              {
                address: null,
                text: "DOS header",
                encoding: "ascii",
                byte_length: 10,
              },
              {
                address: "0x140002000",
                text: "hello world",
                encoding: "ascii",
                byte_length: 11,
                nul_terminated: true,
              },
            ],
            next_offset: null,
          };
          break;
        case "read_native_bytes":
          reply = {
            address: String(args.address),
            data_base64: Buffer.from([0x48, 0x89, 0xe5, 0xc3]).toString(
              "base64",
            ),
            file_offset: 1024,
          };
          break;
        default:
          throw new Error(`Unexpected tool ${toolName}`);
      }
      return ok(reply);
    },
    async close(): Promise<Result<null, AnalysisError>> {
      closedCount += 1;
      if (options.failCloseOnce && !failedOnce) {
        failedOnce = true;
        pendingCleanup = true;
        return err(
          new ProviderCleanupError("zword", ["store"], {
            reason: "busy",
          }),
        );
      }
      pendingCleanup = false;
      return ok(null);
    },
  };
};

describe("ZwordProvider", () => {
  it("reports unavailability when REA_ZWORD_COMMAND is unset, relative, or missing sibling zword-mcp", () => {
    const unset = new ZwordProvider({});
    expect(unset.inspectAvailability().status).toBe("unavailable");
    expect(unset.inspectAvailability().code).toBe("not_configured");

    const rel = new ZwordProvider({ REA_ZWORD_COMMAND: "zword.exe" });
    expect(rel.inspectAvailability().code).toBe("open_options_invalid");

    const dir = makeFakeExeDir(false);
    const exe = join(dir, process.platform === "win32" ? "zword.exe" : "zword");
    const missingMcp = readZwordConfiguration(
      { REA_ZWORD_COMMAND: exe },
      process.platform,
    );
    expect(missingMcp.ok).toBe(false);
    if (!missingMcp.ok)
      expect(missingMcp.error.code).toBe("executable_missing");
  });

  it("checks native format, managed PE exclusion, and multi-arch support", () => {
    const provider = new ZwordProvider({});
    expect(provider.inspectTargetSupport(SAMPLE_TARGET).status).toBe(
      "supported",
    );
    expect(
      provider.inspectTargetSupport({ ...SAMPLE_TARGET, architecture: "arm64" })
        .status,
    ).toBe("supported");
    expect(
      provider.inspectTargetSupport({ ...SAMPLE_TARGET, managed: true }).status,
    ).toBe("unsupported");
    expect(
      provider.inspectTargetSupport({
        ...SAMPLE_TARGET,
        format: "zip" as never,
      }).status,
    ).toBe("unsupported");
    expect(provider.capabilities().map((c) => c.operation)).toEqual(
      ZWORD_OPERATIONS,
    );
  });

  it("answers health and list_documents after session readiness", async () => {
    const runner = createMockRunner();
    const client = new ZwordSessionClient(
      SAMPLE_TARGET,
      SAMPLE_PROFILE,
      runner,
      {
        regexMatchingDeadline: DEFAULT_REGEX_MATCHING_DEADLINE,
        regexWorkerHeapRequest: DEFAULT_REGEX_WORKER_HEAP_REQUEST,
        prepareBudgetMs: 10_000,
      },
    );
    const health = await client.execute("health", {});
    expect(health.ok).toBe(true);
    const docs = await client.execute("list_documents", {});
    expect(docs.ok).toBe(true);
    if (docs.ok) expect(docs.value.result).toEqual([SAMPLE_TARGET.path]);
  });

  it("rejects calls referencing a different document", async () => {
    const runner = createMockRunner();
    const client = new ZwordSessionClient(
      SAMPLE_TARGET,
      SAMPLE_PROFILE,
      runner,
      {
        regexMatchingDeadline: DEFAULT_REGEX_MATCHING_DEADLINE,
        regexWorkerHeapRequest: DEFAULT_REGEX_WORKER_HEAP_REQUEST,
        prepareBudgetMs: 10_000,
      },
    );
    const res = await client.execute("list_procedures", {
      document: "C:\\other\\file.exe",
    });
    expect(res.ok).toBe(false);
  });

  it("executes all 14 native operations over the Zword MCP runner", async () => {
    const runner = createMockRunner();
    const client = new ZwordSessionClient(
      SAMPLE_TARGET,
      SAMPLE_PROFILE,
      runner,
      {
        regexMatchingDeadline: DEFAULT_REGEX_MATCHING_DEADLINE,
        regexWorkerHeapRequest: DEFAULT_REGEX_WORKER_HEAP_REQUEST,
        prepareBudgetMs: 10_000,
      },
    );
    expect((await client.execute("list_documents", {})).ok).toBe(true);
    const procs = await client.execute("list_procedures", {});
    expect(procs.ok).toBe(true);
    if (procs.ok) expect(procs.value.result).toHaveLength(2);

    const searched = await client.execute("search_procedures", {
      pattern: "help",
      mode: "literal",
      case_sensitive: false,
    });
    expect(searched.ok).toBe(true);
    if (searched.ok) expect(searched.value.result).toHaveLength(1);

    expect(
      (await client.execute("procedure_address", { procedure: "main" })).ok,
    ).toBe(true);
    expect(
      (await client.execute("address_name", { address: "0x140001000" })).ok,
    ).toBe(true);
    expect(
      (await client.execute("procedure_pseudo_code", { procedure: "main" })).ok,
    ).toBe(true);
    const asm = await client.execute("procedure_assembly", {
      procedure: "0x140001000",
    });
    expect(asm.ok).toBe(true);
    if (asm.ok) expect(String(asm.value.result)).toContain("call 0x140001050");

    expect(
      (await client.execute("procedure_callers", { procedure: "helper" })).ok,
    ).toBe(true);
    expect(
      (await client.execute("procedure_callees", { procedure: "main" })).ok,
    ).toBe(true);
    expect((await client.execute("xrefs", { address: "0x140001050" })).ok).toBe(
      true,
    );

    const strings = await client.execute("list_strings", {});
    expect(strings.ok).toBe(true);
    if (strings.ok) expect(strings.value.result).toHaveLength(1);

    const sSearch = await client.execute("search_strings", {
      pattern: "hello",
      mode: "literal",
      case_sensitive: false,
    });
    expect(sSearch.ok).toBe(true);

    const bytes = await client.execute("read_bytes", {
      address: "0x140001000",
      length: 4,
    });
    expect(bytes.ok).toBe(true);
    if (bytes.ok)
      expect((bytes.value.result as { bytes_hex: string }).bytes_hex).toBe(
        "4889e5c3",
      );

    const dossier = await client.execute("analyze_function", {
      procedure: "main",
    });
    expect(dossier.ok).toBe(true);
  });

  it("cancels queued calls immediately without waiting for active work", async () => {
    const controller = new AbortController();
    controller.abort(new Error("caller cancelled"));
    const runner = createMockRunner({ delayMs: 200 });
    const client = new ZwordSessionClient(
      SAMPLE_TARGET,
      SAMPLE_PROFILE,
      runner,
      {
        regexMatchingDeadline: DEFAULT_REGEX_MATCHING_DEADLINE,
        regexWorkerHeapRequest: DEFAULT_REGEX_WORKER_HEAP_REQUEST,
        prepareBudgetMs: 10_000,
      },
    );
    const started = Date.now();
    const res = await client.execute(
      "list_procedures",
      {},
      { signal: controller.signal },
    );
    expect(res.ok).toBe(false);
    expect(Date.now() - started).toBeLessThan(150);
  });

  it("rejects calls after close and delegates session cleanup", async () => {
    const runner = createMockRunner();
    const client = new ZwordSessionClient(
      SAMPLE_TARGET,
      SAMPLE_PROFILE,
      runner,
      {
        regexMatchingDeadline: DEFAULT_REGEX_MATCHING_DEADLINE,
        regexWorkerHeapRequest: DEFAULT_REGEX_WORKER_HEAP_REQUEST,
        prepareBudgetMs: 10_000,
      },
    );
    const closed = await client.close();
    expect(closed.ok).toBe(true);
    expect(runner.closedCount).toBe(1);
    const after = await client.execute("list_documents", {});
    expect(after.ok).toBe(false);
  });

  it("tracks pending cleanup until a retry succeeds", async () => {
    const runner = createMockRunner({ failCloseOnce: true });
    const client = new ZwordSessionClient(
      SAMPLE_TARGET,
      SAMPLE_PROFILE,
      runner,
      {
        regexMatchingDeadline: DEFAULT_REGEX_MATCHING_DEADLINE,
        regexWorkerHeapRequest: DEFAULT_REGEX_WORKER_HEAP_REQUEST,
        prepareBudgetMs: 10_000,
      },
    );
    const first = await client.close();
    expect(first.ok).toBe(false);
    expect(client.pendingCommandStops()).toHaveLength(1);
    const second = await client.close();
    expect(second.ok).toBe(true);
    expect(client.pendingCommandStops()).toHaveLength(0);
  });
});
