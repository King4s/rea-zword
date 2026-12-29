import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import { DEFAULT_REGEX_MATCHING_DEADLINE } from "../config/regexMatchingDeadline.js";
import { DEFAULT_REGEX_WORKER_HEAP_REQUEST } from "../config/regexWorkerHeapRequest.js";
import type { AnalysisError } from "../domain/analysisErrorBase.js";
import { createAnalysisProfile } from "../domain/analysisProfile.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { ProviderCleanupError } from "../domain/providerCleanupError.js";
import { err, ok, type Result } from "../domain/result.js";
import { readZwordConfiguration } from "./ZwordConfiguration.js";
import { inspectZwordProvider } from "./ZwordDoctor.js";
import type { ZwordMcpRunner } from "./ZwordMcpSession.js";
import { ZwordProvider } from "./ZwordProvider.js";
import {
  ZWORD_OPERATIONS,
  ZWORD_PROVIDER_IDENTITY,
} from "./ZwordProviderMetadata.js";
import { ZwordSessionClient } from "./ZwordSessionClient.js";

const SAMPLE_TARGET = {
  path: "C:\\samples\\app.exe",
  sha256: "a".repeat(64),
  kind: "executable",
  format: "pe",
  architecture: "x86_64",
  managed: false,
} as Extract<BinaryTarget, { format: "pe" }>;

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
    { mode: 0o755 },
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

interface MockAnnotation {
  kind: string;
  key: string;
  value: string;
}

const createMockRunner = (
  options: {
    failCloseOnce?: boolean;
    delayMs?: number;
  } = {},
): ZwordMcpRunner & {
  closedCount: number;
  calls: { tool: string; args: Readonly<Record<string, JsonValue>> }[];
} => {
  let pendingCleanup = false;
  let closedCount = 0;
  let failedOnce = false;
  let revision = 1;
  const annotations: MockAnnotation[] = [
    { kind: "global_name", key: "0x140002000", value: "g_greeting" },
  ];
  const calls: { tool: string; args: Readonly<Record<string, JsonValue>> }[] =
    [];

  return {
    storeDir: "C:\\zword-data\\store",
    isPersistentStore: true,
    get calls() {
      return calls;
    },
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
      calls.push({ tool: toolName, args });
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
        case "analyze_function":
          reply = {
            artifact_id: "graph-fast-1",
            block_count: 1,
            instruction_count: 2,
            status: "complete",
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
        case "read_pinned_function": {
          const offset = Number(args.offset ?? 0);
          reply =
            offset === 0
              ? {
                  blocks: [
                    {
                      start: "0x140001000",
                      successors: ["0x140001005"],
                      instructions: [
                        {
                          address: "0x140001000",
                          bytes: "e84b000000",
                          text: "call 0x140001050",
                          size: 5,
                        },
                      ],
                    },
                  ],
                  next_offset: 1,
                }
              : {
                  blocks: [
                    {
                      start: "0x140001005",
                      successors: [],
                      instructions: [
                        {
                          address: "0x140001005",
                          bytes: "c3",
                          text: "ret",
                          size: 1,
                        },
                      ],
                    },
                  ],
                  next_offset: null,
                };
          break;
        }
        case "read_function_data_references":
          reply = {
            blocks: [
              {
                address: "0x140001000",
                references: [
                  {
                    source: "0x140001000",
                    target: "0x140002000",
                    kind: "data_address",
                  },
                ],
              },
            ],
            next_offset: null,
          };
          break;
        case "callers": {
          const offset = Number(args.offset ?? 0);
          reply =
            offset === 0
              ? {
                  status: "partial",
                  callers: [
                    { address: "0x140001000", name: "main", via: "call" },
                  ],
                  next_offset: 1,
                }
              : {
                  status: "partial",
                  callers: [
                    { address: "0x140001080", name: "entry", via: "call" },
                  ],
                  next_offset: null,
                };
          break;
        }
        case "callees":
          reply = {
            status: "complete",
            callees: [{ address: "0x140001050", name: "helper", via: "call" }],
            next_offset: null,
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
            next_offset: null,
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
        case "read_native_bytes": {
          const len = Number(args.length ?? 4);
          reply = {
            address: String(args.address),
            data_base64: Buffer.alloc(len, 0x90).toString("base64"),
            file_offset: 1024,
          };
          break;
        }
        case "inspect_artifact":
          reply = {
            observed: {
              image: {
                architecture: "x86_64",
                entry: "0x140001000",
                format: "pe",
                image_base: "0x140000000",
                segments: [
                  {
                    name: ".text",
                    address: "0x140001000",
                    file_offset: 1024,
                    file_size: 4096,
                    memory_size: 4096,
                    readable: true,
                    writable: false,
                    executable: true,
                  },
                ],
              },
            },
          };
          break;
        case "search_bytes":
          reply = {
            hits: [
              {
                address: "0x140001000",
                bytes: "e8 4b 00 00 00",
                file_offset: 1024,
                section: ".text",
                function: { address: "0x140001000", name: "main" },
              },
            ],
            next_cursor: null,
          };
          break;
        case "annotations": {
          const filterAddr =
            typeof args.address === "string" ? args.address : undefined;
          const entries =
            filterAddr === undefined
              ? annotations
              : annotations.filter((a) => a.key === filterAddr);
          reply = {
            status: "complete",
            revision,
            entries: entries.map((e) => ({ ...e })),
            next_offset: null,
          };
          break;
        }
        case "annotate": {
          const edits = (args.edits as Record<string, JsonValue>[]) ?? [];
          for (const edit of edits) {
            const addr = String(edit.address);
            const kind = String(edit.kind);
            const idx = annotations.findIndex(
              (a) => a.key === addr && a.kind === kind,
            );
            if (edit.op === "remove") {
              if (idx !== -1) annotations.splice(idx, 1);
            } else {
              const entry = { kind, key: addr, value: String(edit.value) };
              if (idx !== -1) annotations[idx] = entry;
              else annotations.push(entry);
            }
          }
          revision += 1;
          reply = { status: "applied", revision };
          break;
        }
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
          new ProviderCleanupError("zword", ["store"], { reason: "busy" }),
        );
      }
      pendingCleanup = false;
      return ok(null);
    },
  };
};

describe("ZwordProvider", () => {
  it("reports unavailability when REA_ZWORD_COMMAND is unset, relative, or missing sibling zword-mcp", async () => {
    const unset = new ZwordProvider({});
    expect(unset.inspectAvailability().status).toBe("unavailable");
    expect(unset.inspectAvailability().code).toBe("not_configured");

    const doctorUnset = await inspectZwordProvider({}, process.platform);
    expect(doctorUnset.available).toBe(false);
    expect(doctorUnset.configured).toBe(false);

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
    expect(ZWORD_OPERATIONS).toHaveLength(27);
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

  it("executes all 20 native operations with pagination, chunking, call_destination, and rich dossier", async () => {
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

    // call_destination passes assume_entry: true
    const callDest = await client.execute("procedure_pseudo_code", {
      procedure: "0x140001090",
      analysis: "call_destination",
    });
    expect(callDest.ok).toBe(true);
    expect(
      runner.calls.some(
        (c) => c.tool === "decompile" && c.args.assume_entry === true,
      ),
    ).toBe(true);

    // procedure_assembly uses fast analyze_function + full paged read_pinned_function
    const asm = await client.execute("procedure_assembly", {
      procedure: "0x140001000",
    });
    expect(asm.ok).toBe(true);
    if (asm.ok) {
      expect(String(asm.value.result)).toContain("call 0x140001050");
      expect(String(asm.value.result)).toContain("ret");
    }
    expect(runner.calls.some((c) => c.tool === "analyze_function")).toBe(true);

    // Paginated callers (2 pages -> 2 entries)
    const callers = await client.execute("procedure_callers", {
      procedure: "helper",
    });
    expect(callers.ok).toBe(true);
    if (callers.ok) expect(callers.value.result).toHaveLength(2);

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

    // Chunked read_bytes (> 4096 bytes)
    const bytes = await client.execute("read_bytes", {
      address: "0x140001000",
      length: 5000,
    });
    expect(bytes.ok).toBe(true);
    if (bytes.ok) {
      const b = bytes.value.result as {
        returned_bytes: number;
        complete: boolean;
      };
      expect(b.returned_bytes).toBe(5000);
      expect(b.complete).toBe(true);
    }

    // Editable annotations CRUD + list_names
    const setName = await client.execute("set_address_name", {
      address: "0x140001000",
      name: "app_main",
    });
    expect(setName.ok && setName.value.result === true).toBe(true);
    const names = await client.execute("list_names", {});
    expect(names.ok).toBe(true);
    if (names.ok) {
      const rows = names.value.result as { address: string; value: string }[];
      expect(rows.some((r) => r.value === "app_main")).toBe(true);
      expect(rows.some((r) => r.value === "g_greeting")).toBe(true);
    }

    const setCmt = await client.execute("set_comment", {
      address: "0x140001000",
      comment: "Entry comment",
    });
    expect(setCmt.ok && setCmt.value.result === true).toBe(true);
    const readCmt = await client.execute("comment", { address: "0x140001000" });
    expect(readCmt.ok && readCmt.value.result === "Entry comment").toBe(true);

    const setInline = await client.execute("set_inline_comment", {
      address: "0x140001005",
      comment: "Returns status",
    });
    expect(setInline.ok && setInline.value.result === true).toBe(true);
    const readInline = await client.execute("inline_comment", {
      address: "0x140001005",
    });
    expect(readInline.ok && readInline.value.result === "Returns status").toBe(
      true,
    );

    // Rich analyze_function dossier
    const dossier = await client.execute("analyze_function", {
      procedure: "0x140001000",
    });
    expect(dossier.ok).toBe(true);
    if (dossier.ok) {
      const d = dossier.value.result as {
        basic_blocks: unknown[];
        outgoing_references: unknown[];
        referenced_strings: unknown[];
        referenced_names: unknown[];
        comments: unknown[];
      };
      expect(d.basic_blocks).toHaveLength(2);
      expect(d.outgoing_references).toHaveLength(1);
      expect(d.referenced_strings).toHaveLength(1);
      expect(d.referenced_names).toHaveLength(1);
      expect(d.comments).toHaveLength(2);
    }

    // New 7 operations (20 -> 27)
    const segs = await client.execute("list_segments", {});
    expect(segs.ok).toBe(true);
    if (segs.ok) expect(segs.value.result).toHaveLength(1);

    const overview = await client.execute("read_binary_inventory_summary", {});
    expect(overview.ok).toBe(true);
    if (overview.ok) {
      const o = overview.value.result as {
        segment_count: number;
        procedure_count: number;
        string_count: number;
      };
      expect(o.segment_count).toBe(1);
      expect(o.procedure_count).toBe(2);
      expect(o.string_count).toBe(1);
    }

    const foundBytes = await client.execute("search_bytes", {
      pattern: "e8 4b ?? ?? ??",
    });
    expect(foundBytes.ok).toBe(true);
    if (foundBytes.ok) {
      const b = foundBytes.value.result as {
        matches: unknown[];
        complete: boolean;
      };
      expect(b.matches).toHaveLength(1);
      expect(b.complete).toBe(true);
    }

    const foff = await client.execute("address_to_file_offset", {
      address: "0x140001000",
    });
    expect(foff.ok).toBe(true);
    if (foff.ok)
      expect((foff.value.result as { file_offset: number }).file_offset).toBe(
        1024,
      );

    const containing = await client.execute("resolve_containing_procedure", {
      address: "0x140001005",
    });
    expect(containing.ok).toBe(true);
    if (containing.ok)
      expect((containing.value.result as { found: boolean }).found).toBe(true);

    const info = await client.execute("procedure_info", {
      procedure: "0x140001000",
    });
    expect(info.ok).toBe(true);
    if (info.ok)
      expect(
        (info.value.result as { basicblock_count: number }).basicblock_count,
      ).toBe(1);

    const annBatch = await client.execute("annotate_native_function", {
      procedure: "0x140001000",
      name: "app_entry",
      comment: "Atomic comment",
      inline_comment: "Atomic inline",
    });
    expect(annBatch.ok).toBe(true);
    if (annBatch.ok) {
      const a = annBatch.value.result as {
        annotations: {
          name: string;
          comment: string | null;
          inline_comment: string | null;
        };
      };
      expect(a.annotations.name).toBe("app_entry");
      expect(a.annotations.comment).toBe("Atomic comment");
      expect(a.annotations.inline_comment).toBe("Atomic inline");
    }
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
