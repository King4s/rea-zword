import type { AnalysisError } from "../domain/analysisErrorBase.js";
import { AnalysisInputError } from "../domain/analysisErrorCore.js";
import type { JsonValue } from "../domain/jsonValue.js";
import {
  byteSearchResultSchema,
  MAX_BYTE_SEARCH_MATCHES,
} from "../domain/native/bytePattern.js";
import { overviewInventoryCoverageSchema } from "../domain/native/inventoryCoverage.js";
import { containingProcedureResolutionSchema } from "../domain/native/nativeObservation.js";
import { procedureInfoSchema } from "../domain/native/procedureInfo.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import { err, ok, type Result } from "../domain/result.js";
import type { AnalysisExecution } from "../ports/AnalysisProvider.js";
import type { ZwordOpsContext } from "./ZwordAnalysisOps.js";
import {
  normalizeZwordAddress,
  zwordAddressString,
  zwordAnalyzeFunctionSchema,
  zwordFunctionAtSchema,
  zwordInspectArtifactSchema,
  zwordProcedureIdentity,
  zwordReadBytesSchema,
  zwordSearchBytesSchema,
} from "./ZwordMappers.js";
import { ZWORD_PROVIDER_ID } from "./ZwordProviderMetadata.js";
import { loadZwordStrings } from "./ZwordStringsOps.js";
import {
  addressInRange,
  boundedPageLimit,
  procedureByteLength,
  segmentEndInclusive,
  validateBytePattern,
} from "./zwordKernel.js";

const DEFAULT_CALL_BUDGET_MS = 20_000;

interface ZwordSegmentInfo {
  readonly name: string;
  readonly start: string;
  readonly end: string;
  readonly length: number;
  readonly readable: boolean | null;
  readonly writable: boolean | null;
  readonly executable: boolean | null;
  readonly imageBase: string | undefined;
}

const fetchImageSegments = async (
  ctx: ZwordOpsContext,
  operation: string,
  signal?: AbortSignal,
): Promise<
  Result<
    {
      readonly imageBase: string | undefined;
      readonly segments: readonly ZwordSegmentInfo[];
      readonly raw: Record<string, JsonValue>;
    },
    AnalysisError
  >
> => {
  const reply = await ctx.runner.callTool(
    operation,
    "inspect_artifact",
    { limit: 64 },
    { signal },
  );
  if (!reply.ok) return reply;
  const parsed = zwordInspectArtifactSchema.safeParse(reply.value);
  if (!parsed.success)
    return err(
      new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
        cause: parsed.error,
        userMessage: "Zword inspect_artifact returned an unexpected schema.",
      }),
    );
  const image = parsed.data.observed?.image;
  const imageBase =
    image?.image_base !== null && image?.image_base !== undefined
      ? (normalizeZwordAddress(image.image_base) ?? image.image_base)
      : undefined;
  const segments: ZwordSegmentInfo[] = (image?.segments ?? []).map((seg) => {
    const start = normalizeZwordAddress(seg.address) ?? seg.address;
    const size = seg.memory_size ?? seg.file_size ?? 0;
    const end =
      start.startsWith("0x") && size > 0
        ? zwordAddressString(segmentEndInclusive(BigInt(start), BigInt(size)))
        : start;
    return {
      name: seg.name,
      start,
      end,
      length: size,
      readable: seg.readable ?? null,
      writable: seg.writable ?? null,
      executable: seg.executable ?? null,
      imageBase,
    };
  });
  return ok({ imageBase, segments, raw: reply.value });
};

export const executeZwordListSegments = async (
  ctx: ZwordOpsContext,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const loaded = await fetchImageSegments(ctx, "list_segments", signal);
  if (!loaded.ok) return loaded;
  const rows = loaded.value.segments.map((seg) => ({
    name: seg.name,
    start: seg.start,
    end: seg.end,
    readable: seg.readable,
    writable: seg.writable,
    executable: seg.executable,
    permissions:
      seg.readable !== null && seg.writable !== null && seg.executable !== null
        ? {
            available: true as const,
            source: "zword-inspect-artifact" as const,
          }
        : {
            available: false as const,
            reason:
              "Zword inspect_artifact omitted one or more permission flags.",
          },
    provenance: "zword-inspect-artifact" as const,
    ...(seg.imageBase === undefined ? {} : { image_base: seg.imageBase }),
    sections: [],
  }));
  return ok(
    ctx.exec("list_segments", rows as unknown as JsonValue, {
      rawResult: loaded.value.raw,
    }),
  );
};

export const executeZwordInventorySummary = async (
  ctx: ZwordOpsContext,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const [segRes, procRes, strRes] = await Promise.all([
    fetchImageSegments(ctx, "read_binary_inventory_summary", signal),
    ctx.loadProcedures("read_binary_inventory_summary", signal),
    loadZwordStrings(ctx, "read_binary_inventory_summary", signal),
  ]);
  if (!segRes.ok) return segRes;
  if (!procRes.ok) return procRes;
  if (!strRes.ok) return strRes;
  const summary = {
    document: ctx.target.path,
    ...(segRes.value.imageBase === undefined
      ? {}
      : { image_base: segRes.value.imageBase }),
    segments: segRes.value.segments.map((seg) => ({
      name: seg.name,
      start: seg.start,
      end: seg.end,
      length: seg.length,
      ...(seg.imageBase === undefined ? {} : { image_base: seg.imageBase }),
    })),
    segment_count: segRes.value.segments.length,
    procedure_count: procRes.value.rows.length,
    string_count: strRes.value.rows.length,
    inventory_coverage: overviewInventoryCoverageSchema.parse({
      scope: "provider_inventory",
      discovery_coverage: "unknown",
    }),
  };
  return ok(
    ctx.exec("read_binary_inventory_summary", summary as unknown as JsonValue, {
      limitations: [...procRes.value.limitations, ...strRes.value.limitations],
    }),
  );
};

export const executeZwordSearchBytes = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const pattern = parameters.pattern;
  if (typeof pattern !== "string" || pattern.trim().length === 0)
    return err(
      new AnalysisInputError("search_bytes", {
        userMessage: "search_bytes requires a non-empty hex pattern string.",
      }),
    );
  if (pattern.length <= 4096 && validateBytePattern(pattern) === 0)
    return err(
      new AnalysisInputError("search_bytes", {
        userMessage:
          "search_bytes pattern must contain space-separated hex byte pairs or ?? wildcards.",
      }),
    );
  const rawLimit = Number(
    parameters.max_matches ?? parameters.limit ?? MAX_BYTE_SEARCH_MATCHES,
  );
  const limit = Number.isInteger(rawLimit)
    ? Math.max(1, Math.min(rawLimit, MAX_BYTE_SEARCH_MATCHES))
    : MAX_BYTE_SEARCH_MATCHES;
  const segRes = await fetchImageSegments(ctx, "search_bytes", signal);
  if (!segRes.ok) return segRes;
  const blocks = segRes.value.segments
    .filter((seg) => seg.length > 0 && seg.start.startsWith("0x"))
    .map((seg) => ({
      segment: seg.name,
      start: seg.start,
      end: seg.end,
      bytes: seg.length,
    }));
  const startParam =
    typeof parameters.start === "string"
      ? normalizeZwordAddress(parameters.start)
      : undefined;
  const endParam =
    typeof parameters.end === "string"
      ? normalizeZwordAddress(parameters.end)
      : undefined;
  const rangeArg =
    startParam !== undefined && endParam !== undefined
      ? `${startParam}..${endParam}`
      : undefined;

  const matches: {
    address: string;
    segment: string;
    file_offset: number | null;
    procedure: { address: string; name: string } | null;
  }[] = [];
  let cursor =
    typeof parameters.cursor === "string" && parameters.cursor.length > 0
      ? parameters.cursor
      : null;
  let nextCursor: string | null = null;
  while (matches.length < limit) {
    const pageLimit = boundedPageLimit(matches.length, limit, 128);
    if (pageLimit === 0) break;
    const reply = await ctx.runner.callTool(
      "search_bytes",
      "search_bytes",
      {
        pattern: pattern.trim(),
        limit: pageLimit,
        build_functions: false,
        budget_ms: DEFAULT_CALL_BUDGET_MS,
        ...(rangeArg === undefined ? {} : { range: rangeArg }),
        ...(cursor === null ? {} : { cursor }),
      },
      { signal },
    );
    if (!reply.ok) return reply;
    const parsed = zwordSearchBytesSchema.safeParse(reply.value);
    if (!parsed.success)
      return err(
        new ProviderAdapterError(ZWORD_PROVIDER_ID, "search_bytes", {
          cause: parsed.error,
          userMessage: "Zword search_bytes returned an unexpected schema.",
        }),
      );
    for (const hit of parsed.data.hits ?? []) {
      const addr = normalizeZwordAddress(hit.address) ?? hit.address;
      const seg =
        hit.section ??
        segRes.value.segments.find((s) => {
          if (!addr.startsWith("0x") || !s.start.startsWith("0x")) return false;
          return addressInRange(BigInt(addr), BigInt(s.start), BigInt(s.end));
        })?.name ??
        blocks[0]?.segment ??
        "unknown";
      matches.push({
        address: addr,
        segment: seg,
        file_offset: hit.file_offset ?? null,
        procedure:
          hit.function !== null && hit.function !== undefined
            ? {
                address:
                  normalizeZwordAddress(hit.function.address) ??
                  hit.function.address,
                name:
                  hit.function.name && hit.function.name.length > 0
                    ? hit.function.name
                    : hit.function.address,
              }
            : null,
      });
    }
    nextCursor = parsed.data.next_cursor ?? null;
    if (nextCursor === null || matches.length >= limit) break;
    cursor = nextCursor;
  }
  const totalBytes = blocks.reduce((sum, b) => sum + b.bytes, 0);
  const result = byteSearchResultSchema.parse({
    matches,
    searched: {
      blocks,
      bytes: totalBytes,
      skipped_uninitialized: [],
      skipped_not_loaded: [],
      skipped_overlays: [],
    },
    complete: nextCursor === null,
    next_cursor: nextCursor,
  });
  return ok(ctx.exec("search_bytes", result as unknown as JsonValue));
};

export const executeZwordAddressToFileOffset = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const address = normalizeZwordAddress(parameters.address);
  if (address === undefined)
    return err(
      new AnalysisInputError("address_to_file_offset", {
        userMessage:
          "address_to_file_offset requires a 0x hexadecimal address.",
      }),
    );
  const reply = await ctx.runner.callTool(
    "address_to_file_offset",
    "read_native_bytes",
    { address, length: 1, allow_short: true },
    { signal },
  );
  if (!reply.ok) return reply;
  const parsed = zwordReadBytesSchema.safeParse(reply.value);
  if (!parsed.success || parsed.data.file_offset == null)
    return err(
      new AnalysisInputError("address_to_file_offset", {
        userMessage: `No file-backed offset is mapped at ${address}.`,
      }),
    );
  const offset = parsed.data.file_offset;
  return ok(
    ctx.exec(
      "address_to_file_offset",
      { address, file_offset: offset, provider_file_offset: offset },
      { locations: [{ kind: "address", address }] },
    ),
  );
};

export const executeZwordResolveContainingProcedure = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const address = normalizeZwordAddress(parameters.address);
  if (address === undefined)
    return err(
      new AnalysisInputError("resolve_containing_procedure", {
        userMessage:
          "resolve_containing_procedure requires a 0x hexadecimal address.",
      }),
    );
  const reply = await ctx.runner.callTool(
    "resolve_containing_procedure",
    "function_at",
    { address, budget_ms: DEFAULT_CALL_BUDGET_MS },
    { signal },
  );
  if (!reply.ok) return reply;
  const parsed = zwordFunctionAtSchema.safeParse(reply.value);
  const fn = parsed.success ? parsed.data.function : null;
  if (fn !== null && fn !== undefined) {
    const entryAddr = normalizeZwordAddress(fn.address) ?? fn.address;
    const resolution = containingProcedureResolutionSchema.parse({
      query_address: address,
      found: true,
      procedure: zwordProcedureIdentity(entryAddr, fn.name),
    });
    return ok(
      ctx.exec(
        "resolve_containing_procedure",
        resolution as unknown as JsonValue,
        { locations: [{ kind: "address", address: entryAddr }] },
      ),
    );
  }
  const segRes = await fetchImageSegments(
    ctx,
    "resolve_containing_procedure",
    signal,
  );
  const inSegments =
    segRes.ok &&
    segRes.value.segments.some((s) => {
      if (!s.start.startsWith("0x")) return false;
      return addressInRange(BigInt(address), BigInt(s.start), BigInt(s.end));
    });
  const resolution = containingProcedureResolutionSchema.parse({
    query_address: address,
    found: false,
    procedure: null,
    reason: inSegments ? "not_in_procedure" : "outside_segments",
  });
  return ok(
    ctx.exec(
      "resolve_containing_procedure",
      resolution as unknown as JsonValue,
      { locations: [{ kind: "address", address }] },
    ),
  );
};

export const executeZwordProcedureInfo = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const resolved = await ctx.resolveProcedure(
    "procedure_info",
    parameters.procedure,
    "procedure",
    signal,
  );
  if (!resolved.ok) return resolved;
  const addr = resolved.value.address;
  const end = resolved.value.end;
  const length =
    end !== null && end.startsWith("0x") && addr.startsWith("0x")
      ? Number(procedureByteLength(BigInt(addr), BigInt(end)))
      : 0;
  let basicBlockCount = 0;
  const analyzeReply = await ctx.runner.callTool(
    "procedure_info",
    "analyze_function",
    { address: addr },
    { signal },
  );
  if (analyzeReply.ok) {
    const parsed = zwordAnalyzeFunctionSchema.safeParse(analyzeReply.value);
    if (parsed.success) {
      basicBlockCount = parsed.data.block_count ?? 0;
      const gid = parsed.data.artifact_id ?? parsed.data.graph?.artifact_id;
      if (gid) ctx.graphArtifactCache.set(addr, gid);
    }
  }
  const info = procedureInfoSchema.parse({
    name: resolved.value.value,
    entrypoint: addr,
    basicblock_count: basicBlockCount,
    length,
    signature: null,
    locals: [],
    classification: null,
    body: {
      available: false,
      reason: "Zword inventory extents are not reported as exact body ranges.",
    },
  });
  return ok(
    ctx.exec("procedure_info", info as unknown as JsonValue, {
      locations: [{ kind: "address", address: addr }],
    }),
  );
};
