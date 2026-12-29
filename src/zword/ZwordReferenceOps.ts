import type { AnalysisError } from "../domain/analysisErrorBase.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import { err, ok, type Result } from "../domain/result.js";
import type { AnalysisExecution } from "../ports/AnalysisProvider.js";
import type { ZwordOpsContext } from "./ZwordAnalysisOps.js";
import {
  ZWORD_MAX_REFERENCE_ROWS,
  ZWORD_PAGE_LIMIT,
} from "./ZwordConfiguration.js";
import {
  normalizeZwordAddress,
  zwordCalleesSchema,
  zwordCallersSchema,
  zwordDataRefsSchema,
  zwordRelationshipCoverage,
  zwordXrefsSchema,
} from "./ZwordMappers.js";
import { ZWORD_PROVIDER_ID } from "./ZwordProviderMetadata.js";
import { boundedPageLimit, paginationShouldAdvance } from "./zwordKernel.js";

const DEFAULT_CALL_BUDGET_MS = 20_000;
const DATA_REFS_BLOCK_PAGE = 16;

export interface ZwordEdgeItem {
  readonly address: string;
  readonly name?: string | null | undefined;
}

export interface ZwordXrefItem {
  readonly source: string;
  readonly kind?: string | undefined;
  readonly function?:
    | { readonly address: string; readonly name?: string | null | undefined }
    | null
    | undefined;
}

export interface ZwordDataRefItem {
  readonly source: string;
  readonly target: string;
  readonly kind?: string | undefined;
}

export const fetchZwordEdgeList = async (
  ctx: ZwordOpsContext,
  operation: string,
  toolName: "callers" | "callees",
  address: string,
  signal?: AbortSignal,
): Promise<
  Result<
    {
      readonly items: readonly ZwordEdgeItem[];
      readonly status: string | undefined;
      readonly truncated: boolean;
      readonly lastReply: Record<string, JsonValue>;
    },
    AnalysisError
  >
> => {
  const items: ZwordEdgeItem[] = [];
  let offset = 0;
  let status: string | undefined;
  let truncated = false;
  let lastReply: Record<string, JsonValue> = {};
  for (;;) {
    const pageLimit = boundedPageLimit(
      items.length,
      ZWORD_MAX_REFERENCE_ROWS,
      ZWORD_PAGE_LIMIT,
    );
    if (pageLimit === 0) {
      truncated = true;
      break;
    }
    const reply = await ctx.runner.callTool(
      operation,
      toolName,
      {
        address,
        offset,
        limit: pageLimit,
        budget_ms: DEFAULT_CALL_BUDGET_MS,
      },
      { signal },
    );
    if (!reply.ok) return reply;
    lastReply = reply.value;
    if (typeof reply.value.status === "string") status = reply.value.status;
    let rows: readonly ZwordEdgeItem[] = [];
    let next: number | null = null;
    if (toolName === "callers") {
      const parsed = zwordCallersSchema.safeParse(reply.value);
      if (parsed.success) {
        rows = parsed.data.callers ?? [];
        next = parsed.data.next_offset ?? null;
      }
    } else {
      const parsed = zwordCalleesSchema.safeParse(reply.value);
      if (parsed.success) {
        rows = parsed.data.callees ?? [];
        next = parsed.data.next_offset ?? null;
      }
    }
    for (const row of rows) items.push(row);
    if (
      !paginationShouldAdvance(
        offset,
        next !== null,
        next ?? 0,
        items.length,
        ZWORD_MAX_REFERENCE_ROWS,
      )
    ) {
      if (
        next !== null &&
        next > offset &&
        items.length >= ZWORD_MAX_REFERENCE_ROWS
      ) {
        truncated = true;
      }
      break;
    }
    offset = next!;
  }
  return ok({ items, status, truncated, lastReply });
};

export const fetchZwordXrefsPaged = async (
  ctx: ZwordOpsContext,
  operation: string,
  address: string,
  signal?: AbortSignal,
): Promise<
  Result<
    {
      readonly refs: readonly ZwordXrefItem[];
      readonly status: string | undefined;
      readonly truncated: boolean;
      readonly lastReply: Record<string, JsonValue>;
    },
    AnalysisError
  >
> => {
  const refs: ZwordXrefItem[] = [];
  let offset = 0;
  let status: string | undefined;
  let truncated = false;
  let lastReply: Record<string, JsonValue> = {};
  for (;;) {
    const pageLimit = boundedPageLimit(
      refs.length,
      ZWORD_MAX_REFERENCE_ROWS,
      ZWORD_PAGE_LIMIT,
    );
    if (pageLimit === 0) {
      truncated = true;
      break;
    }
    const reply = await ctx.runner.callTool(
      operation,
      "xrefs",
      {
        address,
        offset,
        limit: pageLimit,
        budget_ms: DEFAULT_CALL_BUDGET_MS,
      },
      { signal },
    );
    if (!reply.ok) return reply;
    lastReply = reply.value;
    const parsed = zwordXrefsSchema.safeParse(reply.value);
    if (!parsed.success)
      return err(
        new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
          cause: parsed.error,
          userMessage: "Zword xrefs returned an unexpected schema.",
        }),
      );
    status = parsed.data.status;
    for (const ref of parsed.data.references ?? []) refs.push(ref);
    const next = parsed.data.next_offset ?? null;
    if (
      !paginationShouldAdvance(
        offset,
        next !== null,
        next ?? 0,
        refs.length,
        ZWORD_MAX_REFERENCE_ROWS,
      )
    ) {
      if (
        next !== null &&
        next > offset &&
        refs.length >= ZWORD_MAX_REFERENCE_ROWS
      ) {
        truncated = true;
      }
      break;
    }
    offset = next!;
  }
  return ok({ refs, status, truncated, lastReply });
};

export const fetchZwordFunctionDataRefs = async (
  ctx: ZwordOpsContext,
  operation: string,
  address: string,
  graphArtifactId: string | null,
  signal?: AbortSignal,
): Promise<Result<readonly ZwordDataRefItem[], AnalysisError>> => {
  if (graphArtifactId === null) return ok([]);
  const refs: ZwordDataRefItem[] = [];
  let offset = 0;
  while (refs.length < ZWORD_MAX_REFERENCE_ROWS) {
    const pageLimit = boundedPageLimit(
      refs.length,
      ZWORD_MAX_REFERENCE_ROWS,
      DATA_REFS_BLOCK_PAGE,
    );
    if (pageLimit === 0) break;
    const reply = await ctx.runner.callTool(
      operation,
      "read_function_data_references",
      {
        address,
        graph_artifact_id: graphArtifactId,
        offset,
        limit: pageLimit,
      },
      { signal },
    );
    if (!reply.ok) return reply;
    const parsed = zwordDataRefsSchema.safeParse(reply.value);
    if (!parsed.success) break;
    for (const block of parsed.data.blocks ?? []) {
      for (const ref of block.references ?? []) refs.push(ref);
    }
    const next = parsed.data.next_offset ?? null;
    if (
      !paginationShouldAdvance(
        offset,
        next !== null,
        next ?? 0,
        refs.length,
        ZWORD_MAX_REFERENCE_ROWS,
      )
    )
      break;
    offset = next!;
  }
  return ok(refs);
};

export const executeZwordCallersOrCallees = async (
  ctx: ZwordOpsContext,
  operation: "procedure_callers" | "procedure_callees",
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const resolved = await ctx.resolveProcedure(
    operation,
    parameters.procedure,
    "procedure",
    signal,
  );
  if (!resolved.ok) return resolved;
  const toolName = operation === "procedure_callers" ? "callers" : "callees";
  const fetched = await fetchZwordEdgeList(
    ctx,
    operation,
    toolName,
    resolved.value.address,
    signal,
  );
  if (!fetched.ok) return fetched;
  const addresses = fetched.value.items.map(
    (item) => normalizeZwordAddress(item.address) ?? item.address,
  );
  return ok(
    ctx.exec(operation, addresses, {
      locations: [{ kind: "address", address: resolved.value.address }],
      relationshipCoverage: zwordRelationshipCoverage(
        operation === "procedure_callers" ? "callers" : "callees",
        fetched.value.status,
        fetched.value.truncated,
      ),
      ...(fetched.value.truncated ? { referencesTruncated: true } : {}),
      rawResult: fetched.value.lastReply,
    }),
  );
};

export const executeZwordXrefs = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const resolved = await ctx.resolveProcedure(
    "xrefs",
    parameters.address,
    "address",
    signal,
  );
  if (!resolved.ok) return resolved;
  const fetched = await fetchZwordXrefsPaged(
    ctx,
    "xrefs",
    resolved.value.address,
    signal,
  );
  if (!fetched.ok) return fetched;
  const sources = fetched.value.refs.map(
    (ref) => normalizeZwordAddress(ref.source) ?? ref.source,
  );
  const gaps =
    fetched.value.status === "partial"
      ? [
          {
            code: "partial-reference-index",
            scope: "image" as const,
            description:
              "Zword reported a partial reference index; indirect or unreached references may be omitted.",
          },
        ]
      : undefined;
  return ok(
    ctx.exec("xrefs", sources, {
      locations: [{ kind: "address", address: resolved.value.address }],
      rawResult: fetched.value.lastReply,
      ...(fetched.value.truncated ? { referencesTruncated: true } : {}),
      ...(gaps === undefined ? {} : { referenceCoverageGaps: gaps }),
    }),
  );
};
