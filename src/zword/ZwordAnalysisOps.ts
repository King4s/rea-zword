import type { RegexMatchingDeadline } from "../config/regexMatchingDeadline.js";
import type { RegexWorkerHeapRequest } from "../config/regexWorkerHeapRequest.js";
import type { AnalysisError } from "../domain/analysisErrorBase.js";
import { AnalysisInputError } from "../domain/analysisErrorCore.js";
import {
  analysisSearchPredicate,
  type AnalysisSearchQuery,
} from "../domain/analysisSearch.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import { combineFunctionRelationshipCoverage } from "../domain/functionCallCoverage.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { functionDossierSchema } from "../domain/native/functionDossier.js";
import { nativeByteReadSchema } from "../domain/native/nativeByteRead.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import { extractRequiredRegexLiteral } from "../domain/regexLiteralCandidate.js";
import { err, ok, type Result } from "../domain/result.js";
import type {
  AnalysisExecution,
  CreateAnalysisExecutionOptions,
} from "../ports/AnalysisProvider.js";
import {
  launchRegexMatchingLimitation,
  matchRegexValues,
  type RegexConfigurationSnapshot,
} from "../process/RegexMatcher.js";
import {
  ZWORD_MAX_FUNCTION_TEXT_BYTES,
  ZWORD_MAX_STRING_ROWS,
  ZWORD_PAGE_LIMIT,
} from "./ZwordConfiguration.js";
import {
  formatZwordAssemblyLines,
  mapZwordStringRow,
  normalizeZwordAddress,
  zwordCalleesSchema,
  zwordCallersSchema,
  zwordDecompileSchema,
  zwordInstructionsAtSchema,
  zwordPinnedFunctionSchema,
  zwordProcedureIdentity,
  zwordReadBytesSchema,
  zwordRelationshipCoverage,
  zwordStringsSchema,
  zwordXrefsSchema,
  type ZwordProcedureRow,
  type ZwordStringRow,
} from "./ZwordMappers.js";
import type { ZwordMcpRunner } from "./ZwordMcpSession.js";
import {
  ZWORD_VALUE_FLOW_UNAVAILABLE,
  zwordLimitations,
} from "./ZwordProviderCapabilities.js";
import {
  ZWORD_PROVIDER_ID,
  type ZwordOperation,
} from "./ZwordProviderMetadata.js";

const DECOMPILE_PAGE_BYTES = 32 * 1024;
const DEFAULT_CALL_BUDGET_MS = 20_000;

export interface ZwordExecHelper {
  (
    operation: ZwordOperation,
    result: JsonValue,
    extra?: Pick<
      CreateAnalysisExecutionOptions,
      | "locations"
      | "limitations"
      | "rawResult"
      | "relationshipCoverage"
      | "referenceCoverageGaps"
    >,
  ): AnalysisExecution;
}

export interface ZwordOpsContext {
  readonly target: BinaryTarget;
  readonly runner: ZwordMcpRunner;
  readonly regexMatchingDeadline: RegexMatchingDeadline;
  readonly regexWorkerHeapRequest: RegexWorkerHeapRequest;
  readonly exec: ZwordExecHelper;
  readonly resolveProcedure: (
    operation: string,
    raw: unknown,
    field: "procedure" | "address",
    signal?: AbortSignal,
  ) => Promise<Result<ZwordProcedureRow, AnalysisError>>;
  readonly getCachedStrings: () =>
    | {
        readonly rows: readonly ZwordStringRow[];
        readonly limitations: readonly string[];
      }
    | undefined;
  readonly setCachedStrings: (value: {
    readonly rows: readonly ZwordStringRow[];
    readonly limitations: readonly string[];
  }) => void;
}

const fetchDecompile = async (
  ctx: ZwordOpsContext,
  operation: string,
  address: string,
  signal?: AbortSignal,
): Promise<
  Result<
    {
      readonly pseudocode: string;
      readonly artifactId: string | null;
      readonly graphArtifactId: string | null;
      readonly status: string | null;
      readonly truncated: boolean;
    },
    AnalysisError
  >
> => {
  let text = "";
  let offset = 0;
  let artifactId: string | null = null;
  let graphArtifactId: string | null = null;
  let status: string | null = null;
  let truncated = false;
  for (;;) {
    const reply = await ctx.runner.callTool(
      operation,
      "decompile",
      {
        address,
        offset,
        max_bytes: DECOMPILE_PAGE_BYTES,
        budget_ms: DEFAULT_CALL_BUDGET_MS,
      },
      { signal },
    );
    if (!reply.ok) return reply;
    const parsed = zwordDecompileSchema.safeParse(reply.value);
    if (!parsed.success)
      return err(
        new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
          cause: parsed.error,
          userMessage: "Zword decompile returned an unexpected schema.",
        }),
      );
    const chunk =
      parsed.data.pseudocode ??
      (parsed.data.lines ?? []).map((line) => line.text).join("\n");
    text += chunk;
    artifactId ??= parsed.data.decompilation?.artifact_id ?? null;
    graphArtifactId ??= parsed.data.decompilation?.graph_artifact_id ?? null;
    status ??= parsed.data.decompilation?.status ?? parsed.data.status ?? null;
    const complete = parsed.data.complete_text !== false;
    const next = parsed.data.next_offset ?? null;
    if (complete || next === null || next <= offset) break;
    if (Buffer.byteLength(text, "utf8") >= ZWORD_MAX_FUNCTION_TEXT_BYTES) {
      truncated = true;
      break;
    }
    offset = next;
  }
  return ok({
    pseudocode: text,
    artifactId,
    graphArtifactId,
    status,
    truncated,
  });
};

const fetchAssembly = async (
  ctx: ZwordOpsContext,
  operation: string,
  address: string,
  graphArtifactId: string | null,
  signal?: AbortSignal,
): Promise<
  Result<
    {
      readonly lines: readonly string[];
      readonly basicBlocks: ReturnType<
        typeof formatZwordAssemblyLines
      >["basicBlocks"];
    },
    AnalysisError
  >
> => {
  if (graphArtifactId !== null) {
    const pinnedReply = await ctx.runner.callTool(
      operation,
      "read_pinned_function",
      { address, artifact_id: graphArtifactId },
      { signal },
    );
    if (pinnedReply.ok) {
      const parsed = zwordPinnedFunctionSchema.safeParse(pinnedReply.value);
      if (parsed.success && (parsed.data.blocks?.length ?? 0) > 0) {
        const formatted = formatZwordAssemblyLines(parsed.data);
        return ok({
          lines: formatted.assembly,
          basicBlocks: formatted.basicBlocks,
        });
      }
    }
  }
  const fallback = await ctx.runner.callTool(
    operation,
    "instructions_at",
    { address, count: 64, compact: true },
    { signal },
  );
  if (!fallback.ok) return fallback;
  const parsed = zwordInstructionsAtSchema.safeParse(fallback.value);
  if (!parsed.success)
    return err(
      new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
        cause: parsed.error,
        userMessage: "Zword instructions_at returned an unexpected schema.",
      }),
    );
  const lines = (parsed.data.instructions ?? []).map((instr) => {
    const addr = normalizeZwordAddress(instr.address) ?? instr.address;
    const bytesCol = instr.bytes ? `${instr.bytes}  ` : "";
    const text = instr.instruction ?? instr.text ?? "";
    return `${addr}: ${bytesCol}${text}`.trimEnd();
  });
  return ok({ lines, basicBlocks: [] });
};

export const executeZwordPseudocode = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const resolved = await ctx.resolveProcedure(
    "procedure_pseudo_code",
    parameters.procedure,
    "procedure",
    signal,
  );
  if (!resolved.ok) return resolved;
  const dec = await fetchDecompile(
    ctx,
    "procedure_pseudo_code",
    resolved.value.address,
    signal,
  );
  if (!dec.ok) return dec;
  const extraLimitations: string[] = [];
  if (dec.value.status === "partial")
    extraLimitations.push("Zword marked this decompilation as partial.");
  if (dec.value.truncated)
    extraLimitations.push(
      `Pseudocode truncated at ${String(ZWORD_MAX_FUNCTION_TEXT_BYTES)} bytes.`,
    );
  return ok(
    ctx.exec("procedure_pseudo_code", dec.value.pseudocode, {
      locations: [{ kind: "address", address: resolved.value.address }],
      limitations: extraLimitations,
      rawResult: {
        binary_id: ctx.target.sha256,
        address: resolved.value.address,
        artifact_id: dec.value.artifactId,
        graph_artifact_id: dec.value.graphArtifactId,
        status: dec.value.status,
      },
    }),
  );
};

export const executeZwordAssembly = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const resolved = await ctx.resolveProcedure(
    "procedure_assembly",
    parameters.procedure,
    "procedure",
    signal,
  );
  if (!resolved.ok) return resolved;
  const dec = await fetchDecompile(
    ctx,
    "procedure_assembly",
    resolved.value.address,
    signal,
  );
  if (!dec.ok) return dec;
  const asm = await fetchAssembly(
    ctx,
    "procedure_assembly",
    resolved.value.address,
    dec.value.graphArtifactId,
    signal,
  );
  if (!asm.ok) return asm;
  return ok(
    ctx.exec("procedure_assembly", asm.value.lines.join("\n"), {
      locations: [{ kind: "address", address: resolved.value.address }],
      rawResult: {
        binary_id: ctx.target.sha256,
        address: resolved.value.address,
        graph_artifact_id: dec.value.graphArtifactId,
      },
    }),
  );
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
  const reply = await ctx.runner.callTool(
    operation,
    toolName,
    {
      address: resolved.value.address,
      limit: ZWORD_PAGE_LIMIT,
      budget_ms: DEFAULT_CALL_BUDGET_MS,
    },
    { signal },
  );
  if (!reply.ok) return reply;
  const status =
    typeof reply.value.status === "string" ? reply.value.status : undefined;
  const items =
    operation === "procedure_callers"
      ? (zwordCallersSchema.safeParse(reply.value).data?.callers ?? [])
      : (zwordCalleesSchema.safeParse(reply.value).data?.callees ?? []);
  const addresses = items.map(
    (item) => normalizeZwordAddress(item.address) ?? item.address,
  );
  return ok(
    ctx.exec(operation, addresses, {
      locations: [{ kind: "address", address: resolved.value.address }],
      relationshipCoverage: zwordRelationshipCoverage(
        operation === "procedure_callers" ? "callers" : "callees",
        status,
      ),
      rawResult: reply.value,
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
  const reply = await ctx.runner.callTool(
    "xrefs",
    "xrefs",
    {
      address: resolved.value.address,
      limit: ZWORD_PAGE_LIMIT,
      budget_ms: DEFAULT_CALL_BUDGET_MS,
    },
    { signal },
  );
  if (!reply.ok) return reply;
  const parsed = zwordXrefsSchema.safeParse(reply.value);
  if (!parsed.success)
    return err(
      new ProviderAdapterError(ZWORD_PROVIDER_ID, "xrefs", {
        cause: parsed.error,
        userMessage: "Zword xrefs returned an unexpected schema.",
      }),
    );
  const sources = (parsed.data.references ?? []).map(
    (ref) => normalizeZwordAddress(ref.source) ?? ref.source,
  );
  const gaps =
    parsed.data.status === "partial"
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
      rawResult: reply.value,
      ...(gaps === undefined ? {} : { referenceCoverageGaps: gaps }),
    }),
  );
};

const loadStrings = async (
  ctx: ZwordOpsContext,
  operation: string,
  signal?: AbortSignal,
): Promise<
  Result<
    {
      readonly rows: readonly ZwordStringRow[];
      readonly limitations: readonly string[];
    },
    AnalysisError
  >
> => {
  const cached = ctx.getCachedStrings();
  if (cached !== undefined) return ok(cached);
  const rows: ZwordStringRow[] = [];
  const limitations: string[] = [];
  let offset = 0;
  let omittedUnmapped = 0;
  while (rows.length < ZWORD_MAX_STRING_ROWS) {
    const reply = await ctx.runner.callTool(
      operation,
      "search_strings",
      { offset, limit: ZWORD_PAGE_LIMIT },
      { signal },
    );
    if (!reply.ok) return reply;
    const parsed = zwordStringsSchema.safeParse(reply.value);
    if (!parsed.success)
      return err(
        new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
          cause: parsed.error,
          userMessage: "Zword search_strings returned an unexpected schema.",
        }),
      );
    for (const item of parsed.data.strings ?? []) {
      const mapped = mapZwordStringRow(item);
      if (mapped === null) omittedUnmapped += 1;
      else rows.push(mapped);
    }
    const next = parsed.data.next_offset ?? null;
    if (next === null || next <= offset) break;
    offset = next;
  }
  if (omittedUnmapped > 0)
    limitations.push(
      `Omitted ${String(omittedUnmapped)} unmapped file-only string entries without a virtual address.`,
    );
  const result = { rows, limitations };
  ctx.setCachedStrings(result);
  return ok(result);
};

export const executeZwordStringList = async (
  ctx: ZwordOpsContext,
  operation: "list_strings" | "search_strings",
  parameters: Readonly<Record<string, JsonValue>>,
  query: AnalysisSearchQuery | undefined,
  regex: RegexConfigurationSnapshot | undefined,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const loaded = await loadStrings(ctx, operation, signal);
  if (!loaded.ok) return loaded;
  let selected = loaded.value.rows;
  const extraLimitations = [...loaded.value.limitations];
  if (operation === "list_strings" && parameters.address !== undefined) {
    const address = normalizeZwordAddress(parameters.address);
    if (address === undefined)
      return err(
        new AnalysisInputError(
          operation,
          { userMessage: "Use an explicit hexadecimal string address." },
          [{ path: ["address"], reason: "invalid_format" }],
        ),
      );
    selected = selected.filter((row) => row.address === address);
  }
  if (query !== undefined) {
    if (query.mode === "regex") {
      const req = extractRequiredRegexLiteral(
        query.pattern,
        query.case_sensitive,
      );
      const pre =
        req === undefined
          ? undefined
          : analysisSearchPredicate({
              pattern: req,
              mode: "literal",
              case_sensitive: query.case_sensitive,
            });
      const candidates =
        pre === undefined ? selected : selected.filter((row) => pre(row.value));
      const matched = await matchRegexValues({
        operation,
        pattern: query.pattern,
        caseSensitive: query.case_sensitive,
        values: candidates.map((row) => row.value),
        signal,
        deadline: regex?.deadline ?? ctx.regexMatchingDeadline,
        heapRequest: regex?.heapRequest ?? ctx.regexWorkerHeapRequest,
      });
      if (!matched.ok) return matched;
      selected = matched.value.map((idx) => candidates[idx]!);
      extraLimitations.push(
        launchRegexMatchingLimitation(
          regex?.deadline ?? ctx.regexMatchingDeadline,
          regex?.heapRequest ?? ctx.regexWorkerHeapRequest,
        ),
      );
    } else {
      const predicate = analysisSearchPredicate(query);
      selected = selected.filter((row) => predicate(row.value));
    }
  }
  return ok(
    ctx.exec(operation, selected as unknown as JsonValue, {
      limitations: extraLimitations,
    }),
  );
};

export const executeZwordReadBytes = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const address = normalizeZwordAddress(parameters.address);
  const length = Number(parameters.length);
  if (
    address === undefined ||
    !Number.isInteger(length) ||
    length <= 0 ||
    length > 4096
  )
    return err(
      new AnalysisInputError("read_bytes", {
        userMessage:
          "Zword read_bytes requires a 0x address and an integer length between 1 and 4096.",
      }),
    );
  const reply = await ctx.runner.callTool(
    "read_bytes",
    "read_native_bytes",
    { address, length, allow_short: true },
    { signal },
  );
  if (!reply.ok) return reply;
  const parsed = zwordReadBytesSchema.safeParse(reply.value);
  if (!parsed.success)
    return err(
      new ProviderAdapterError(ZWORD_PROVIDER_ID, "read_bytes", {
        cause: parsed.error,
        userMessage: "Zword read_native_bytes returned an unexpected schema.",
      }),
    );
  const buffer = Buffer.from(parsed.data.data_base64, "base64");
  const validated = nativeByteReadSchema.parse({
    address,
    requested_bytes: length,
    returned_bytes: buffer.length,
    bytes_hex: buffer.toString("hex"),
    complete: buffer.length === length,
  });
  return ok(
    ctx.exec("read_bytes", validated, {
      locations: [{ kind: "address", address }],
      rawResult: {
        address,
        file_offset: parsed.data.file_offset ?? null,
      },
    }),
  );
};

export const executeZwordAnalyzeFunction = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const resolved = await ctx.resolveProcedure(
    "analyze_function",
    parameters.procedure,
    "procedure",
    signal,
  );
  if (!resolved.ok) return resolved;
  const address = resolved.value.address;
  const dec = await fetchDecompile(ctx, "analyze_function", address, signal);
  if (!dec.ok) return dec;
  const asm = await fetchAssembly(
    ctx,
    "analyze_function",
    address,
    dec.value.graphArtifactId,
    signal,
  );
  const callersReply = await ctx.runner.callTool(
    "analyze_function",
    "callers",
    { address, limit: ZWORD_PAGE_LIMIT, budget_ms: DEFAULT_CALL_BUDGET_MS },
    { signal },
  );
  const calleesReply = await ctx.runner.callTool(
    "analyze_function",
    "callees",
    { address, limit: ZWORD_PAGE_LIMIT, budget_ms: DEFAULT_CALL_BUDGET_MS },
    { signal },
  );
  const xrefsReply = await ctx.runner.callTool(
    "analyze_function",
    "xrefs",
    { address, limit: ZWORD_PAGE_LIMIT, budget_ms: DEFAULT_CALL_BUDGET_MS },
    { signal },
  );
  const callersParsed = callersReply.ok
    ? zwordCallersSchema.safeParse(callersReply.value)
    : undefined;
  const calleesParsed = calleesReply.ok
    ? zwordCalleesSchema.safeParse(calleesReply.value)
    : undefined;
  const xrefsParsed = xrefsReply.ok
    ? zwordXrefsSchema.safeParse(xrefsReply.value)
    : undefined;
  const callers = (callersParsed?.data?.callers ?? []).map((item) =>
    zwordProcedureIdentity(
      normalizeZwordAddress(item.address) ?? item.address,
      item.name,
    ),
  );
  const callees = (calleesParsed?.data?.callees ?? []).map((item) =>
    zwordProcedureIdentity(
      normalizeZwordAddress(item.address) ?? item.address,
      item.name,
    ),
  );
  const targetProcedure = zwordProcedureIdentity(address, resolved.value.value);
  const incomingReferences = (xrefsParsed?.data?.references ?? []).map(
    (ref) => ({
      source_address: normalizeZwordAddress(ref.source) ?? ref.source,
      target_address: address,
      source_procedure:
        ref.function !== null && ref.function !== undefined
          ? zwordProcedureIdentity(
              normalizeZwordAddress(ref.function.address) ??
                ref.function.address,
              ref.function.name,
            )
          : null,
      target_procedure: targetProcedure,
      kind: {
        available: false as const,
        reason: ref.kind
          ? `Zword reported untyped reference kind '${ref.kind}' without full operand flags.`
          : "Zword did not report typed reference flags for this edge.",
      },
    }),
  );
  const unavailable = (reason: string) =>
    ({ available: false, reason }) as const;
  const dossier = functionDossierSchema.parse({
    procedure: {
      address,
      name: resolved.value.value,
      classification: null,
      body: unavailable(
        "Zword inventory extents are not reported as exact body ranges.",
      ),
      signature: null,
      locals: [],
    },
    pseudocode: dec.value.pseudocode,
    assembly: asm.ok ? [...asm.value.lines] : [],
    comments: [],
    callers,
    callees,
    incoming_references: incomingReferences,
    outgoing_references: [],
    referenced_strings: [],
    referenced_names: [],
    basic_blocks: asm.ok ? [...asm.value.basicBlocks] : [],
    native_api: null,
    native_value_flow: {
      available: false,
      reason: ZWORD_VALUE_FLOW_UNAVAILABLE,
      limitations: [],
    },
    facet_availability: {
      pseudocode: { available: true },
      assembly: asm.ok
        ? { available: true }
        : unavailable(asm.error.userMessage ?? asm.error.message),
      comments: unavailable("Zword session does not expose comments."),
      callers: callersReply.ok
        ? { available: true }
        : unavailable(
            callersReply.error.userMessage ?? callersReply.error.message,
          ),
      callees: calleesReply.ok
        ? { available: true }
        : unavailable(
            calleesReply.error.userMessage ?? calleesReply.error.message,
          ),
      references: xrefsReply.ok
        ? { available: true }
        : unavailable(xrefsReply.error.userMessage ?? xrefsReply.error.message),
      strings_names: unavailable(
        "Use find_string or direct zword-mcp find_string_references for string sites.",
      ),
      cfg:
        asm.ok && asm.value.basicBlocks.length > 0
          ? { available: true }
          : unavailable("Basic blocks unavailable without a graph pin."),
    },
    limitations: [...zwordLimitations("analyze_function")],
  });
  const coverage = combineFunctionRelationshipCoverage(
    zwordRelationshipCoverage("callers", callersParsed?.data?.status),
    zwordRelationshipCoverage("callees", calleesParsed?.data?.status),
  );
  return ok(
    ctx.exec("analyze_function", dossier, {
      locations: [{ kind: "address", address }],
      relationshipCoverage: coverage,
      rawResult: {
        binary_id: ctx.target.sha256,
        address,
        artifact_id: dec.value.artifactId,
        graph_artifact_id: dec.value.graphArtifactId,
        status: dec.value.status,
      },
    }),
  );
};
