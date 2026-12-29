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
import {
  functionDossierSchema,
  type FunctionDossier,
} from "../domain/native/functionDossier.js";
import {
  MAX_READ_BYTES_LENGTH,
  nativeByteReadSchema,
} from "../domain/native/nativeByteRead.js";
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
import { fetchZwordFunctionAnnotations } from "./ZwordAnnotationsOps.js";
import {
  ZWORD_MAX_FUNCTION_TEXT_BYTES,
  ZWORD_MAX_PINNED_BLOCKS,
  ZWORD_MAX_STRING_ROWS,
  ZWORD_PAGE_LIMIT,
} from "./ZwordConfiguration.js";
import {
  formatZwordBlocks,
  mapZwordStringRow,
  normalizeZwordAddress,
  zwordAddressString,
  zwordAnalyzeFunctionSchema,
  zwordDecompileSchema,
  zwordInstructionsAtSchema,
  zwordPinnedFunctionSchema,
  zwordProcedureIdentity,
  zwordReadBytesSchema,
  zwordRelationshipCoverage,
  zwordStringsSchema,
  type ZwordPinnedBlock,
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
import {
  fetchZwordEdgeList,
  fetchZwordFunctionDataRefs,
  fetchZwordXrefsPaged,
} from "./ZwordReferenceOps.js";

const DECOMPILE_PAGE_BYTES = 32 * 1024;
const DEFAULT_CALL_BUDGET_MS = 20_000;
const READ_BYTES_CHUNK = 4096;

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
      | "referencesTruncated"
    >,
  ): AnalysisExecution;
}

export interface ZwordOpsContext {
  readonly target: BinaryTarget;
  readonly runner: ZwordMcpRunner;
  readonly regexMatchingDeadline: RegexMatchingDeadline;
  readonly regexWorkerHeapRequest: RegexWorkerHeapRequest;
  readonly graphArtifactCache: Map<string, string>;
  readonly exec: ZwordExecHelper;
  readonly loadProcedures: (
    operation: string,
    signal?: AbortSignal,
  ) => Promise<
    Result<
      {
        readonly rows: readonly ZwordProcedureRow[];
        readonly limitations: readonly string[];
      },
      AnalysisError
    >
  >;
  readonly invalidateProcedures: () => void;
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

const rawPinMeta = (
  ctx: ZwordOpsContext,
  address: string,
  extra: Readonly<Record<string, JsonValue>> = {},
) => ({
  binary_id: ctx.target.sha256,
  address,
  ...(ctx.runner.storeDir ? { store_dir: ctx.runner.storeDir } : {}),
  ...extra,
});

const fetchDecompile = async (
  ctx: ZwordOpsContext,
  operation: string,
  address: string,
  options: {
    readonly signal?: AbortSignal | undefined;
    readonly assumeEntry?: boolean;
    readonly independentFresh?: boolean;
  } = {},
) => {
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
        ...(options.assumeEntry ? { assume_entry: true } : {}),
        ...(options.independentFresh
          ? { annotations: false, types: false, classes: false }
          : {}),
      },
      { signal: options.signal },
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
  if (graphArtifactId !== null)
    ctx.graphArtifactCache.set(address, graphArtifactId);
  return ok({
    pseudocode: text,
    artifactId,
    graphArtifactId,
    status,
    truncated,
  });
};

const ensureGraphArtifactId = async (
  ctx: ZwordOpsContext,
  operation: string,
  address: string,
  signal?: AbortSignal,
): Promise<string | null> => {
  const cached = ctx.graphArtifactCache.get(address);
  if (cached !== undefined) return cached;
  const reply = await ctx.runner.callTool(
    operation,
    "analyze_function",
    { address },
    { signal },
  );
  if (!reply.ok) return null;
  const parsed = zwordAnalyzeFunctionSchema.safeParse(reply.value);
  const id = parsed.success
    ? (parsed.data.artifact_id ?? parsed.data.graph?.artifact_id ?? null)
    : null;
  if (id !== null) ctx.graphArtifactCache.set(address, id);
  return id;
};

const fetchAssembly = async (
  ctx: ZwordOpsContext,
  operation: string,
  address: string,
  graphArtifactId: string | null,
  signal?: AbortSignal,
) => {
  if (graphArtifactId !== null) {
    const blocks: ZwordPinnedBlock[] = [];
    let offset = 0;
    while (blocks.length < ZWORD_MAX_PINNED_BLOCKS) {
      const pinnedReply = await ctx.runner.callTool(
        operation,
        "read_pinned_function",
        { address, artifact_id: graphArtifactId, offset, limit: 16 },
        { signal },
      );
      if (!pinnedReply.ok) break;
      const parsed = zwordPinnedFunctionSchema.safeParse(pinnedReply.value);
      if (!parsed.success) break;
      for (const block of parsed.data.blocks ?? []) blocks.push(block);
      const next = parsed.data.next_offset ?? null;
      if (next === null || next <= offset) break;
      offset = next;
    }
    if (blocks.length > 0) return ok(formatZwordBlocks(blocks));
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
  const lines: string[] = [];
  const instructionAddresses = new Set<string>();
  for (const instr of parsed.data.instructions ?? []) {
    const addr = normalizeZwordAddress(instr.address) ?? instr.address;
    instructionAddresses.add(addr);
    const bytesCol = instr.bytes ? `${instr.bytes}  ` : "";
    lines.push(
      `${addr}: ${bytesCol}${instr.instruction ?? instr.text ?? ""}`.trimEnd(),
    );
  }
  return ok({ assembly: lines, basicBlocks: [], instructionAddresses });
};

export const executeZwordPseudocode = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const analysis = parameters.analysis;
  const assumeEntry = analysis === "call_destination";
  const independentFresh = analysis === "independent_fresh";
  let address: string;
  if (assumeEntry) {
    const explicit = normalizeZwordAddress(parameters.procedure);
    if (explicit === undefined)
      return err(
        new AnalysisInputError("procedure_pseudo_code", {
          userMessage:
            "call_destination requires an exact 0x-prefixed address.",
        }),
      );
    address = explicit;
  } else {
    const resolved = await ctx.resolveProcedure(
      "procedure_pseudo_code",
      parameters.procedure,
      "procedure",
      signal,
    );
    if (!resolved.ok) return resolved;
    address = resolved.value.address;
  }
  const dec = await fetchDecompile(ctx, "procedure_pseudo_code", address, {
    signal,
    assumeEntry,
    independentFresh,
  });
  if (!dec.ok) return dec;
  const extraLimitations: string[] = [];
  if (assumeEntry)
    extraLimitations.push(
      "Decompiled using assume_entry for a call-destination address.",
    );
  if (independentFresh)
    extraLimitations.push(
      "Fresh independent decompile without saved annotations, types, or classes.",
    );
  if (dec.value.status === "partial")
    extraLimitations.push("Zword marked this decompilation as partial.");
  if (dec.value.truncated)
    extraLimitations.push(
      `Pseudocode truncated at ${String(ZWORD_MAX_FUNCTION_TEXT_BYTES)} bytes.`,
    );
  return ok(
    ctx.exec("procedure_pseudo_code", dec.value.pseudocode, {
      locations: [{ kind: "address", address }],
      limitations: extraLimitations,
      rawResult: rawPinMeta(ctx, address, {
        artifact_id: dec.value.artifactId,
        graph_artifact_id: dec.value.graphArtifactId,
        status: dec.value.status,
      }),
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
  const address = resolved.value.address;
  const graphArtifactId = await ensureGraphArtifactId(
    ctx,
    "procedure_assembly",
    address,
    signal,
  );
  const asm = await fetchAssembly(
    ctx,
    "procedure_assembly",
    address,
    graphArtifactId,
    signal,
  );
  if (!asm.ok) return asm;
  return ok(
    ctx.exec("procedure_assembly", asm.value.assembly.join("\n"), {
      locations: [{ kind: "address", address }],
      rawResult: rawPinMeta(ctx, address, {
        graph_artifact_id: graphArtifactId,
      }),
    }),
  );
};

const loadStrings = async (
  ctx: ZwordOpsContext,
  operation: string,
  signal?: AbortSignal,
) => {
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
    length > MAX_READ_BYTES_LENGTH
  )
    return err(
      new AnalysisInputError("read_bytes", {
        userMessage: `Zword read_bytes requires a 0x address and an integer length between 1 and ${String(MAX_READ_BYTES_LENGTH)}.`,
      }),
    );
  const start = BigInt(address);
  const chunks: Buffer[] = [];
  let collected = 0;
  let firstFileOffset: number | null = null;
  while (collected < length) {
    const reqLen = Math.min(READ_BYTES_CHUNK, length - collected);
    const chunkAddr = zwordAddressString(start + BigInt(collected));
    const reply = await ctx.runner.callTool(
      "read_bytes",
      "read_native_bytes",
      { address: chunkAddr, length: reqLen, allow_short: true },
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
    if (collected === 0) firstFileOffset = parsed.data.file_offset ?? null;
    const buf = Buffer.from(parsed.data.data_base64, "base64");
    chunks.push(buf);
    collected += buf.length;
    if (buf.length < reqLen) break;
  }
  const combined = Buffer.concat(chunks, collected);
  const validated = nativeByteReadSchema.parse({
    address,
    requested_bytes: length,
    returned_bytes: combined.length,
    bytes_hex: combined.toString("hex"),
    complete: combined.length === length,
  });
  return ok(
    ctx.exec("read_bytes", validated, {
      locations: [{ kind: "address", address }],
      rawResult: { address, file_offset: firstFileOffset },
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
  const dec = await fetchDecompile(ctx, "analyze_function", address, {
    signal,
  });
  if (!dec.ok) return dec;
  const [
    asm,
    callersRes,
    calleesRes,
    xrefsRes,
    dataRefsRes,
    stringsRes,
    procsRes,
  ] = await Promise.all([
    fetchAssembly(
      ctx,
      "analyze_function",
      address,
      dec.value.graphArtifactId,
      signal,
    ),
    fetchZwordEdgeList(ctx, "analyze_function", "callers", address, signal),
    fetchZwordEdgeList(ctx, "analyze_function", "callees", address, signal),
    fetchZwordXrefsPaged(ctx, "analyze_function", address, signal),
    fetchZwordFunctionDataRefs(
      ctx,
      "analyze_function",
      address,
      dec.value.graphArtifactId,
      signal,
    ),
    loadStrings(ctx, "analyze_function", signal),
    ctx.loadProcedures("analyze_function", signal),
  ]);
  const instrAddrs = asm.ok
    ? asm.value.instructionAddresses
    : new Set<string>();
  const annsRes = await fetchZwordFunctionAnnotations(
    ctx,
    "analyze_function",
    address,
    instrAddrs,
    signal,
  );
  const procByAddr = new Map<string, string>();
  if (procsRes.ok) {
    for (const row of procsRes.value.rows)
      procByAddr.set(row.address, row.value);
  }
  const strByAddr = new Map<string, ZwordStringRow>();
  if (stringsRes.ok) {
    for (const row of stringsRes.value.rows) strByAddr.set(row.address, row);
  }
  const targetProcedure = zwordProcedureIdentity(address, resolved.value.value);
  const callers = (callersRes.ok ? callersRes.value.items : []).map((item) =>
    zwordProcedureIdentity(
      normalizeZwordAddress(item.address) ?? item.address,
      item.name,
    ),
  );
  const callees = (calleesRes.ok ? calleesRes.value.items : []).map((item) =>
    zwordProcedureIdentity(
      normalizeZwordAddress(item.address) ?? item.address,
      item.name,
    ),
  );
  const incomingReferences = (xrefsRes.ok ? xrefsRes.value.refs : []).map(
    (ref) => ({
      source_address: normalizeZwordAddress(ref.source) ?? ref.source,
      target_address: address,
      source_procedure:
        ref.function != null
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
  const outgoingReferences: FunctionDossier["outgoing_references"] = [];
  const referencedStrings: FunctionDossier["referenced_strings"] = [];
  const referencedNames: FunctionDossier["referenced_names"] = [];
  const globalNames = annsRes.ok
    ? annsRes.value.globalNames
    : new Map<string, string>();
  for (const ref of dataRefsRes.ok ? dataRefsRes.value : []) {
    const src = normalizeZwordAddress(ref.source) ?? ref.source;
    const dst = normalizeZwordAddress(ref.target) ?? ref.target;
    const dstProcName = procByAddr.get(dst);
    outgoingReferences.push({
      source_address: src,
      target_address: dst,
      source_procedure: targetProcedure,
      target_procedure: dstProcName
        ? zwordProcedureIdentity(dst, dstProcName)
        : null,
      kind: {
        available: false as const,
        reason: ref.kind
          ? `Zword reported data reference kind '${ref.kind}' without full operand flags.`
          : "Zword did not report typed reference flags for this edge.",
      },
    });
    const strMatch = strByAddr.get(dst);
    if (strMatch !== undefined)
      referencedStrings.push({ ...strMatch, source_address: src });
    const nameMatch = globalNames.get(dst) ?? dstProcName;
    if (nameMatch !== undefined)
      referencedNames.push({
        address: dst,
        value: nameMatch,
        source_address: src,
      });
  }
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
    assembly: asm.ok ? [...asm.value.assembly] : [],
    comments: annsRes.ok ? [...annsRes.value.comments] : [],
    callers,
    callees,
    incoming_references: incomingReferences,
    outgoing_references: outgoingReferences,
    referenced_strings: referencedStrings,
    referenced_names: referencedNames,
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
      comments: annsRes.ok
        ? { available: true }
        : unavailable("Annotations unavailable."),
      callers: callersRes.ok
        ? { available: true }
        : unavailable(callersRes.error.userMessage ?? callersRes.error.message),
      callees: calleesRes.ok
        ? { available: true }
        : unavailable(calleesRes.error.userMessage ?? calleesRes.error.message),
      references:
        xrefsRes.ok && dataRefsRes.ok
          ? { available: true }
          : unavailable("Partial reference fetch failed."),
      strings_names: stringsRes.ok
        ? { available: true }
        : unavailable("String index unavailable."),
      cfg:
        asm.ok && asm.value.basicBlocks.length > 0
          ? { available: true }
          : unavailable("Basic blocks unavailable."),
    },
    limitations: [...zwordLimitations("analyze_function")],
  });
  const coverage = combineFunctionRelationshipCoverage(
    zwordRelationshipCoverage(
      "callers",
      callersRes.ok ? callersRes.value.status : "partial",
      callersRes.ok && callersRes.value.truncated,
    ),
    zwordRelationshipCoverage(
      "callees",
      calleesRes.ok ? calleesRes.value.status : "partial",
      calleesRes.ok && calleesRes.value.truncated,
    ),
  );
  return ok(
    ctx.exec("analyze_function", dossier, {
      locations: [{ kind: "address", address }],
      relationshipCoverage: coverage,
      rawResult: rawPinMeta(ctx, address, {
        artifact_id: dec.value.artifactId,
        graph_artifact_id: dec.value.graphArtifactId,
        status: dec.value.status,
      }),
    }),
  );
};
