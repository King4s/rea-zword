import type { AnalysisError } from "../domain/analysisErrorBase.js";
import { AnalysisInputError } from "../domain/analysisErrorCore.js";
import type { JsonValue } from "../domain/jsonValue.js";
import type { FunctionDossier } from "../domain/native/functionDossier.js";
import {
  nativeFunctionAnnotationsInputSchema,
  nativeFunctionAnnotationsSchema,
} from "../domain/native/nativeFunctionAnnotations.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import { err, ok, type Result } from "../domain/result.js";
import type { AnalysisExecution } from "../ports/AnalysisProvider.js";
import {
  executeZwordAnalyzeFunction,
  type ZwordOpsContext,
} from "./ZwordAnalysisOps.js";
import { ZWORD_PAGE_LIMIT } from "./ZwordConfiguration.js";
import {
  normalizeZwordAddress,
  zwordAnnotateReplySchema,
  zwordAnnotationsSchema,
} from "./ZwordMappers.js";
import { ZWORD_PROVIDER_ID } from "./ZwordProviderMetadata.js";

const DEFAULT_CALL_BUDGET_MS = 20_000;
const MAX_ANNOTATION_ROWS = 4_096;

interface ZwordAnnotationEntry {
  readonly kind: string;
  readonly address?: string | null | undefined;
  readonly key?: string | null | undefined;
  readonly value?: string | null | undefined;
}

const fetchAllAnnotations = async (
  ctx: ZwordOpsContext,
  operation: string,
  extraArgs: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<readonly ZwordAnnotationEntry[], AnalysisError>> => {
  const entries: ZwordAnnotationEntry[] = [];
  let offset = 0;
  while (entries.length < MAX_ANNOTATION_ROWS) {
    const reply = await ctx.runner.callTool(
      operation,
      "annotations",
      {
        ...extraArgs,
        offset,
        limit: ZWORD_PAGE_LIMIT,
        budget_ms: DEFAULT_CALL_BUDGET_MS,
      },
      { signal },
    );
    if (!reply.ok) return reply;
    const parsed = zwordAnnotationsSchema.safeParse(reply.value);
    if (!parsed.success)
      return err(
        new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
          cause: parsed.error,
          userMessage: "Zword annotations returned an unexpected schema.",
        }),
      );
    for (const entry of parsed.data.entries ?? []) entries.push(entry);
    const next = parsed.data.next_offset ?? null;
    if (next === null || next <= offset) break;
    offset = next;
  }
  return ok(entries);
};

export const fetchZwordFunctionAnnotations = async (
  ctx: ZwordOpsContext,
  operation: string,
  address: string,
  instructionAddresses: ReadonlySet<string>,
  signal?: AbortSignal,
): Promise<
  Result<
    {
      readonly comments: FunctionDossier["comments"];
      readonly globalNames: ReadonlyMap<string, string>;
    },
    AnalysisError
  >
> => {
  const all = await fetchAllAnnotations(ctx, operation, {}, signal);
  if (!all.ok) return all;
  const comments: FunctionDossier["comments"] = [];
  const globalNames = new Map<string, string>();
  for (const entry of all.value) {
    const entryAddr = normalizeZwordAddress(entry.address ?? entry.key);
    if (entryAddr === undefined || !entry.value) continue;
    if (
      (entry.kind === "function_name" || entry.kind === "global_name") &&
      entry.value.length > 0
    ) {
      globalNames.set(entryAddr, entry.value);
    }
    if (entry.kind === "function_comment" && entryAddr === address) {
      comments.push({ address: entryAddr, kind: "comment", text: entry.value });
    } else if (
      entry.kind === "address_comment" &&
      (entryAddr === address || instructionAddresses.has(entryAddr))
    ) {
      comments.push({ address: entryAddr, kind: "inline", text: entry.value });
    }
  }
  return ok({ comments, globalNames });
};

const applySingleEdit = async (
  ctx: ZwordOpsContext,
  operation: string,
  edit: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<number | null, AnalysisError>> => {
  const reply = await ctx.runner.callTool(
    operation,
    "annotate",
    {
      edits: [edit],
      budget_ms: DEFAULT_CALL_BUDGET_MS,
    },
    { signal, exclusive: true },
  );
  if (!reply.ok) return reply;
  const parsed = zwordAnnotateReplySchema.safeParse(reply.value);
  if (!parsed.success)
    return err(
      new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
        cause: parsed.error,
        userMessage: "Zword annotate returned an unexpected schema.",
      }),
    );
  if (
    parsed.data.status === "rejected" ||
    (parsed.data.errors?.length ?? 0) > 0
  )
    return err(
      new AnalysisInputError(operation, {
        userMessage:
          parsed.data.errors?.map((e) => e.message).join("; ") ||
          parsed.data.message ||
          "Zword rejected the annotation edit.",
      }),
    );
  return ok(parsed.data.revision ?? null);
};

const findAnnotationValue = async (
  ctx: ZwordOpsContext,
  operation: string,
  address: string,
  kinds: readonly string[],
  signal?: AbortSignal,
): Promise<Result<string | null, AnalysisError>> => {
  const loaded = await fetchAllAnnotations(ctx, operation, { address }, signal);
  if (!loaded.ok) return loaded;
  for (const entry of loaded.value) {
    const entryAddr = normalizeZwordAddress(entry.address ?? entry.key);
    if (entryAddr === address && kinds.includes(entry.kind)) {
      return ok(entry.value ?? null);
    }
  }
  return ok(null);
};

export const executeZwordListNames = async (
  ctx: ZwordOpsContext,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const [procs, anns] = await Promise.all([
    ctx.loadProcedures("list_names", signal),
    fetchAllAnnotations(ctx, "list_names", {}, signal),
  ]);
  if (!procs.ok) return procs;
  const merged = new Map<string, string>();
  for (const row of procs.value.rows) merged.set(row.address, row.value);
  const extraLimitations = [...procs.value.limitations];
  if (anns.ok) {
    for (const entry of anns.value) {
      const addr = normalizeZwordAddress(entry.address ?? entry.key);
      if (
        addr !== undefined &&
        (entry.kind === "function_name" || entry.kind === "global_name") &&
        entry.value
      ) {
        merged.set(addr, entry.value);
      }
    }
  } else {
    extraLimitations.push("Saved name annotations could not be read.");
  }
  const rows = [...merged.entries()]
    .sort(([a], [b]) =>
      BigInt(a) < BigInt(b) ? -1 : BigInt(a) > BigInt(b) ? 1 : 0,
    )
    .map(([address, value]) => ({ address, value }));
  return ok(ctx.exec("list_names", rows, { limitations: extraLimitations }));
};

export const executeZwordSetAddressName = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const address = normalizeZwordAddress(parameters.address);
  const name = parameters.name;
  if (address === undefined || typeof name !== "string")
    return err(
      new AnalysisInputError("set_address_name", {
        userMessage:
          "set_address_name requires a 0x hexadecimal address and string name.",
      }),
    );
  const procs = await ctx.loadProcedures("set_address_name", signal);
  if (!procs.ok) return procs;
  const isProc = procs.value.rows.some((row) => row.address === address);
  const kind = isProc ? "function_name" : "global_name";
  const trimmed = name.trim();
  const edit: Record<string, JsonValue> =
    trimmed.length === 0
      ? { kind, address, op: "remove" }
      : { kind, address, value: trimmed };
  const revision = await applySingleEdit(ctx, "set_address_name", edit, signal);
  if (!revision.ok) return revision;
  ctx.invalidateProcedures();
  const readback = await findAnnotationValue(
    ctx,
    "set_address_name",
    address,
    [kind],
    signal,
  );
  const verified = readback.ok
    ? trimmed.length === 0
      ? readback.value === null
      : readback.value === trimmed
    : false;
  return ok(
    ctx.exec("set_address_name", verified, {
      locations: [{ kind: "address", address }],
      rawResult: {
        address,
        kind,
        revision: revision.value,
        store_dir: ctx.runner.storeDir ?? null,
      },
    }),
  );
};

export const executeZwordReadComment = async (
  ctx: ZwordOpsContext,
  operation: "comment" | "inline_comment",
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const address = normalizeZwordAddress(parameters.address);
  if (address === undefined)
    return err(
      new AnalysisInputError(operation, {
        userMessage: `${operation} requires a 0x hexadecimal address.`,
      }),
    );
  const kind = operation === "comment" ? "function_comment" : "address_comment";
  const value = await findAnnotationValue(
    ctx,
    operation,
    address,
    [kind],
    signal,
  );
  if (!value.ok) return value;
  return ok(
    ctx.exec(operation, value.value, {
      locations: [{ kind: "address", address }],
    }),
  );
};

export const executeZwordSetComment = async (
  ctx: ZwordOpsContext,
  operation: "set_comment" | "set_inline_comment",
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const address = normalizeZwordAddress(parameters.address);
  const comment = parameters.comment;
  if (address === undefined || typeof comment !== "string")
    return err(
      new AnalysisInputError(operation, {
        userMessage: `${operation} requires a 0x hexadecimal address and string comment.`,
      }),
    );
  const kind =
    operation === "set_comment" ? "function_comment" : "address_comment";
  const edit: Record<string, JsonValue> =
    comment.length === 0
      ? { kind, address, op: "remove" }
      : { kind, address, value: comment };
  const revision = await applySingleEdit(ctx, operation, edit, signal);
  if (!revision.ok) return revision;
  const readback = await findAnnotationValue(
    ctx,
    operation,
    address,
    [kind],
    signal,
  );
  const verified = readback.ok
    ? comment.length === 0
      ? readback.value === null
      : readback.value === comment
    : false;
  return ok(
    ctx.exec(operation, verified, {
      locations: [{ kind: "address", address }],
      rawResult: {
        address,
        kind,
        revision: revision.value,
        store_dir: ctx.runner.storeDir ?? null,
      },
    }),
  );
};

export const executeZwordAnnotateNativeFunction = async (
  ctx: ZwordOpsContext,
  parameters: Readonly<Record<string, JsonValue>>,
  signal?: AbortSignal,
): Promise<Result<AnalysisExecution, AnalysisError>> => {
  const parsed = nativeFunctionAnnotationsInputSchema.safeParse(parameters);
  if (!parsed.success)
    return err(
      new AnalysisInputError("annotate_native_function", {
        userMessage: parsed.error.issues.map((i) => i.message).join("; "),
      }),
    );
  const input = parsed.data;
  if (input.signature !== undefined)
    return err(
      new AnalysisInputError("annotate_native_function", {
        userMessage:
          "Zword's annotate_native_function supports name, comment, and inline_comment. Use provider_id: ghidra or direct zword-mcp apply_type for C prototypes.",
      }),
    );
  const resolved = await ctx.resolveProcedure(
    "annotate_native_function",
    input.procedure,
    "procedure",
    signal,
  );
  if (!resolved.ok) return resolved;
  const address = resolved.value.address;
  const edits: Record<string, JsonValue>[] = [];
  if (input.name !== undefined) {
    edits.push({
      kind: "function_name",
      address,
      value: input.name.trim(),
    });
  }
  if (input.comment !== undefined) {
    edits.push(
      input.comment.length === 0
        ? { kind: "function_comment", address, op: "remove" }
        : { kind: "function_comment", address, value: input.comment },
    );
  }
  if (input.inline_comment !== undefined) {
    edits.push(
      input.inline_comment.length === 0
        ? { kind: "address_comment", address, op: "remove" }
        : { kind: "address_comment", address, value: input.inline_comment },
    );
  }
  const reply = await ctx.runner.callTool(
    "annotate_native_function",
    "annotate",
    { edits, budget_ms: DEFAULT_CALL_BUDGET_MS },
    { signal, exclusive: true },
  );
  if (!reply.ok) return reply;
  const checked = zwordAnnotateReplySchema.safeParse(reply.value);
  if (!checked.success)
    return err(
      new ProviderAdapterError(ZWORD_PROVIDER_ID, "annotate_native_function", {
        cause: checked.error,
        userMessage: "Zword annotate returned an unexpected schema.",
      }),
    );
  if (
    checked.data.status === "rejected" ||
    (checked.data.errors?.length ?? 0) > 0
  )
    return err(
      new AnalysisInputError("annotate_native_function", {
        userMessage:
          checked.data.errors?.map((e) => e.message).join("; ") ||
          checked.data.message ||
          "Zword rejected the annotation batch.",
      }),
    );
  ctx.invalidateProcedures();
  const [readbackAnns, dossierExec] = await Promise.all([
    fetchAllAnnotations(ctx, "annotate_native_function", { address }, signal),
    executeZwordAnalyzeFunction(ctx, { procedure: address }, signal),
  ]);
  if (!dossierExec.ok) return dossierExec;
  let effectiveName = input.name?.trim() ?? resolved.value.value;
  let effectiveComment: string | null =
    input.comment === "" ? null : (input.comment ?? null);
  let effectiveInline: string | null =
    input.inline_comment === "" ? null : (input.inline_comment ?? null);
  if (readbackAnns.ok) {
    effectiveComment = null;
    effectiveInline = null;
    for (const entry of readbackAnns.value) {
      const entryAddr = normalizeZwordAddress(entry.address ?? entry.key);
      if (entryAddr !== address) continue;
      if (entry.kind === "function_name" && entry.value)
        effectiveName = entry.value;
      else if (entry.kind === "function_comment")
        effectiveComment = entry.value ?? null;
      else if (entry.kind === "address_comment")
        effectiveInline = entry.value ?? null;
    }
  }
  const rawDossier = dossierExec.value.result as Record<string, JsonValue>;
  const rawProc = (rawDossier.procedure ?? {}) as Record<string, JsonValue>;
  const alignedDossier = {
    ...rawDossier,
    procedure: {
      ...rawProc,
      address,
      name: effectiveName,
    },
  };
  const result = nativeFunctionAnnotationsSchema.parse({
    annotations: {
      address,
      name: effectiveName,
      comment: effectiveComment,
      inline_comment: effectiveInline,
      signature: "unknown",
      signature_source: "analysis",
      calling_convention: "unknown",
    },
    dossier: alignedDossier,
    effects: {
      scope: "session-analysis-database",
      source_bytes_modified: false,
      persists_after_close: ctx.runner.isPersistentStore === true,
    },
  });
  return ok(
    ctx.exec("annotate_native_function", result as unknown as JsonValue, {
      locations: [{ kind: "address", address }],
      rawResult: {
        address,
        revision: checked.data.revision ?? null,
        store_dir: ctx.runner.storeDir ?? null,
      },
    }),
  );
};
