import type { RegexMatchingDeadline } from "../config/regexMatchingDeadline.js";
import type { RegexWorkerHeapRequest } from "../config/regexWorkerHeapRequest.js";
import type { AnalysisError } from "../domain/analysisErrorBase.js";
import {
  AnalysisCapabilityUnavailableError,
  AnalysisInputError,
  cancelledBy,
  isAborted,
} from "../domain/analysisErrorCore.js";
import type { AnalysisProfileCommitment } from "../domain/analysisProfile.js";
import {
  analysisSearchPredicate,
  analysisSearchQuerySchema,
  type AnalysisSearchQuery,
} from "../domain/analysisSearch.js";
import type { BinaryTarget } from "../domain/binaryTargetTypes.js";
import { analysisInputErrorFromIssues } from "../domain/inputIssueProjection.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import { extractRequiredRegexLiteral } from "../domain/regexLiteralCandidate.js";
import { err, ok, type Result } from "../domain/result.js";
import {
  createAnalysisExecution,
  type AnalysisClient,
  type AnalysisExecution,
  type AnalysisOperation,
  type CreateAnalysisExecutionOptions,
  type ExecutionOptions,
} from "../ports/AnalysisProvider.js";
import {
  launchRegexMatchingLimitation,
  matchRegexValues,
  snapshotRegexConfiguration,
  type RegexConfigurationSnapshot,
} from "../process/RegexMatcher.js";
import {
  executeZwordAnalyzeFunction,
  executeZwordAssembly,
  executeZwordPseudocode,
  executeZwordReadBytes,
  type ZwordOpsContext,
} from "./ZwordAnalysisOps.js";
import { executeZwordStringList } from "./ZwordStringsOps.js";
import {
  executeZwordCallersOrCallees,
  executeZwordXrefs,
} from "./ZwordReferenceOps.js";
import {
  executeZwordAnnotateNativeFunction,
  executeZwordListNames,
  executeZwordReadComment,
  executeZwordSetAddressName,
  executeZwordSetComment,
} from "./ZwordAnnotationsOps.js";
import {
  executeZwordAddressToFileOffset,
  executeZwordInventorySummary,
  executeZwordListSegments,
  executeZwordProcedureInfo,
  executeZwordResolveContainingProcedure,
  executeZwordSearchBytes,
} from "./ZwordInspectOps.js";
import {
  ZWORD_MAX_INVENTORY_ROWS,
  ZWORD_PAGE_LIMIT,
} from "./ZwordConfiguration.js";
import {
  normalizeZwordAddress,
  zwordFunctionAtSchema,
  zwordListFunctionsSchema,
  type ZwordProcedureRow,
  type ZwordStringRow,
} from "./ZwordMappers.js";
import type { ZwordMcpRunner } from "./ZwordMcpSession.js";
import { zwordLimitations } from "./ZwordProviderCapabilities.js";
import {
  isZwordOperation,
  ZWORD_PROVIDER_ID,
  type ZwordOperation,
} from "./ZwordProviderMetadata.js";

const DEFAULT_CALL_BUDGET_MS = 20_000;

export interface ZwordSessionClientOptions {
  readonly regexMatchingDeadline: RegexMatchingDeadline;
  readonly regexWorkerHeapRequest: RegexWorkerHeapRequest;
  readonly prepareBudgetMs: number;
}

export class ZwordSessionClient implements AnalysisClient {
  #closed = false;
  #prepared = false;
  #procedures:
    | {
        readonly rows: readonly ZwordProcedureRow[];
        readonly limitations: readonly string[];
      }
    | undefined;
  #strings:
    | {
        readonly rows: readonly ZwordStringRow[];
        readonly limitations: readonly string[];
      }
    | undefined;
  readonly #graphArtifactCache = new Map<string, string>();
  readonly #ops: ZwordOpsContext;

  constructor(
    private readonly target: BinaryTarget,
    private readonly profile: AnalysisProfileCommitment,
    private readonly runner: ZwordMcpRunner,
    private readonly options: ZwordSessionClientOptions,
  ) {
    this.#ops = {
      target,
      runner,
      regexMatchingDeadline: options.regexMatchingDeadline,
      regexWorkerHeapRequest: options.regexWorkerHeapRequest,
      graphArtifactCache: this.#graphArtifactCache,
      exec: (operation, result, extra) => this.#exec(operation, result, extra),
      loadProcedures: (operation, signal) =>
        this.#loadProcedures(operation, signal),
      invalidateProcedures: () => {
        this.#procedures = undefined;
      },
      resolveProcedure: (operation, raw, field, signal) =>
        this.#resolveProcedure(operation, raw, field, signal),
      getCachedStrings: () => this.#strings,
      setCachedStrings: (value) => {
        this.#strings = value;
      },
    };
  }

  pendingCommandStops() {
    return this.runner.hasPendingCleanup
      ? [{ providerId: ZWORD_PROVIDER_ID, unconfirmedStops: 1 }]
      : [];
  }

  async close(): Promise<Result<null, AnalysisError>> {
    this.#closed = true;
    this.#procedures = undefined;
    this.#strings = undefined;
    this.#graphArtifactCache.clear();
    return this.runner.close();
  }

  async execute(
    operation: AnalysisOperation,
    parameters: Readonly<Record<string, JsonValue>>,
    options: ExecutionOptions = {},
  ): Promise<Result<AnalysisExecution, AnalysisError>> {
    if (this.#closed)
      return err(
        new AnalysisCapabilityUnavailableError(
          ZWORD_PROVIDER_ID,
          operation,
          "This Zword session is closed.",
        ),
      );
    if (isAborted(options.signal))
      return err(cancelledBy(operation, options.signal));
    if (operation === "health") {
      const ready = await this.runner.ensureReady(operation, options.signal);
      if (!ready.ok) return ready;
      return ok(
        createAnalysisExecution(
          {
            ready: true,
            zword: {
              version: this.profile.provider.version,
              binary_id: ready.value,
              store_dir: this.runner.storeDir ?? null,
              persistent_store: this.runner.isPersistentStore === true,
            },
          },
          this.profile.provider,
          { analysisProfile: this.profile },
        ),
      );
    }
    if (!isZwordOperation(operation))
      return err(
        new AnalysisCapabilityUnavailableError(
          ZWORD_PROVIDER_ID,
          operation,
          "Zword supports native procedure/string/name lookup, annotations, pseudocode, assembly, references, bytes, and dossiers; this operation needs another provider.",
        ),
      );
    const document = parameters.document;
    if (document !== undefined && document !== this.target.path)
      return err(
        new AnalysisInputError(
          operation,
          {
            userMessage:
              "A Zword session analyzes one target binary; omit document or pass the opened target path.",
          },
          [
            {
              path: ["document"],
              reason: "invalid_value",
              expected: this.target.path,
            },
          ],
        ),
      );

    let search: AnalysisSearchQuery | undefined;
    let regex: RegexConfigurationSnapshot | undefined;
    if (operation === "search_strings" || operation === "search_procedures") {
      const parsed = analysisSearchQuerySchema.safeParse(parameters);
      if (!parsed.success)
        return err(
          analysisInputErrorFromIssues(
            operation,
            parsed.error.issues,
            parameters,
          ),
        );
      search = parsed.data;
      if (search.mode === "regex") {
        const admitted = snapshotRegexConfiguration(
          this.options.regexMatchingDeadline,
          this.options.regexWorkerHeapRequest,
        );
        if (!admitted.ok) return admitted;
        regex = admitted.value;
      }
    }

    if (operation === "list_documents")
      return ok(
        createAnalysisExecution([this.target.path], this.profile.provider, {
          analysisProfile: this.profile,
          cachePolicy: "live",
        }),
      );

    if (
      operation !== "read_bytes" &&
      operation !== "search_bytes" &&
      operation !== "list_segments" &&
      operation !== "address_to_file_offset" &&
      operation !== "comment" &&
      operation !== "inline_comment" &&
      operation !== "set_comment" &&
      operation !== "set_inline_comment"
    ) {
      const prepared = await this.#ensurePrepared(operation, options.signal);
      if (!prepared.ok) return prepared;
    }

    return this.#dispatch(operation, parameters, options, search, regex);
  }

  async #ensurePrepared(
    operation: string,
    signal?: AbortSignal,
  ): Promise<Result<void, AnalysisError>> {
    if (this.#prepared) return ok(undefined);
    const res = await this.runner.callTool(
      operation,
      "prepare_binary",
      { budget_ms: this.options.prepareBudgetMs, strings: true },
      {
        signal,
        timeoutMs: Math.max(this.options.prepareBudgetMs + 10_000, 60_000),
      },
    );
    if (!res.ok) return res;
    this.#prepared = true;
    return ok(undefined);
  }

  async #dispatch(
    operation: ZwordOperation,
    parameters: Readonly<Record<string, JsonValue>>,
    options: ExecutionOptions,
    search: AnalysisSearchQuery | undefined,
    regex: RegexConfigurationSnapshot | undefined,
  ): Promise<Result<AnalysisExecution, AnalysisError>> {
    switch (operation) {
      case "list_documents":
        return ok(
          createAnalysisExecution([this.target.path], this.profile.provider, {
            analysisProfile: this.profile,
            cachePolicy: "live",
          }),
        );
      case "list_segments":
        return executeZwordListSegments(this.#ops, options.signal);
      case "read_binary_inventory_summary":
        return executeZwordInventorySummary(this.#ops, options.signal);
      case "search_bytes":
        return executeZwordSearchBytes(this.#ops, parameters, options.signal);
      case "address_to_file_offset":
        return executeZwordAddressToFileOffset(
          this.#ops,
          parameters,
          options.signal,
        );
      case "resolve_containing_procedure":
        return executeZwordResolveContainingProcedure(
          this.#ops,
          parameters,
          options.signal,
        );
      case "procedure_info":
        return executeZwordProcedureInfo(this.#ops, parameters, options.signal);
      case "annotate_native_function":
        return executeZwordAnnotateNativeFunction(
          this.#ops,
          parameters,
          options.signal,
        );
      case "list_procedures":
      case "search_procedures":
        return this.#procedureList(operation, search, regex, options.signal);
      case "list_names":
        return executeZwordListNames(this.#ops, options.signal);
      case "set_address_name":
        return executeZwordSetAddressName(
          this.#ops,
          parameters,
          options.signal,
        );
      case "comment":
      case "inline_comment":
        return executeZwordReadComment(
          this.#ops,
          operation,
          parameters,
          options.signal,
        );
      case "set_comment":
      case "set_inline_comment":
        return executeZwordSetComment(
          this.#ops,
          operation,
          parameters,
          options.signal,
        );
      case "procedure_address":
        return this.#procedureAddress(parameters, options.signal);
      case "address_name":
        return this.#addressName(parameters, options.signal);
      case "procedure_pseudo_code":
        return executeZwordPseudocode(this.#ops, parameters, options.signal);
      case "procedure_assembly":
        return executeZwordAssembly(this.#ops, parameters, options.signal);
      case "procedure_callers":
      case "procedure_callees":
        return executeZwordCallersOrCallees(
          this.#ops,
          operation,
          parameters,
          options.signal,
        );
      case "xrefs":
        return executeZwordXrefs(this.#ops, parameters, options.signal);
      case "list_strings":
      case "search_strings":
        return executeZwordStringList(
          this.#ops,
          operation,
          parameters,
          search,
          regex,
          options.signal,
        );
      case "read_bytes":
        return executeZwordReadBytes(this.#ops, parameters, options.signal);
      case "analyze_function":
        return executeZwordAnalyzeFunction(
          this.#ops,
          parameters,
          options.signal,
        );
    }
  }

  #exec(
    operation: ZwordOperation,
    result: JsonValue,
    extra: Pick<
      CreateAnalysisExecutionOptions,
      | "locations"
      | "limitations"
      | "rawResult"
      | "relationshipCoverage"
      | "referenceCoverageGaps"
      | "referencesTruncated"
    > = {},
  ): AnalysisExecution {
    return createAnalysisExecution(result, this.profile.provider, {
      analysisProfile: this.profile,
      cachePolicy: "live",
      ...(extra.locations === undefined ? {} : { locations: extra.locations }),
      ...(extra.rawResult === undefined ? {} : { rawResult: extra.rawResult }),
      ...(extra.relationshipCoverage === undefined
        ? {}
        : { relationshipCoverage: extra.relationshipCoverage }),
      ...(extra.referenceCoverageGaps === undefined
        ? {}
        : { referenceCoverageGaps: extra.referenceCoverageGaps }),
      ...(extra.referencesTruncated === undefined
        ? {}
        : { referencesTruncated: extra.referencesTruncated }),
      limitations: [
        ...zwordLimitations(operation),
        ...(extra.limitations ?? []),
      ],
    });
  }

  async #loadProcedures(
    operation: string,
    signal?: AbortSignal,
  ): Promise<
    Result<
      {
        readonly rows: readonly ZwordProcedureRow[];
        readonly limitations: readonly string[];
      },
      AnalysisError
    >
  > {
    if (this.#procedures !== undefined) return ok(this.#procedures);
    const rows: ZwordProcedureRow[] = [];
    const limitations: string[] = [];
    let offset: number | null = 0;
    while (offset !== null && rows.length < ZWORD_MAX_INVENTORY_ROWS) {
      const reply = await this.runner.callTool(
        operation,
        "list_functions",
        {
          offset,
          limit: ZWORD_PAGE_LIMIT,
          budget_ms: DEFAULT_CALL_BUDGET_MS,
        },
        { signal },
      );
      if (!reply.ok) return reply;
      const parsed = zwordListFunctionsSchema.safeParse(reply.value);
      if (!parsed.success)
        return err(
          new ProviderAdapterError(ZWORD_PROVIDER_ID, operation, {
            cause: parsed.error,
            userMessage: "Zword list_functions returned an unexpected schema.",
          }),
        );
      for (const fn of parsed.data.functions ?? []) {
        const address = normalizeZwordAddress(fn.address) ?? fn.address;
        const name =
          fn.name !== undefined && fn.name !== null && fn.name.length > 0
            ? fn.name
            : address;
        rows.push({
          address,
          value: name,
          end:
            fn.end !== undefined && fn.end !== null
              ? (normalizeZwordAddress(fn.end) ?? fn.end)
              : null,
        });
      }
      if (offset === 0 && parsed.data.index?.discovery_status === "partial") {
        limitations.push(
          "Zword reported partial function discovery; additional functions may exist in unreached executable bytes.",
        );
      }
      const next = parsed.data.next_offset ?? null;
      if (next === null || next <= offset) break;
      offset = next;
    }
    if (rows.length >= ZWORD_MAX_INVENTORY_ROWS) {
      limitations.push(
        `Procedure inventory capped at ${String(ZWORD_MAX_INVENTORY_ROWS)} entries.`,
      );
    }
    this.#procedures = { rows, limitations };
    return ok(this.#procedures);
  }

  async #procedureList(
    operation: "list_procedures" | "search_procedures",
    query: AnalysisSearchQuery | undefined,
    regex: RegexConfigurationSnapshot | undefined,
    signal?: AbortSignal,
  ): Promise<Result<AnalysisExecution, AnalysisError>> {
    const loaded = await this.#loadProcedures(operation, signal);
    if (!loaded.ok) return loaded;
    let selected = loaded.value.rows;
    const extraLimitations = [...loaded.value.limitations];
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
          pre === undefined
            ? selected
            : selected.filter((row) => pre(row.value));
        const matched = await matchRegexValues({
          operation,
          pattern: query.pattern,
          caseSensitive: query.case_sensitive,
          values: candidates.map((row) => row.value),
          signal,
          deadline: regex?.deadline ?? this.options.regexMatchingDeadline,
          heapRequest:
            regex?.heapRequest ?? this.options.regexWorkerHeapRequest,
        });
        if (!matched.ok) return matched;
        selected = matched.value.map((idx) => candidates[idx]!);
        extraLimitations.push(
          launchRegexMatchingLimitation(
            regex?.deadline ?? this.options.regexMatchingDeadline,
            regex?.heapRequest ?? this.options.regexWorkerHeapRequest,
          ),
        );
      } else {
        const predicate = analysisSearchPredicate(query);
        selected = selected.filter((row) => predicate(row.value));
      }
    }
    return ok(
      this.#exec(
        operation,
        selected.map((row) => ({ address: row.address, value: row.value })),
        { limitations: extraLimitations },
      ),
    );
  }

  async #resolveProcedure(
    operation: string,
    raw: unknown,
    field: "procedure" | "address",
    signal?: AbortSignal,
  ): Promise<Result<ZwordProcedureRow, AnalysisError>> {
    if (typeof raw !== "string" || raw.length === 0)
      return err(
        new AnalysisInputError(
          operation,
          { userMessage: `Zword requires a ${field} name or 0x address.` },
          [{ path: [field], reason: "missing_argument" }],
        ),
      );
    const asAddress = normalizeZwordAddress(raw);
    const loaded = await this.#loadProcedures(operation, signal);
    if (!loaded.ok) return loaded;
    if (asAddress !== undefined) {
      const exact = loaded.value.rows.find((row) => row.address === asAddress);
      if (exact !== undefined) return ok(exact);
      const reply = await this.runner.callTool(
        operation,
        "function_at",
        { address: asAddress, budget_ms: DEFAULT_CALL_BUDGET_MS },
        { signal },
      );
      if (!reply.ok) return reply;
      const parsed = zwordFunctionAtSchema.safeParse(reply.value);
      const fn = parsed.success ? parsed.data.function : null;
      if (fn !== null && fn !== undefined) {
        const addr = normalizeZwordAddress(fn.address) ?? fn.address;
        return ok({
          address: addr,
          value: fn.name && fn.name.length > 0 ? fn.name : addr,
          end:
            fn.end !== undefined && fn.end !== null
              ? (normalizeZwordAddress(fn.end) ?? fn.end)
              : null,
        });
      }
      return ok({ address: asAddress, value: asAddress, end: null });
    }
    const matches = loaded.value.rows.filter((row) => row.value === raw);
    if (matches.length === 1) return ok(matches[0]!);
    if (matches.length > 1)
      return err(
        new AnalysisInputError(operation, {
          userMessage: `Procedure name ${JSON.stringify(raw)} is ambiguous (${String(matches.length)} matches); select an exact 0x address from list_procedures.`,
        }),
      );
    return err(
      new AnalysisInputError(operation, {
        userMessage: `No Zword procedure named ${JSON.stringify(raw)} was found; select a name or 0x address from list_procedures.`,
      }),
    );
  }

  async #procedureAddress(
    parameters: Readonly<Record<string, JsonValue>>,
    signal?: AbortSignal,
  ): Promise<Result<AnalysisExecution, AnalysisError>> {
    const resolved = await this.#resolveProcedure(
      "procedure_address",
      parameters.procedure,
      "procedure",
      signal,
    );
    if (!resolved.ok) return resolved;
    return ok(
      this.#exec("procedure_address", resolved.value.address, {
        locations: [{ kind: "address", address: resolved.value.address }],
      }),
    );
  }

  async #addressName(
    parameters: Readonly<Record<string, JsonValue>>,
    signal?: AbortSignal,
  ): Promise<Result<AnalysisExecution, AnalysisError>> {
    const address = normalizeZwordAddress(parameters.address);
    if (address === undefined)
      return err(
        new AnalysisInputError(
          "address_name",
          { userMessage: "Pass an explicit 0x-prefixed hexadecimal address." },
          [{ path: ["address"], reason: "invalid_format" }],
        ),
      );
    const reply = await this.runner.callTool(
      "address_name",
      "function_at",
      { address, budget_ms: DEFAULT_CALL_BUDGET_MS },
      { signal },
    );
    if (!reply.ok) return reply;
    const parsed = zwordFunctionAtSchema.safeParse(reply.value);
    const fn = parsed.success ? parsed.data.function : null;
    const name =
      fn?.name !== undefined && fn.name !== null && fn.name.length > 0
        ? fn.name
        : fn !== null && fn !== undefined
          ? (normalizeZwordAddress(fn.address) ?? fn.address)
          : null;
    return ok(
      this.#exec("address_name", name, {
        locations: [{ kind: "address", address }],
      }),
    );
  }
}
