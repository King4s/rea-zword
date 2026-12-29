import type { AnalysisError } from "../domain/analysisErrorBase.js";
import { AnalysisInputError } from "../domain/analysisErrorCore.js";
import {
  analysisSearchPredicate,
  type AnalysisSearchQuery,
} from "../domain/analysisSearch.js";
import type { JsonValue } from "../domain/jsonValue.js";
import { ProviderAdapterError } from "../domain/providerAdapterError.js";
import { extractRequiredRegexLiteral } from "../domain/regexLiteralCandidate.js";
import { err, ok, type Result } from "../domain/result.js";
import type { AnalysisExecution } from "../ports/AnalysisProvider.js";
import {
  launchRegexMatchingLimitation,
  matchRegexValues,
  type RegexConfigurationSnapshot,
} from "../process/RegexMatcher.js";
import type { ZwordOpsContext } from "./ZwordAnalysisOps.js";
import {
  ZWORD_MAX_STRING_ROWS,
  ZWORD_PAGE_LIMIT,
} from "./ZwordConfiguration.js";
import {
  mapZwordStringRow,
  normalizeZwordAddress,
  zwordStringsSchema,
  type ZwordStringRow,
} from "./ZwordMappers.js";
import { ZWORD_PROVIDER_ID } from "./ZwordProviderMetadata.js";
import { boundedPageLimit, paginationShouldAdvance } from "./zwordKernel.js";

export const loadZwordStrings = async (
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
    const pageLimit = boundedPageLimit(
      rows.length,
      ZWORD_MAX_STRING_ROWS,
      ZWORD_PAGE_LIMIT,
    );
    if (pageLimit === 0) break;
    const reply = await ctx.runner.callTool(
      operation,
      "search_strings",
      { offset, limit: pageLimit },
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
    if (
      !paginationShouldAdvance(
        offset,
        next !== null,
        next ?? 0,
        rows.length,
        ZWORD_MAX_STRING_ROWS,
      )
    )
      break;
    offset = next!;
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
  const loaded = await loadZwordStrings(ctx, operation, signal);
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
