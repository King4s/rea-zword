import type { AnalysisOperation } from "../ports/AnalysisProvider.js";

export const ZWORD_PROVIDER_ID = "zword";
export const ZWORD_VERIFIED_VERSION = "0.2.7";

export const ZWORD_PROVIDER_IDENTITY = Object.freeze({
  id: ZWORD_PROVIDER_ID,
  name: "Zword",
  version: null,
});

export const ZWORD_OPERATIONS = Object.freeze([
  "list_documents",
  "list_segments",
  "read_binary_inventory_summary",
  "list_procedures",
  "search_procedures",
  "list_names",
  "set_address_name",
  "comment",
  "set_comment",
  "inline_comment",
  "set_inline_comment",
  "annotate_native_function",
  "list_strings",
  "search_strings",
  "read_bytes",
  "search_bytes",
  "address_to_file_offset",
  "resolve_containing_procedure",
  "procedure_info",
  "procedure_address",
  "address_name",
  "procedure_pseudo_code",
  "procedure_assembly",
  "analyze_function",
  "procedure_callers",
  "procedure_callees",
  "xrefs",
] as const satisfies readonly Exclude<AnalysisOperation, "health">[]);

export type ZwordOperation = (typeof ZWORD_OPERATIONS)[number];

/** Public tool names corresponding to ZWORD_OPERATIONS (maps internal summary op to binary_overview). */
export const ZWORD_PUBLIC_OPERATIONS = Object.freeze(
  ZWORD_OPERATIONS.map((operation) =>
    operation === "read_binary_inventory_summary"
      ? "binary_overview"
      : operation,
  ),
);

export const isZwordOperation = (
  operation: AnalysisOperation,
): operation is ZwordOperation =>
  (ZWORD_OPERATIONS as readonly string[]).includes(operation);

export const ZWORD_COMMAND_REMEDIATION =
  "Set REA_ZWORD_COMMAND to the absolute path of the zword executable (not zword-mcp). Optionally set REA_ZWORD_MCP_COMMAND to the sibling zword-mcp executable.";

export const ZWORD_NOT_CONFIGURED_REMEDIATION =
  "Install Zword v0.2.7 or newer, set REA_ZWORD_COMMAND to the absolute path of zword, and restart REA.";

export const ZWORD_RELEASE_VERIFICATION_EXPLANATION =
  "Compares Zword's reported --version output against the release verified with this REA build; it does not authenticate executable bytes or guarantee target correctness.";

export const ZWORD_UNVERIFIED_VERSION_REMEDIATION = `Install Zword ${ZWORD_VERIFIED_VERSION} (or verify compatibility with your installed build) and restart REA.`;
