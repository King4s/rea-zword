import {
  DEFAULT_REGEX_MATCHING_DEADLINE,
  type RegexMatchingDeadline,
} from "../config/regexMatchingDeadline.js";
import {
  DEFAULT_REGEX_WORKER_HEAP_REQUEST,
  type RegexWorkerHeapRequest,
} from "../config/regexWorkerHeapRequest.js";
import type {
  CapabilityDescriptor,
  ProviderAvailability,
} from "../ports/AnalysisProvider.js";
import { launchRegexMatchingLimitation } from "../process/RegexMatcher.js";
import { ZWORD_MAX_FUNCTION_TEXT_BYTES } from "./ZwordConfiguration.js";
import {
  ZWORD_OPERATIONS,
  ZWORD_PROVIDER_IDENTITY,
  type ZwordOperation,
} from "./ZwordProviderMetadata.js";

export const ZWORD_PROVENANCE =
  "Zword static analysis: addresses, instruction bytes, and file offsets are observed from the input bytes; function boundaries, names from heuristics, references, and pseudocode are inferred, never original source.";

export const ZWORD_DISCOVERY_LIMITATION =
  "Zword reports discovered function candidates from control flow, unwind/runtime tables, and symbols. When discovery is partial, additional functions may exist in unreached executable bytes.";

export const ZWORD_RELATIONSHIP_LIMITATION =
  "Zword reports direct calls, tail jumps, conditional branches, and named-slot transfers. Indirect transfers through registers, vtables, or unresolved jump tables are excluded; an empty result does not prove absence.";

export const ZWORD_STRING_LIMITATION =
  "Zword scans ASCII, UTF-8, and UTF-16LE strings across the image. REA exposes mapped entries with a virtual address; unmapped header/file-only strings are omitted and an empty search is not proof of absence.";

export const ZWORD_BYTES_LIMITATION =
  "Bytes are read from original file-backed virtual memory via chunked Zword read_native_bytes requests; unmapped or short ranges return fewer bytes with complete: false.";

export const ZWORD_TEXT_LIMITATION = `Pseudocode and assembly are exact Zword output (at most ${String(ZWORD_MAX_FUNCTION_TEXT_BYTES)} bytes per decompilation), not directly comparable byte-for-byte with another provider's text.`;

export const ZWORD_ANNOTATION_LIMITATION =
  "Annotations modify analysis metadata in the Zword store (never executable bytes). When REA_ZWORD_STORE_DIR is set they persist across sessions and are shared with direct zword-mcp; in ephemeral store mode they expire on close.";

export const ZWORD_VALUE_FLOW_UNAVAILABLE =
  "REA's Zword provider does not map Zword value-origin/use queries to native def-use observations; use direct zword-mcp caller_args/value_origin/value_uses tools when needed.";

export const zwordLimitations = (
  operation: ZwordOperation,
): readonly string[] => {
  switch (operation) {
    case "list_documents":
    case "list_segments":
    case "read_binary_inventory_summary":
    case "address_to_file_offset":
      return [ZWORD_PROVENANCE];
    case "list_procedures":
    case "search_procedures":
    case "procedure_address":
    case "procedure_info":
    case "resolve_containing_procedure":
    case "address_name":
      return [ZWORD_PROVENANCE, ZWORD_DISCOVERY_LIMITATION];
    case "list_names":
    case "comment":
    case "inline_comment":
      return [ZWORD_PROVENANCE, ZWORD_ANNOTATION_LIMITATION];
    case "set_address_name":
    case "set_comment":
    case "set_inline_comment":
    case "annotate_native_function":
      return [ZWORD_ANNOTATION_LIMITATION];
    case "list_strings":
    case "search_strings":
      return [ZWORD_PROVENANCE, ZWORD_STRING_LIMITATION];
    case "read_bytes":
    case "search_bytes":
      return [ZWORD_PROVENANCE, ZWORD_BYTES_LIMITATION];
    case "procedure_callers":
    case "procedure_callees":
    case "xrefs":
      return [ZWORD_PROVENANCE, ZWORD_RELATIONSHIP_LIMITATION];
    case "procedure_pseudo_code":
    case "procedure_assembly":
    case "analyze_function":
      return [ZWORD_PROVENANCE, ZWORD_TEXT_LIMITATION];
  }
};

export const zwordCapabilities = (
  availability: ProviderAvailability,
  deadline: RegexMatchingDeadline = DEFAULT_REGEX_MATCHING_DEADLINE,
  heapRequest: RegexWorkerHeapRequest = DEFAULT_REGEX_WORKER_HEAP_REQUEST,
): readonly CapabilityDescriptor[] =>
  ZWORD_OPERATIONS.map((operation) => ({
    provider: ZWORD_PROVIDER_IDENTITY,
    operation,
    ...(operation === "analyze_function"
      ? {
          nativeValueFlow: {
            status: "unavailable" as const,
            reason: ZWORD_VALUE_FLOW_UNAVAILABLE,
          },
        }
      : {}),
    ...(operation === "procedure_pseudo_code"
      ? {
          independentDecompile: true as const,
          callDestinationDecompile: true as const,
        }
      : {}),
    ...(availability.status === "available"
      ? ({ available: true, reason: null } as const)
      : ({
          available: false,
          reason: availability.reason,
          availabilityCode: availability.code,
          remediation: availability.remediation,
        } as const)),
    cachePolicy: "live",
    effects: {
      mutatesArtifact: false,
      launchesProcess: true,
      mayShowUi: false,
      mayAccessNetwork: false,
      mayWriteFilesystem: true,
      changesPermissions: false,
      requiresRoot: false,
    },
    limitations: [
      ...zwordLimitations(operation),
      ...(operation === "search_strings" || operation === "search_procedures"
        ? [launchRegexMatchingLimitation(deadline, heapRequest)]
        : []),
    ],
  }));
