import { z } from "zod";

import type { JsonValue } from "../domain/jsonValue.js";
import type { FunctionDossier } from "../domain/native/functionDossier.js";
import type { RelationshipCoverage } from "../domain/relationshipCoverage.js";
import { isValidHexAddress } from "./zwordKernel.js";

export const zwordAddressString = (raw: string | number | bigint): string => {
  const value = typeof raw === "bigint" ? raw : BigInt(raw);
  return `0x${value.toString(16)}`;
};

export const normalizeZwordAddress = (raw: unknown): string | undefined => {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!isValidHexAddress(trimmed)) return undefined;
  return `0x${BigInt(trimmed).toString(16)}`;
};

export const zwordFunctionRowSchema = z.object({
  address: z.string(),
  name: z.string().nullable().optional(),
  end: z.string().nullable().optional(),
  size: z.number().int().nonnegative().nullable().optional(),
  confidence: z.string().nullable().optional(),
  extent: z.string().nullable().optional(),
  evidence: z.array(z.string()).optional(),
  named_by: z.array(z.string()).optional(),
  name_inferred_from: z.string().nullable().optional(),
});

export const zwordListFunctionsSchema = z.object({
  functions: z.array(zwordFunctionRowSchema).optional(),
  next_offset: z.number().int().nullable().optional(),
  index: z
    .object({
      discovery_status: z.string().optional(),
      status: z.string().optional(),
      functions: z.number().int().nonnegative().optional(),
      unexplored_bytes: z.number().int().nonnegative().optional(),
    })
    .passthrough()
    .optional(),
});

export const zwordFunctionAtSchema = z.object({
  status: z.string().optional(),
  match: z.string().nullable().optional(),
  function: z
    .object({
      address: z.string(),
      name: z.string().nullable().optional(),
      end: z.string().nullable().optional(),
    })
    .passthrough()
    .nullable()
    .optional(),
});

export const zwordDecompileSchema = z.object({
  address: z.string(),
  status: z.string().optional(),
  analysis_status: z.string().optional(),
  complete_text: z.boolean().optional(),
  next_offset: z.number().int().nullable().optional(),
  pseudocode: z.string().optional(),
  lines: z.array(z.object({ text: z.string() }).passthrough()).optional(),
  decompilation: z
    .object({
      artifact_id: z.string(),
      graph_artifact_id: z.string().optional(),
      status: z.string().optional(),
      ir_status: z.string().optional(),
      line_count: z.number().int().nonnegative().optional(),
      note: z.string().optional(),
    })
    .passthrough()
    .optional(),
});

export const zwordAnalyzeFunctionSchema = z.object({
  address: z.string().optional(),
  artifact_id: z.string().optional(),
  block_count: z.number().int().nonnegative().optional(),
  instruction_count: z.number().int().nonnegative().optional(),
  status: z.string().optional(),
  graph: z.object({ artifact_id: z.string().optional() }).optional(),
});

export const zwordPinnedBlockSchema = z.object({
  start: z.string(),
  successors: z.array(z.string()).optional(),
  instructions: z
    .array(
      z.object({
        address: z.string(),
        bytes: z.string().optional(),
        text: z.string().optional(),
        instruction: z.string().optional(),
        size: z.number().int().nonnegative().optional(),
      }),
    )
    .optional(),
});

export type ZwordPinnedBlock = z.infer<typeof zwordPinnedBlockSchema>;

export const zwordPinnedFunctionSchema = z.object({
  blocks: z.array(zwordPinnedBlockSchema).optional(),
  next_offset: z.number().int().nullable().optional(),
});

export const zwordDataRefsSchema = z.object({
  blocks: z
    .array(
      z.object({
        address: z.string(),
        references: z
          .array(
            z.object({
              source: z.string(),
              target: z.string(),
              kind: z.string().optional(),
              bytes: z.string().optional(),
              size: z.number().int().nonnegative().optional(),
            }),
          )
          .optional(),
      }),
    )
    .optional(),
  next_offset: z.number().int().nullable().optional(),
});

export const zwordInstructionsAtSchema = z.object({
  instructions: z
    .array(
      z.object({
        address: z.string(),
        bytes: z.string().optional(),
        instruction: z.string().optional(),
        text: z.string().optional(),
      }),
    )
    .optional(),
});

export const zwordCallersSchema = z.object({
  status: z.string().optional(),
  callers: z
    .array(
      z.object({
        address: z.string(),
        name: z.string().nullable().optional(),
        via: z.string().optional(),
      }),
    )
    .optional(),
  next_offset: z.number().int().nullable().optional(),
  total: z.number().int().nonnegative().optional(),
  note: z.string().optional(),
});

export const zwordCalleesSchema = z.object({
  status: z.string().optional(),
  callees: z
    .array(
      z.object({
        address: z.string(),
        name: z.string().nullable().optional(),
        via: z.string().optional(),
      }),
    )
    .optional(),
  next_offset: z.number().int().nullable().optional(),
  total: z.number().int().nonnegative().optional(),
  note: z.string().optional(),
});

export const zwordXrefsSchema = z.object({
  status: z.string().optional(),
  references: z
    .array(
      z.object({
        source: z.string(),
        kind: z.string().optional(),
        function: z
          .object({
            address: z.string(),
            name: z.string().nullable().optional(),
          })
          .passthrough()
          .nullable()
          .optional(),
      }),
    )
    .optional(),
  next_offset: z.number().int().nullable().optional(),
  total: z.number().int().nonnegative().optional(),
});

export const zwordStringsSchema = z.object({
  status: z.string().optional(),
  strings: z
    .array(
      z.object({
        address: z.string().nullable().optional(),
        text: z.string(),
        encoding: z.string().optional(),
        byte_length: z.number().int().nonnegative().optional(),
        nul_terminated: z.boolean().optional(),
      }),
    )
    .optional(),
  next_offset: z.number().int().nullable().optional(),
  total: z.number().int().nonnegative().optional(),
});

export const zwordReadBytesSchema = z.object({
  address: z.string(),
  data_base64: z.string(),
  file_offset: z.number().int().nonnegative().nullable().optional(),
});

export const zwordAnnotationEntrySchema = z
  .object({
    kind: z.string(),
    address: z.string().nullable().optional(),
    value: z.string().nullable().optional(),
    key: z.string().nullable().optional(),
    variable: z.string().nullable().optional(),
  })
  .passthrough();

export const zwordAnnotationsSchema = z.object({
  status: z.string().optional(),
  revision: z.number().int().nonnegative().optional(),
  entries: z.array(zwordAnnotationEntrySchema).optional(),
  next_offset: z.number().int().nullable().optional(),
  total: z.number().int().nonnegative().optional(),
});

export const zwordAnnotateReplySchema = z.object({
  status: z.string().optional(),
  revision: z.number().int().nonnegative().optional(),
  errors: z
    .array(
      z.object({
        index: z.number().int().optional(),
        message: z.string(),
      }),
    )
    .optional(),
  message: z.string().optional(),
});

export interface ZwordProcedureRow {
  readonly address: string;
  readonly value: string;
  readonly end: string | null;
}

export interface ZwordStringRow {
  readonly address: string;
  readonly value: string;
  readonly string?: {
    readonly encoding: string;
    readonly encoding_status: "inferred";
    readonly termination: "present_or_not_required" | "missing";
    readonly byte_length: number;
  };
}

export const formatZwordBlocks = (
  blocks: readonly ZwordPinnedBlock[],
): {
  readonly assembly: readonly string[];
  readonly basicBlocks: FunctionDossier["basic_blocks"];
  readonly instructionAddresses: ReadonlySet<string>;
} => {
  const assembly: string[] = [];
  const basicBlocks: FunctionDossier["basic_blocks"] = [];
  const instructionAddresses = new Set<string>();
  for (const block of blocks) {
    const start = normalizeZwordAddress(block.start) ?? block.start;
    const instructions = block.instructions ?? [];
    let end = start;
    for (const instr of instructions) {
      const addr = normalizeZwordAddress(instr.address) ?? instr.address;
      instructionAddresses.add(addr);
      const lastBytes =
        instr.size ?? Math.floor((instr.bytes?.length ?? 0) / 2);
      if (addr.startsWith("0x")) {
        end = zwordAddressString(BigInt(addr) + BigInt(Math.max(lastBytes, 1)));
      }
      const bytesCol = instr.bytes ? `${instr.bytes}  ` : "";
      const text = instr.text ?? instr.instruction ?? "";
      assembly.push(`${addr}: ${bytesCol}${text}`.trimEnd());
    }
    basicBlocks.push({
      start,
      end,
      successors: (block.successors ?? []).map(
        (s) => normalizeZwordAddress(s) ?? s,
      ),
    });
  }
  return { assembly, basicBlocks, instructionAddresses };
};

export const zwordRelationshipCoverage = (
  direction: "callers" | "callees",
  status: string | undefined,
  truncated = false,
): RelationshipCoverage => {
  if (status !== "partial" && !truncated) return { status: "complete" };
  const limitations: string[] = [];
  if (status === "partial")
    limitations.push(
      `Zword reported a partial reference index for ${direction}; indirect transfers may be missing.`,
    );
  if (truncated)
    limitations.push(
      `Zword ${direction} listing hit the pagination cap; additional edges may exist.`,
    );
  return {
    status: "partial",
    limited_directions: direction === "callers" ? ["callers"] : ["callees"],
    limitations,
  };
};

export const zwordProcedureIdentity = (
  address: string,
  name: string | null | undefined,
): FunctionDossier["callers"][number] => ({
  address,
  name: name && name.length > 0 ? name : address,
  classification: null,
  body: {
    available: false,
    reason: "Zword inventory extents are not reported as exact body ranges.",
  },
});

export const mapZwordStringRow = (
  row: NonNullable<z.infer<typeof zwordStringsSchema>["strings"]>[number],
): ZwordStringRow | null => {
  const normalized =
    row.address !== null && row.address !== undefined
      ? normalizeZwordAddress(row.address)
      : undefined;
  if (normalized === undefined) return null;
  if (
    row.encoding !== undefined &&
    row.byte_length !== undefined &&
    row.nul_terminated !== undefined
  ) {
    return {
      address: normalized,
      value: row.text,
      string: {
        encoding: row.encoding,
        encoding_status: "inferred",
        termination: row.nul_terminated ? "present_or_not_required" : "missing",
        byte_length: row.byte_length,
      },
    };
  }
  return { address: normalized, value: row.text };
};

export const zwordInspectArtifactSchema = z.object({
  observed: z
    .object({
      image: z
        .object({
          architecture: z.string().optional(),
          entry: z.string().nullable().optional(),
          format: z.string().optional(),
          image_base: z.string().nullable().optional(),
          segments: z
            .array(
              z.object({
                name: z.string(),
                address: z.string(),
                file_offset: z.number().int().nonnegative().optional(),
                file_size: z.number().int().nonnegative().optional(),
                memory_size: z.number().int().nonnegative().optional(),
                readable: z.boolean().optional(),
                writable: z.boolean().optional(),
                executable: z.boolean().optional(),
              }),
            )
            .optional(),
        })
        .passthrough()
        .optional(),
    })
    .passthrough()
    .optional(),
});

export const zwordSearchBytesSchema = z.object({
  hits: z
    .array(
      z.object({
        address: z.string(),
        bytes: z.string().optional(),
        file_offset: z.number().int().nonnegative().nullable().optional(),
        section: z.string().nullable().optional(),
        function: z
          .object({
            address: z.string(),
            name: z.string().nullable().optional(),
          })
          .nullable()
          .optional(),
      }),
    )
    .optional(),
  next_cursor: z.string().nullable().optional(),
});

export const safeJsonRecord = (
  value: Readonly<Record<string, unknown>>,
): Record<string, JsonValue> => value as Record<string, JsonValue>;
