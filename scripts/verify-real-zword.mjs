#!/usr/bin/env node
import assert from "node:assert/strict";
import { basename, extname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/client";

import { OwnedMcpStdioTransport } from "../dist/process/OwnedMcpStdioTransport.js";
import { withVerifierCleanup } from "./lib/verifier-cleanup.mjs";

const targetPath = process.argv[2];
const requestedProcedure = process.argv[3];
if (!targetPath) {
  console.error(
    "Usage: node scripts/verify-real-zword.mjs <absolute-binary-path> [procedure-name-or-0x-address]",
  );
  process.exit(1);
}
const target = resolve(targetPath);
const root = fileURLToPath(new URL("../", import.meta.url));
const entry = resolve(root, "scripts", "rea.mjs");

assert.ok(
  process.env.REA_ZWORD_COMMAND,
  "Set REA_ZWORD_COMMAND to the absolute path of zword / zword.exe",
);

const client = new Client({ name: "rea-real-zword-verifier", version: "2" });
const transport = new OwnedMcpStdioTransport(
  {
    command: process.execPath,
    arguments: [entry, "mcp"],
    hostEnvironment: process.env,
    cwd: root,
    expectedCommand: null,
  },
  {
    provider: "rea",
    operation: "verify_real_zword",
    label: "REA real Zword verifier",
    maxFrameBytes: 32 * 1024 * 1024,
    gracefulInputCloseMs: 2_000,
    maxDiagnosticBytes: { stdout: 0, stderr: 16_384 },
  },
);

const parseToolJson = (result, label) => {
  if (result.isError === true) {
    throw new Error(
      `MCP tool ${label} failed: ${JSON.stringify(result.content ?? result).slice(0, 800)}`,
    );
  }
  const sc = result.structuredContent;
  if (sc && typeof sc === "object") return sc;
  const text = result.content?.find((c) => c.type === "text")?.text;
  return text ? JSON.parse(text) : result;
};

const call = async (name, args = {}) => {
  const res = await client.callTool({ name, arguments: args }, undefined, {
    timeout: 120_000,
  });
  return parseToolJson(res, name);
};

let opened = false;
await withVerifierCleanup(async () => {
  await client.connect(transport, { timeout: 60_000 });
  const open = await call("open_binary", {
    path: target,
    provider_id: "zword",
  });
  opened = true;
  console.log(
    "OPEN_OK:",
    open.analysis_provider_binding?.provider?.id ?? open.provider ?? "zword",
  );

  const procs = await call("list_procedures", { detail: "complete" });
  const procList =
    procs.normalized_result ??
    procs.summary?.normalized_result?.items ??
    procs.result ??
    [];
  assert.ok(
    Array.isArray(procList) && procList.length > 0,
    "Expected non-empty list_procedures",
  );
  console.log("PROCEDURES_COUNT:", procList.length);

  const chosen = requestedProcedure ?? procList[0].address;
  const addr = procList[0].address;
  console.log("SELECTED_PROC:", chosen, "FIRST_ADDR:", addr);

  const pseudo = await call("procedure_pseudo_code", { procedure: chosen });
  const pseudoText = String(pseudo.normalized_result ?? pseudo.result ?? "");
  assert.ok(pseudoText.length > 0, "Expected non-empty pseudocode");
  console.log("PSEUDOCODE_LEN:", pseudoText.length);

  const asm = await call("procedure_assembly", { procedure: chosen });
  const asmText = String(asm.normalized_result ?? asm.result ?? "");
  assert.ok(asmText.length > 0, "Expected non-empty assembly");
  console.log("ASSEMBLY_LEN:", asmText.length);

  const callers = await call("procedure_callers", { procedure: chosen });
  console.log(
    "CALLERS_OK:",
    Array.isArray(callers.normalized_result ?? callers.result),
  );

  const callees = await call("procedure_callees", { procedure: chosen });
  console.log(
    "CALLEES_OK:",
    Array.isArray(callees.normalized_result ?? callees.result),
  );

  const xrefs = await call("xrefs", { address: addr });
  console.log(
    "XREFS_OK:",
    Array.isArray(xrefs.normalized_result ?? xrefs.result),
  );

  const stringNeedle = basename(target, extname(target)) || "a";
  const strings = await call("search_strings", {
    pattern: stringNeedle,
    mode: "literal",
    case_sensitive: false,
  });
  const strRows =
    strings.normalized_result ??
    strings.summary?.normalized_result?.items ??
    strings.result?.strings ??
    strings.result?.matches ??
    strings.result ??
    [];
  const hasSummary = Boolean(
    strings.summary?.normalized_result?.parent_evidence_id,
  );
  assert.ok(
    (Array.isArray(strRows) && strRows.length > 0) || hasSummary,
    "Expected non-empty search_strings or retained summary Evidence",
  );
  console.log(
    "STRINGS_MATCHED:",
    Array.isArray(strRows) && strRows.length > 0
      ? strRows.length
      : `summary(${strings.summary?.normalized_result?.parent_evidence_id})`,
  );

  // Chunked read_bytes (> 4096 bytes)
  const bytes = await call("read_bytes", { address: addr, length: 5000 });
  const byteData = bytes.normalized_result ?? bytes.result;
  assert.equal(
    byteData?.returned_bytes,
    5000,
    "Expected chunked 5000 bytes returned",
  );
  console.log(
    "CHUNKED_READ_BYTES_OK:",
    byteData.returned_bytes,
    "complete=",
    byteData.complete,
  );

  // Editable annotation round-trip (set_comment -> comment -> clear)
  const setRes = await call("set_comment", {
    address: addr,
    comment: "rea-zword-e2e-check",
  });
  assert.equal(
    setRes.normalized_result ?? setRes.result,
    true,
    "Expected set_comment readback verified",
  );
  const readRes = await call("comment", { address: addr });
  assert.equal(
    readRes.normalized_result ?? readRes.result,
    "rea-zword-e2e-check",
    "Expected comment round-trip match",
  );
  const clearRes = await call("set_comment", { address: addr, comment: "" });
  assert.equal(
    clearRes.normalized_result ?? clearRes.result,
    true,
    "Expected comment clear verified",
  );
  console.log("ANNOTATION_ROUNDTRIP_OK: true");

  // list_names
  const names = await call("list_names", {});
  const nameRows =
    names.normalized_result ??
    names.summary?.normalized_result?.items ??
    names.result;
  const namesOk = Array.isArray(nameRows)
    ? nameRows.length > 0
    : Boolean(names.summary?.normalized_result?.parent_evidence_id);
  assert.ok(namesOk, "Expected non-empty list_names");
  console.log("LIST_NAMES_OK: true");

  // New 7 operations (20 -> 27)
  const overview = await call("binary_overview", {});
  const ovData = overview.normalized_result ?? overview.result;
  assert.ok(
    ovData?.procedure_count > 0 && ovData?.segment_count > 0,
    "Expected binary_overview counts",
  );
  console.log(
    "BINARY_OVERVIEW_OK: segs=",
    ovData.segment_count,
    "procs=",
    ovData.procedure_count,
    "strings=",
    ovData.string_count,
  );

  const segs = await call("list_segments", {});
  const segRows = segs.normalized_result ?? segs.result ?? [];
  assert.ok(
    Array.isArray(segRows) && segRows.length > 0,
    "Expected non-empty list_segments",
  );
  console.log("LIST_SEGMENTS_OK:", segRows.length);

  const sb = await call("search_bytes", {
    pattern: "48 8d ?? ?? ?? ?? ??",
    limit: 5,
  });
  const sbData = sb.normalized_result ?? sb.result;
  assert.ok(
    Array.isArray(sbData?.matches) && sbData.matches.length > 0,
    "Expected search_bytes matches",
  );
  console.log("SEARCH_BYTES_OK:", sbData.matches.length);

  const foff = await call("address_to_file_offset", { address: addr });
  const foffData = foff.normalized_result ?? foff.result;
  assert.ok(
    typeof foffData?.file_offset === "number",
    "Expected numeric file_offset",
  );
  console.log("FILE_OFFSET_OK:", foffData.file_offset);

  const containing = await call("resolve_containing_procedure", {
    address: addr,
  });
  const cData = containing.normalized_result ?? containing.result;
  assert.equal(
    cData?.found,
    true,
    "Expected resolve_containing_procedure found=true",
  );
  console.log("CONTAINING_PROC_OK:", cData.procedure?.address);

  const pInfo = await call("procedure_info", { procedure: chosen });
  const piData = pInfo.normalized_result ?? pInfo.result;
  assert.ok(piData?.entrypoint, "Expected procedure_info entrypoint");
  console.log(
    "PROCEDURE_INFO_OK: blocks=",
    piData.basicblock_count,
    "len=",
    piData.length,
  );

  const batchAnn = await call("annotate_native_function", {
    procedure: addr,
    comment: "rea-zword-batch-check",
  });
  const batchData = batchAnn.normalized_result ?? batchAnn.result;
  assert.equal(
    batchData?.annotations?.comment,
    "rea-zword-batch-check",
    "Expected batch annotate readback",
  );
  await call("set_comment", { address: addr, comment: "" });
  console.log("ANNOTATE_BATCH_OK: true");

  // Rich parallel analyze_function dossier
  const dossier = await call("analyze_function", {
    procedure: chosen,
    detail: "complete",
  });
  const dossierData =
    dossier.normalized_result ??
    dossier.summary?.normalized_result ??
    dossier.result;
  assert.ok(dossierData?.pseudocode, "Expected dossier pseudocode");
  console.log(
    "ANALYZE_FUNCTION_OK: blocks=",
    dossierData.basic_blocks?.length ?? 0,
    "outgoing_refs=",
    dossierData.outgoing_references?.length ?? 0,
    "ref_strings=",
    dossierData.referenced_strings?.length ?? 0,
    "ref_names=",
    dossierData.referenced_names?.length ?? 0,
  );
}, [
  async () => {
    if (opened) {
      await call("close_binary", {}).catch(() => undefined);
    }
  },
  async () => {
    await client.close().catch(() => undefined);
  },
  async () => {
    await transport.close().catch(() => undefined);
  },
]);
console.log("VERIFY_REAL_ZWORD_PASSED");
