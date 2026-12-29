import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

import { describe, expect, it } from "vitest";

import {
  addressInRange,
  boundedPageLimit,
  isValidHexAddress,
  paginationShouldAdvance,
  procedureByteLength,
  readBytesChunkLen,
  readBytesNextAddr,
  rwCanDispatchReader,
  rwCanDispatchWriter,
  rwFinish,
  rwStartReader,
  rwStartWriter,
  segmentEndInclusive,
  validateBytePattern,
  ZWORD_KERNEL_META,
} from "./zwordKernel.js";
import { ZWORD_KERNEL_WASM_BASE64 } from "./zwordKernelWasm.js";

const sha256Hex = (buf: Buffer): string =>
  createHash("sha256").update(buf).digest("hex");

describe("Fang-verified zword_kernel WASM", () => {
  it("matches source certificate and embedded WASM SHA-256 digests", () => {
    const repoRoot = resolve(import.meta.dirname, "../..");
    const sourceBytes = readFileSync(
      resolve(repoRoot, "fang_core/zword_kernel.fg"),
    );
    const cert = JSON.parse(
      readFileSync(
        resolve(repoRoot, "fang_core/zword_kernel.cert.json"),
        "utf8",
      ),
    ) as {
      verified: boolean;
      proved_vcs: number;
      failed_vcs: number;
      unknown_vcs: number;
      files: readonly { path: string; sha256: string }[];
    };
    const sourceSha = sha256Hex(sourceBytes);
    const wasmSha = sha256Hex(Buffer.from(ZWORD_KERNEL_WASM_BASE64, "base64"));

    expect(cert.verified).toBe(true);
    expect(cert.failed_vcs).toBe(0);
    expect(cert.unknown_vcs).toBe(0);
    expect(cert.proved_vcs).toBeGreaterThanOrEqual(100);
    expect(cert.files[0]?.path).toBe("fang_core/zword_kernel.fg");
    expect(cert.files[0]?.sha256).toBe(sourceSha);
    expect(ZWORD_KERNEL_META.sourceSha256).toBe(sourceSha);
    expect(ZWORD_KERNEL_META.wasmSha256).toBe(wasmSha);
  });

  it("enforces RW-barrier state machine invariants and preconditions", () => {
    expect(rwCanDispatchReader(0, false, 4)).toBe(true);
    expect(rwCanDispatchReader(3, false, 4)).toBe(true);
    expect(rwCanDispatchReader(4, false, 4)).toBe(false);
    expect(rwCanDispatchReader(1, true, 4)).toBe(false);

    expect(rwCanDispatchWriter(0, false, 4)).toBe(true);
    expect(rwCanDispatchWriter(1, false, 4)).toBe(false);
    expect(rwCanDispatchWriter(1, true, 4)).toBe(false);

    expect(rwStartReader(0, false, 4)).toBe(1);
    expect(rwStartReader(3, false, 4)).toBe(4);
    expect(rwStartWriter(0, false)).toBe(1);
    expect(rwFinish(1, true)).toBe(0);
    expect(rwFinish(3, false)).toBe(2);

    expect(() => rwStartReader(4, false, 4)).toThrow(RangeError);
    expect(() => rwStartReader(1, true, 4)).toThrow(RangeError);
    expect(() => rwStartWriter(1, false)).toThrow(RangeError);
    expect(() => rwFinish(0, false)).toThrow(RangeError);
    expect(() => rwFinish(2, true)).toThrow(RangeError);
  });

  it("computes saturating 64-bit addresses, ranges, lengths, and chunks", () => {
    const maxU64 = 18_446_744_073_709_551_615n;

    expect(segmentEndInclusive(0x1000n, 0n)).toBe(0x1000n);
    expect(segmentEndInclusive(0x1000n, 16n)).toBe(0x100fn);
    expect(segmentEndInclusive(maxU64 - 2n, 16n)).toBe(maxU64);

    expect(addressInRange(0x1005n, 0x1000n, 0x100fn)).toBe(true);
    expect(addressInRange(0x1010n, 0x1000n, 0x100fn)).toBe(false);
    expect(() => addressInRange(0x1000n, 0x2000n, 0x1000n)).toThrow(RangeError);

    expect(procedureByteLength(0x1000n, 0x1020n)).toBe(32n);
    expect(procedureByteLength(0x1020n, 0x1000n)).toBe(0n);

    expect(readBytesChunkLen(5000)).toBe(4096);
    expect(readBytesChunkLen(904)).toBe(904);
    expect(() => readBytesChunkLen(0)).toThrow(RangeError);

    expect(readBytesNextAddr(0x1000n, 4096n)).toBe(0x2000n);
    expect(() => readBytesNextAddr(maxU64 - 1n, 2n)).toThrow(RangeError);
  });

  it("enforces pagination protocol caps and strict forward progress", () => {
    expect(boundedPageLimit(0, 4096, 16)).toBe(16);
    expect(boundedPageLimit(10, 15, 16)).toBe(5);
    expect(boundedPageLimit(15, 15, 16)).toBe(0);
    expect(boundedPageLimit(20, 15, 16)).toBe(0);
    expect(() => boundedPageLimit(0, 10, 0)).toThrow(RangeError);
    expect(() => boundedPageLimit(0, 10, 1025)).toThrow(RangeError);

    expect(paginationShouldAdvance(0, true, 16, 16, 4096)).toBe(true);
    expect(paginationShouldAdvance(16, true, 16, 16, 4096)).toBe(false);
    expect(paginationShouldAdvance(16, true, 8, 16, 4096)).toBe(false);
    expect(paginationShouldAdvance(0, false, 16, 16, 4096)).toBe(false);
    expect(paginationShouldAdvance(0, true, 16, 4096, 4096)).toBe(false);
  });

  it("validates hex addresses and byte search patterns without allocation", () => {
    expect(isValidHexAddress("0x0")).toBe(true);
    expect(isValidHexAddress("  0x140001010\n")).toBe(true);
    expect(isValidHexAddress("0XABCDEF0123456789")).toBe(true);
    expect(isValidHexAddress("")).toBe(false);
    expect(isValidHexAddress("0x")).toBe(false);
    expect(isValidHexAddress("140001010")).toBe(false);
    expect(isValidHexAddress("0x12345678901234567")).toBe(false);
    expect(isValidHexAddress("0xzz")).toBe(false);
    expect(isValidHexAddress("0x" + "a".repeat(80))).toBe(false);

    expect(validateBytePattern("48 8d 0d ?? ?? ?? ??")).toBe(7);
    expect(validateBytePattern("  AA\tbb\n?? ")).toBe(3);
    expect(validateBytePattern("")).toBe(0);
    expect(validateBytePattern("   ")).toBe(0);
    expect(validateBytePattern("48 8")).toBe(0);
    expect(validateBytePattern("48 ?d")).toBe(0);
    expect(validateBytePattern("48 zz")).toBe(0);
    expect(validateBytePattern("488d")).toBe(0);
  });
});
