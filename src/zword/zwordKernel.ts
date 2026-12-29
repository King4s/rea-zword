import {
  ZWORD_KERNEL_SOURCE_SHA256,
  ZWORD_KERNEL_WASM_BASE64,
  ZWORD_KERNEL_WASM_SHA256,
} from "./zwordKernelWasm.js";

const MAX_U64 = 18_446_744_073_709_551_615n;
const MAX_CONCURRENCY_CAP = 8n;
const MAX_HEX_ADDR_BYTES = 64;
const MAX_BYTE_PATTERN_BYTES = 4096;

interface WasmMemoryLike {
  readonly buffer: ArrayBufferLike;
}

interface WasmApiLike {
  readonly Module: new (bytes: Uint8Array) => unknown;
  readonly Instance: new (
    module: unknown,
    imports: Readonly<Record<string, never>>,
  ) => { readonly exports: unknown };
}

interface RawZwordKernelWasmExports {
  readonly memory: WasmMemoryLike;
  readonly __fang_alloc: (len: number) => number;
  readonly __fang_reset: () => void;
  readonly rw_can_dispatch_reader: (
    activeCount: bigint,
    activeExclusive: number,
    maxConcurrency: bigint,
  ) => number;
  readonly rw_can_dispatch_writer: (
    activeCount: bigint,
    activeExclusive: number,
    maxConcurrency: bigint,
  ) => number;
  readonly rw_start_reader: (
    activeCount: bigint,
    activeExclusive: number,
    maxConcurrency: bigint,
  ) => bigint;
  readonly rw_start_writer: (
    activeCount: bigint,
    activeExclusive: number,
  ) => bigint;
  readonly rw_finish: (activeCount: bigint, activeExclusive: number) => bigint;
  readonly segment_end_inclusive: (start: bigint, size: bigint) => bigint;
  readonly address_in_range: (
    addr: bigint,
    start: bigint,
    endInclusive: bigint,
  ) => number;
  readonly procedure_byte_length: (start: bigint, end: bigint) => bigint;
  readonly read_bytes_chunk_len: (remaining: bigint) => bigint;
  readonly read_bytes_next_addr: (addr: bigint, advance: bigint) => bigint;
  readonly bounded_page_limit: (
    collected: bigint,
    targetLimit: bigint,
    protocolCap: bigint,
  ) => bigint;
  readonly pagination_should_advance: (
    currentOffset: bigint,
    hasNext: number,
    nextOffset: bigint,
    collected: bigint,
    maxItems: bigint,
  ) => number;
  readonly is_valid_hex_address: (ptr: number, len: number) => number;
  readonly validate_byte_pattern: (ptr: number, len: number) => bigint;
}

const wasmApi = (globalThis as unknown as { readonly WebAssembly: WasmApiLike })
  .WebAssembly;
const wasmBytes = Buffer.from(ZWORD_KERNEL_WASM_BASE64, "base64");
const wasmInstance = new wasmApi.Instance(new wasmApi.Module(wasmBytes), {});
const exportsTable = wasmInstance.exports as RawZwordKernelWasmExports;

const textEncoder = new TextEncoder();

export const ZWORD_KERNEL_META = {
  sourceSha256: ZWORD_KERNEL_SOURCE_SHA256,
  wasmSha256: ZWORD_KERNEL_WASM_SHA256,
} as const;

const assertU64 = (name: string, value: bigint): bigint => {
  if (value < 0n || value > MAX_U64) {
    throw new RangeError(`Fang argument '${name}' out of range for u64`);
  }
  return value;
};

const toNonNegIntBigInt = (name: string, value: number): bigint => {
  if (!Number.isInteger(value) || value < 0 || !Number.isSafeInteger(value)) {
    throw new RangeError(
      `Fang argument '${name}' must be a non-negative safe integer`,
    );
  }
  return BigInt(value);
};

const withSlice = <T>(
  bytes: Uint8Array,
  fn: (ptr: number, len: number) => T,
): T => {
  const ptr = exportsTable.__fang_alloc(bytes.length);
  try {
    new Uint8Array(exportsTable.memory.buffer, ptr, bytes.length).set(bytes);
    return fn(ptr, bytes.length);
  } finally {
    exportsTable.__fang_reset();
  }
};

export const rwCanDispatchReader = (
  activeCount: number,
  activeExclusive: boolean,
  maxConcurrency: number,
): boolean => {
  const ac = toNonNegIntBigInt("activeCount", activeCount);
  const mc = toNonNegIntBigInt("maxConcurrency", maxConcurrency);
  if (
    mc < 1n ||
    mc > MAX_CONCURRENCY_CAP ||
    ac > mc ||
    (activeExclusive && ac !== 1n)
  ) {
    throw new RangeError("Fang precondition violated for rwCanDispatchReader");
  }
  return (
    exportsTable.rw_can_dispatch_reader(ac, activeExclusive ? 1 : 0, mc) !== 0
  );
};

export const rwCanDispatchWriter = (
  activeCount: number,
  activeExclusive: boolean,
  maxConcurrency: number,
): boolean => {
  const ac = toNonNegIntBigInt("activeCount", activeCount);
  const mc = toNonNegIntBigInt("maxConcurrency", maxConcurrency);
  if (
    mc < 1n ||
    mc > MAX_CONCURRENCY_CAP ||
    ac > mc ||
    (activeExclusive && ac !== 1n)
  ) {
    throw new RangeError("Fang precondition violated for rwCanDispatchWriter");
  }
  return (
    exportsTable.rw_can_dispatch_writer(ac, activeExclusive ? 1 : 0, mc) !== 0
  );
};

export const rwStartReader = (
  activeCount: number,
  activeExclusive: boolean,
  maxConcurrency: number,
): number => {
  const ac = toNonNegIntBigInt("activeCount", activeCount);
  const mc = toNonNegIntBigInt("maxConcurrency", maxConcurrency);
  if (mc < 1n || mc > MAX_CONCURRENCY_CAP || activeExclusive || ac >= mc) {
    throw new RangeError("Fang precondition violated for rwStartReader");
  }
  return Number(
    BigInt.asUintN(
      64,
      exportsTable.rw_start_reader(ac, activeExclusive ? 1 : 0, mc),
    ),
  );
};

export const rwStartWriter = (
  activeCount: number,
  activeExclusive: boolean,
): number => {
  const ac = toNonNegIntBigInt("activeCount", activeCount);
  if (activeExclusive || ac !== 0n) {
    throw new RangeError("Fang precondition violated for rwStartWriter");
  }
  return Number(BigInt.asUintN(64, exportsTable.rw_start_writer(ac, 0)));
};

export const rwFinish = (
  activeCount: number,
  activeExclusive: boolean,
): number => {
  const ac = toNonNegIntBigInt("activeCount", activeCount);
  if (ac < 1n || (activeExclusive && ac !== 1n)) {
    throw new RangeError("Fang precondition violated for rwFinish");
  }
  return Number(
    BigInt.asUintN(64, exportsTable.rw_finish(ac, activeExclusive ? 1 : 0)),
  );
};

export const segmentEndInclusive = (start: bigint, size: bigint): bigint =>
  BigInt.asUintN(
    64,
    exportsTable.segment_end_inclusive(
      assertU64("start", start),
      assertU64("size", size),
    ),
  );

export const addressInRange = (
  addr: bigint,
  start: bigint,
  endInclusive: bigint,
): boolean => {
  const a = assertU64("addr", addr);
  const s = assertU64("start", start);
  const e = assertU64("endInclusive", endInclusive);
  if (s > e) {
    throw new RangeError("Fang precondition violated for addressInRange");
  }
  return exportsTable.address_in_range(a, s, e) !== 0;
};

export const procedureByteLength = (start: bigint, end: bigint): bigint =>
  BigInt.asUintN(
    64,
    exportsTable.procedure_byte_length(
      assertU64("start", start),
      assertU64("end", end),
    ),
  );

export const readBytesChunkLen = (remaining: number): number => {
  const rem = toNonNegIntBigInt("remaining", remaining);
  if (rem < 1n) {
    throw new RangeError("Fang precondition violated for readBytesChunkLen");
  }
  return Number(BigInt.asUintN(64, exportsTable.read_bytes_chunk_len(rem)));
};

export const readBytesNextAddr = (addr: bigint, advance: bigint): bigint => {
  const a = assertU64("addr", addr);
  const adv = assertU64("advance", advance);
  if (adv > MAX_U64 - a) {
    throw new RangeError("Fang precondition violated for readBytesNextAddr");
  }
  return BigInt.asUintN(64, exportsTable.read_bytes_next_addr(a, adv));
};

export const boundedPageLimit = (
  collected: number,
  targetLimit: number,
  protocolCap: number,
): number => {
  const col = toNonNegIntBigInt("collected", collected);
  const target = toNonNegIntBigInt("targetLimit", targetLimit);
  const cap = toNonNegIntBigInt("protocolCap", protocolCap);
  if (cap < 1n || cap > 1024n || target < 1n) {
    throw new RangeError("Fang precondition violated for boundedPageLimit");
  }
  return Number(
    BigInt.asUintN(64, exportsTable.bounded_page_limit(col, target, cap)),
  );
};

export const paginationShouldAdvance = (
  currentOffset: number,
  hasNext: boolean,
  nextOffset: number,
  collected: number,
  maxItems: number,
): boolean => {
  const cur = toNonNegIntBigInt("currentOffset", currentOffset);
  const nxt = toNonNegIntBigInt("nextOffset", nextOffset);
  const col = toNonNegIntBigInt("collected", collected);
  const max = toNonNegIntBigInt("maxItems", maxItems);
  return (
    exportsTable.pagination_should_advance(
      cur,
      hasNext ? 1 : 0,
      nxt,
      col,
      max,
    ) !== 0
  );
};

export const isValidHexAddress = (raw: string): boolean => {
  if (raw.length > MAX_HEX_ADDR_BYTES) return false;
  const bytes = textEncoder.encode(raw);
  if (bytes.length > MAX_HEX_ADDR_BYTES) return false;
  return withSlice(
    bytes,
    (ptr, len) => exportsTable.is_valid_hex_address(ptr, len) !== 0,
  );
};

export const validateBytePattern = (pattern: string): number => {
  if (pattern.length > MAX_BYTE_PATTERN_BYTES) return 0;
  const bytes = textEncoder.encode(pattern);
  if (bytes.length > MAX_BYTE_PATTERN_BYTES) return 0;
  return Number(
    BigInt.asUintN(
      64,
      withSlice(bytes, (ptr, len) =>
        exportsTable.validate_byte_pattern(ptr, len),
      ),
    ),
  );
};
