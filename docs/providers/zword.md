# Zword provider

REA can use a local [Zword](https://github.com/sai2fast/zword) installation as a native binary analysis provider (`provider_id: "zword"`). Each session imports the target binary into either a shared persistent authenticated store (`REA_ZWORD_STORE_DIR`) or an ephemeral per-session store, verifies its SHA-256 `binary_id`, and keeps a persistent `zword-mcp` stdio worker alive with bounded read concurrency and exclusive write barriers.

## Configuration

Set `REA_ZWORD_COMMAND` to the absolute path of the `zword` CLI executable (`zword.exe` on Windows). By default REA resolves `zword-mcp` (`zword-mcp.exe` on Windows) from the same directory.

Environment variables:

| Variable                      | Purpose                                                                                                         | Default                                                                    |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `REA_ZWORD_COMMAND`           | Absolute path to `zword` CLI                                                                                    | _(required)_                                                               |
| `REA_ZWORD_MCP_COMMAND`       | Absolute path to `zword-mcp`                                                                                    | Sibling of `REA_ZWORD_COMMAND`                                             |
| `REA_ZWORD_STORE_DIR`         | Persistent shared store directory (never deleted on close; share with direct `zword-mcp` to avoid re-importing) | _(unset → ephemeral store)_                                                |
| `REA_ZWORD_STORE_ROOT`        | Parent directory for ephemeral per-session stores when `REA_ZWORD_STORE_DIR` is unset                           | `%LOCALAPPDATA%\rea-zword\stores` (Windows) or `<tmpdir>/rea-zword-stores` |
| `ZWORD_STATE_DIR`             | Owner-only directory for Zword's cryptographic installation key                                                 | Zword default                                                              |
| `ZWORD_SYMBOL_PATH`           | Semicolon-separated local PDB directories passed as `--symbol-path` to `zword-mcp`                              | _(unset)_                                                                  |
| `REA_ZWORD_CONCURRENCY`       | Max concurrent read calls / `--jobs` worker count (`1..8`)                                                      | `4`                                                                        |
| `REA_ZWORD_TIMEOUT_MS`        | Per-operation deadline (ms)                                                                                     | `120000`                                                                   |
| `REA_ZWORD_PREPARE_BUDGET_MS` | Initial `prepare_binary` index budget (ms)                                                                      | `60000`                                                                    |
| `REA_ZWORD_IMPORT_TIMEOUT_MS` | Initial `zword import` timeout (ms)                                                                             | `60000`                                                                    |
| `REA_ANALYSIS_PROVIDER`       | Set to `zword` to make Zword the default native provider (explicit `provider_id: "ghidra"` still overrides)     | `auto`                                                                     |

## Windows owner-only authenticated store

To enable Zword's authenticated store provenance with zero ACL warnings on Windows (and share cached analysis between REA and direct `zword-mcp`):

```powershell
mkdir "C:\path\to\zword-data"
icacls "C:\path\to\zword-data" /inheritance:r /grant:r "*<YOUR-SID>:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
```

Or run the cross-platform helper:

```bash
node scripts/setup-zword-hybrid.mjs --print-config
```

Then configure `REA_ZWORD_STORE_DIR=C:/path/to/zword-data/store` and `ZWORD_STATE_DIR=C:/path/to/zword-data/state` on both `rea` and `zword` MCP servers.

## Supported targets and operations (27)

- **Targets**: native PE, ELF, and thin Mach-O executables across `x86`, `x86_64`, `arm64`, `arm`, `mips`, `riscv`, `powerpc`, `m68k`, and `xtensa`. Managed PE assemblies and non-executables are rejected.
- **Discovery & overview**: `list_documents`, `list_segments`, `binary_overview` (`read_binary_inventory_summary`), `list_procedures`, `search_procedures`, `procedure_address`, `procedure_info`, `resolve_containing_procedure`, `address_name`, `list_names`
- **Decompilation & assembly**: `procedure_pseudo_code` (supports `analysis: "call_destination"` via `assume_entry: true` and `analysis: "independent_fresh"`), `procedure_assembly` (fast disassembly graph + paged `read_pinned_function`), `analyze_function` (parallel dossier with data refs, referenced strings/names, comments, basic blocks)
- **References, strings & bytes**: `procedure_callers`, `procedure_callees`, `xrefs` (full pagination with `referencesTruncated`), `list_strings`, `search_strings`, `read_bytes` (chunked up to `MAX_READ_BYTES_LENGTH`), `search_bytes` (wildcard hex patterns), `address_to_file_offset`
- **Editable annotations** (persisted in `REA_ZWORD_STORE_DIR`): `set_address_name`, `comment`, `set_comment`, `inline_comment`, `set_inline_comment`, `annotate_native_function` (`name`, `comment`, `inline_comment`; use Ghidra or direct `zword-mcp apply_type` for C prototypes)
- **Health checks**: `rea doctor` verifies `installation`, `version`, `store`, `state`, and `symbols` via `ZwordDoctor.ts`.

## Formally verified Fang kernel

Deterministic core invariants live in [`fang_core/zword_kernel.fg`](../../fang_core/zword_kernel.fg) and compile to a 1.4 KiB zero-dependency WASM module embedded in `src/zword/zwordKernelWasm.ts` (wrapped by `src/zword/zwordKernel.ts`):

- **RW-barrier concurrency state machine** (`rw_can_dispatch_reader`, `rw_can_dispatch_writer`, `rw_start_reader`, `rw_start_writer`, `rw_finish`) used by `ZwordMcpSession.#drain()`.
- **64-bit address, segment & chunk math** (`segment_end_inclusive`, `address_in_range`, `procedure_byte_length`, `read_bytes_chunk_len`, `read_bytes_next_addr`) with saturation and overflow proofs.
- **Pagination & protocol cap guards** (`bounded_page_limit`, `pagination_should_advance`) enforcing Zword's hard page caps and strict forward progress.
- **Allocation-free hex address & byte-pattern validators** (`is_valid_hex_address`, `validate_byte_pattern`).

All 14 exported functions carry `#[pure]`, `#[total]`, `#[no_alloc]`, and `#[no_recursion]` proofs (106/106 VCs proved, `fang audit --strict` clean, SHA-256 certificate in [`fang_core/zword_kernel.cert.json`](../../fang_core/zword_kernel.cert.json)). Rebuild and re-certify with:

```bash
node scripts/build-zword-fang-kernel.mjs
```

`src/zword/zwordKernel.test.ts` runs in CI on Linux and Windows to verify both WASM behavior and SHA-256 agreement between `zword_kernel.fg`, `zword_kernel.cert.json`, and the embedded WASM module.

## Hybrid workflow

Pair this provider with a direct `zword-mcp` server pointing at the same `REA_ZWORD_STORE_DIR` and `ZWORD_STATE_DIR` to unlock Zword-exclusive tools with zero re-import: `emulate_function`, `emulate_until`, `search_instructions`, `search_constants`, `caller_args`, `value_origin`, `value_uses`, `list_classes`/`read_class`, `start_sweep`, Apple IPSW/dyld/kernelcache tools, console packages, and DEX/CIL/JVM/WASM decompilation.

## Limitations

- `annotate_native_function` does not accept C `signature` prototypes; use `provider_id: "ghidra"` or direct `zword-mcp apply_type`.
- Only mapped strings with a virtual address are returned by `list_strings` and `search_strings`.
- Indirect calls and unresolved jump tables remain outside static caller/callee/xref results.
- Native def-use value flow (`native_value_flow`) is explicitly marked unavailable in `analyze_function`.
- Verified version: `0.2.7`. Other `zword` versions report `releaseVerification.status: "unverified"`.
