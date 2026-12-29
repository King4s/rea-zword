# Zword provider

REA can use a local [Zword](https://github.com/sai2fast/zword) installation as a native binary analysis provider (`provider_id: "zword"`). Each session imports the target binary into a private temporary store, verifies its SHA-256 `binary_id`, and keeps a persistent `zword-mcp` stdio worker alive for fast queries.

## Configuration

Set `REA_ZWORD_COMMAND` to the absolute path of the `zword` CLI executable (`zword.exe` on Windows). By default REA resolves `zword-mcp` (`zword-mcp.exe` on Windows) from the same directory.

Optional environment variables:

| Variable                      | Purpose                                                                                                     | Default                                                                    |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `REA_ZWORD_MCP_COMMAND`       | Absolute path to `zword-mcp`                                                                                | Sibling of `REA_ZWORD_COMMAND`                                             |
| `REA_ZWORD_STORE_ROOT`        | Parent directory for private per-session stores                                                             | `%LOCALAPPDATA%\rea-zword\stores` (Windows) or `<tmpdir>/rea-zword-stores` |
| `REA_ZWORD_TIMEOUT_MS`        | Per-operation deadline (ms)                                                                                 | `120000`                                                                   |
| `REA_ZWORD_PREPARE_BUDGET_MS` | Initial `prepare_binary` budget (ms)                                                                        | `60000`                                                                    |
| `REA_ZWORD_IMPORT_TIMEOUT_MS` | Initial `zword import` timeout (ms)                                                                         | `60000`                                                                    |
| `REA_ANALYSIS_PROVIDER`       | Set to `zword` to make Zword the default native provider (explicit `provider_id: "ghidra"` still overrides) | `auto`                                                                     |

## Supported targets and operations

- **Targets**: native PE, ELF, and thin Mach-O executables across `x86`, `x86_64`, `arm64`, `arm`, `mips`, `riscv`, `powerpc`, `m68k`, and `xtensa`. Managed PE assemblies and non-executables are rejected.
- **Operations**: `list_documents`, `list_procedures`, `search_procedures`, `procedure_address`, `address_name`, `procedure_pseudo_code`, `procedure_assembly`, `procedure_callers`, `procedure_callees`, `xrefs`, `list_strings`, `search_strings`, `read_bytes`, and `analyze_function`.
- **Hybrid workflow**: pair this provider with a direct `zword-mcp` server in your MCP client when you also need Zword-exclusive tools such as `emulate_function`, `emulate_until`, `search_instructions`, `search_bytes`, `search_constants`, `caller_args`, `value_origin`, `value_uses`, Apple IPSW/dyld/kernelcache tools, or console package tools.

## Limitations

- `store_provenance` may be reported as unauthenticated on Windows if parent directories carry extra ACL entries; REA always verifies the imported `binary_id` against the opened target's SHA-256.
- Only mapped strings with a virtual address are returned by `list_strings` and `search_strings`.
- Indirect calls and unresolved jump tables remain outside static caller/callee/xref results.
- Native def-use value flow (`native_value_flow`) is explicitly marked unavailable in `analyze_function`.
- Verified version: `0.2.7`. Other `zword` versions report `releaseVerification.status: "unverified"`.
