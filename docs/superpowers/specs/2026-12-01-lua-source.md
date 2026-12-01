# Bounded Lua source checks

Kayfabe currently classifies `.lua` as unsupported and does not read it as a source language. Add a first, dependency-free Lua analysis layer without calling it complete language coverage.

## Scope

- Recognize `.lua` as Lua and scan selected files with a bounded lexer. Skip comments, quoted strings, and Lua long bracket strings/comments accurately enough that inert text cannot produce findings. Unterminated or over-budget input yields no Lua source finding and is reported as incomplete.
- Track straight-line local assignments within one visible segment. Reset the value model at function and control-flow boundaries. Reassignment replaces the prior value. Sources are OpenResty request argument/body APIs and Lua CLI `arg[index]`; do not treat arbitrary variables as untrusted.
- Report `LUA-CODE-001` when source data is passed to built-in `load`/`loadstring`, and `LUA-CMDI-001` when it reaches `os.execute`/`io.popen`. Require unshadowed built-ins and a visible source-to-sink path.
- Report `LUA-SQLI-001` only when a file visibly imports `resty.mysql`, derives a DB object from that module, and passes unquoted source data to its `query`/`send_query` method. Recognize `ngx.quote_sql_str` as SQL-only quoting, and numeric conversion as neutralization. Do not infer safety from generic helper names.
- Register CWE/OWASP metadata, vulnerable/fixed corpus pairs, unit tests for lexical edge cases and safe controls, and documentation. No installed runtime dependencies or target execution.

## Coverage contract

`coverage.source.languages.lua` records eligible and partially analyzed Lua files. Lua remains in `unsupportedFiles` and cannot satisfy `--require-coverage` because this model omits branches, closures, metatables, cross-file calls, unknown frameworks, and general taint. A scanned file with an incomplete lexical pass is not claimed analyzed.

## Verification

Preserve the existing corpus at 100%, pass the native test suite, and rerun the seven established benchmark adapters with unchanged keys. Compare case-level outcomes and report any changes. Lua corpus results are self-authored regression evidence, not independent accuracy evidence.
