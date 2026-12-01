# Bounded Lua analysis

Kayfabe recognizes `.lua` files and reports partial source coverage for them.

## Scan a Lua project

Install the [current release](../README.md#quick-start), then run:

```sh
kayfabe scan ./my-lua-project --out ./reports/lua
kayfabe rules --lang lua
```

From a source checkout, replace `kayfabe` with `node bin/kayfabe.js`. The scan writes `findings.json`, `report.md`, `report.html`, SARIF and JUnit files in `reports/lua/`. A high-severity finding can make `scan` exit with code 1 while still writing the reports. Test and fixture paths are excluded by default; add `--include-tests` when evaluating Lua samples in those paths.

The [request router](../examples/lua-request-router/README.md) is a runnable, dependency-free Lua app and a small safe scan target. The `corpus/a05-lua-*` pairs show what each rule should flag and what its fixed counterpart looks like.

The recognized inputs are OpenResty `ngx.var.arg_*`, `ngx.var.request_uri`, `ngx.req.get_uri_args()`, `ngx.req.get_post_args()`, `ngx.req.get_body_data()`, and CLI `arg[index]`. A request-argument table must be indexed to supply a command or query string.

## Checks

The analyzer checks three narrow source-to-sink paths:

| Rule | Source and sink evidence |
|---|---|
| `LUA-CODE-001` | OpenResty request data or a CLI `arg[index]` reaches built-in `load` or `loadstring`. |
| `LUA-CMDI-001` | The same sources reach `os.execute` or `io.popen`. |
| `LUA-SQLI-001` | A file visibly imports `resty.mysql`, derives a DB object from that module, and passes unquoted request data to `query` or `send_query`. |

The lexer handles Lua short strings, long bracket strings, line comments and long bracket comments. Straight-line local assignments propagate values and reassignments replace them. `tonumber` neutralizes these string-injection paths; `ngx.quote_sql_str` protects the SQL path only. Unknown wrappers and ambiguous control flow abstain. The analyzer reads at most 512 KiB and 20,000 tokens per file. It does not execute Lua or install Lua packages.

**Coverage is partial.** `coverage.source.lua` records eligible and lexed files plus diagnostics, and `coverage.source.languages.lua.partiallyAnalyzedFiles` counts files with structurally analyzable token streams. Lua remains in `unsupportedFiles`, so a Lua-only scan cannot satisfy `--require-coverage`. The model does not resolve general branches, closures, metatables, calls across files, arbitrary framework inputs, or general Lua expressions. A missing finding is not a clean assessment.

The three vulnerable/fixed pairs in `corpus/` are self-authored regression checks. They are not independent detection benchmarks. The implementation follows the [Lua 5.4 lexical grammar](https://www.lua.org/manual/5.4/manual.html#3.1) and [OpenResty MySQL literal-quoting guidance](https://github.com/openresty/lua-resty-mysql#sql-literal-quoting).
