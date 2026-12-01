# Lua request router example

This small CLI app uses a table of named handlers. It accepts a command from `arg[1]` and never compiles it or sends it to a shell. It needs Lua 5.4 and no packages.

```sh
lua app.lua status
lua app.lua greet Ada
lua app.lua add 12 30
```

From the Kayfabe repository root, scan the app without running it:

```sh
node bin/kayfabe.js scan ./examples/lua-request-router --out ./reports/lua-example
```

The app is expected to produce no Lua injection findings. Check `reports/lua-example/report.md` and its `coverage` section: Kayfabe reports Lua source analysis as partial even when the severity gate passes. For cases that should trigger each Lua rule, see the paired `corpus/a05-lua-*` directories. These examples are regression tests, not an independent accuracy benchmark.
