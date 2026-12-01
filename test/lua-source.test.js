'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { scan } = require('../src/engine');
const { detectLanguage } = require('../src/languages');
const { coverageGate } = require('../src/coverage');
const { lexLua } = require('../src/lua-source');

async function scanLua(t, source) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'kayfabe-lua-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, 'main.lua'), source);
  return scan(root, { includeTests: true });
}

test('Lua files are selected for bounded source analysis but cannot satisfy complete coverage', async t => {
  assert.equal(detectLanguage('app/main.lua'), 'lua');
  const result = await scanLua(t, 'local answer = 42\n');
  assert.equal(result.stats.languages.lua, 1);
  assert.equal(result.coverage.source.languages.lua.files, 1);
  assert.equal(result.coverage.source.languages.lua.partiallyAnalyzedFiles, 1);
  assert.equal(result.coverage.source.lua.lexedFiles, 1);
  assert.equal(result.coverage.source.unsupportedFiles, 1);
  assert.equal(coverageGate(result, true).passed, false);
  assert.match(result.warnings.join('\n'), /Lua partial: 1\/1 files tokenized/);
  assert.equal(result.findings.length, 0);
});

test('over-budget Lua is incomplete and never claimed as analyzed', async t => {
  const result = await scanLua(t, '-- filler\n'.repeat(62000));
  assert.equal(result.coverage.source.languages.lua.partiallyAnalyzedFiles || 0, 0);
  assert.equal(result.coverage.source.lua.lexedFiles, 0);
  assert.ok(result.coverage.source.lua.diagnosticCounts['lua-budget'] >= 1);
  assert.equal(result.findings.length, 0);
});

test('structurally invalid Lua is tokenized but not counted as analyzed', async t => {
  const result = await scanLua(t, 'os.execute(ngx.var.arg_cmd\n');
  assert.equal(result.coverage.source.lua.lexedFiles, 1);
  assert.equal(result.coverage.source.languages.lua.partiallyAnalyzedFiles || 0, 0);
  assert.ok(result.coverage.source.lua.diagnosticCounts['lua-structure'] >= 1);
  assert.equal(result.findings.length, 0);
});

test('Lua lexer separates code from short and long strings and comments', () => {
  const source = 'local a = "os.execute(ngx.var.arg_x)" -- load(ngx.var.arg_x)\n' +
    'local b = [=[io.popen(ngx.var.arg_x)]=]\n' +
    '--[==[ os.execute(ngx.var.arg_x) ]==]\n' +
    'os.execute(ngx.var.arg_x)\n';
  const result = lexLua(source);
  assert.equal(result.complete, true);
  assert.deepEqual(result.tokens.filter(x => x.value === 'os').map(x => x.line), [4]);
  assert.equal(result.tokens.filter(x => x.kind === 'string').length, 2);
  assert.equal(lexLua('local x = [=[unterminated').complete, false);
  assert.equal(lexLua('local x = [' + '='.repeat(17) + '[os.execute(ngx.var.arg_x)]' + '='.repeat(17) + ']').complete, false);
  assert.equal(lexLua('--[' + '='.repeat(17) + '[os.execute(ngx.var.arg_x)]' + '='.repeat(17) + ']').complete, false);
});

test('paired Lua code, command, and SQL examples distinguish vulnerable and fixed flows', async t => {
  for (const [caseName, ruleId, line] of [
    ['a05-lua-code', 'LUA-CODE-001', 2],
    ['a05-lua-command', 'LUA-CMDI-001', 4],
    ['a05-lua-sqli', 'LUA-SQLI-001', 5],
  ]) {
    const pair = path.join(__dirname, '../corpus', caseName);
    const vulnerable = await scanLua(t, fs.readFileSync(path.join(pair, 'vuln/main.lua'), 'utf8'));
    const fixed = await scanLua(t, fs.readFileSync(path.join(pair, 'fixed/main.lua'), 'utf8'));
    assert.deepEqual(vulnerable.findings.filter(f => f.ruleId === ruleId).map(f => f.line), [line], caseName);
    assert.equal(fixed.findings.filter(f => f.ruleId === ruleId).length, 0, caseName);
  }
});

test('direct request and CLI input reach Lua code and command sinks', async t => {
  const result = await scanLua(t, 'load(ngx.var.arg_code)\nos.execute(arg[1])\nio.popen(ngx.req.get_post_args().task)\nloadstring(arg[2])\n');
  assert.deepEqual(result.findings.filter(f => f.ruleId.startsWith('LUA-')).map(f => f.ruleId),
    ['LUA-CODE-001', 'LUA-CMDI-001', 'LUA-CMDI-001', 'LUA-CODE-001']);
});

test('assignment RHS and shadowed sanitizers still expose real sinks', async t => {
  const samples = [
    'local load = load(arg[1])\n',
    'local tonumber = tostring\nos.execute(tonumber(arg[1]))\n',
    'local ngx = { quote_sql_str = tostring }\nlocal mysql = require "resty.mysql"\nlocal db = mysql:new()\nlocal q = "SELECT " .. ngx.quote_sql_str(arg[1])\ndb:query(q)\n',
    'function f(os) end\nos.execute(arg[1])\n',
    'if false then\n os.execute("fixed")\nelse\n os.execute(arg[1])\nend\n',
    'local args = ngx.req.get_uri_args()\nargs.safe = "fixed"\nos.execute(args.danger)\n',
    'if enabled then os.execute(arg[1]) end\n',
    'function run() load(arg[1]) end\n',
    'if enabled then return os.execute(arg[1]) end\n',
  ];
  for (const sample of samples) {
    const result = await scanLua(t, sample);
    assert.equal(result.findings.filter(f => f.ruleId.startsWith('LUA-')).length, 1, sample);
  }
});

test('inert text, reassignment, function boundaries, and shadowed built-ins stay quiet', async t => {
  const samples = [
    'local note = [=[os.execute(ngx.var.arg_cmd)]=]\n--[==[load(ngx.var.arg_code)]==]\n',
    'local cmd = ngx.var.arg_cmd\ncmd = "fixed"\nos.execute(cmd)\n',
    'function first()\n local cmd = ngx.var.arg_cmd\nend\nfunction second()\n os.execute(cmd)\nend\n',
    'local os = { execute = function() end }\nos.execute(ngx.var.arg_cmd)\n',
    'local load = function(text) return text end\nload(ngx.var.arg_code)\n',
    'local cmd = ngx.var.arg_cmd\nif cmd then return end\nos.execute(cmd)\n',
    'os.execute(tonumber(ngx.var.arg_id))\n',
    'return nil\nos.execute(ngx.var.arg_cmd)\n',
    'function invoke(os)\n os.execute(ngx.var.arg_cmd)\nend\n',
    'function compile(load)\n load(ngx.var.arg_code)\nend\n',
    'function handle(ngx)\n os.execute(ngx.var.arg_cmd)\nend\n',
    'local cmd = ngx.var.arg_cmd\ncmd, other = "fixed", nil\nos.execute(cmd)\n',
    'os.execute = function(text) return text end\nos.execute(ngx.var.arg_cmd)\n',
    'local load, os = print, { execute = print }\nload(ngx.var.arg_code)\nos.execute(ngx.var.arg_cmd)\n',
    'local args = ngx.req.get_uri_args()\nargs.name = "fixed"\nos.execute(args.name)\n',
    'if false then\n os.execute(ngx.var.arg_cmd)\nend\n',
    'local function load(x) return x end\nload(ngx.var.arg_code)\n',
    'client.os.execute(arg[1])\n',
    'os["execute"] = print\nos.execute(ngx.var.arg_cmd)\n',
    'os.execute(string.format("echo %s %d", "fixed", ngx.var.arg_id))\n',
    'os.execute(string.format("echo %%s %d", ngx.var.arg_id))\n',
    'local input = ngx.var.arg_cmd\nos.execute(input.value)\n',
    'os.execute(ngx.req.get_uri_args())\n',
    'os.execute(ngx.req.get_body_data().task)\n',
    'if true then\n os.execute("fixed")\nelse\n os.execute(arg[1])\nend\n',
    'do\n os.execute = print\nend\nos.execute(arg[1])\n',
    'for _, load in ipairs({ print }) do\n load(arg[1])\nend\n',
    'while false do\n os.execute(arg[1])\nend\n',
    'do\n return nil\nend\nos.execute(arg[1])\n',
    'if true then return nil end\nos.execute(arg[1])\n',
    'local args = ngx.req.get_uri_args()\nos.execute("echo " .. args)\n',
    'local _ENV = { arg = arg, load = print }\nload(arg[1])\n',
    '_G.load = print\nload(arg[1])\n',
    '_G.os.execute = print\nos.execute(arg[1])\n',
    'local tonumber = function(_) return "fixed" end\nos.execute(tonumber(arg[1]))\n',
  ];
  for (const sample of samples) {
    const result = await scanLua(t, sample);
    assert.equal(result.findings.filter(f => f.ruleId.startsWith('LUA-')).length, 0, sample);
  }
});

test('SQL needs a resolved MySQL receiver and raw source, while quoting is SQL-specific', async t => {
  const sql = 'local mysql = require "resty.mysql"\nlocal db = mysql:new()\nlocal name = ngx.var.arg_name\nlocal query = "SELECT * FROM users WHERE name = " .. name\n';
  const unrelated = await scanLua(t, sql + 'client:query(query)\n');
  assert.equal(unrelated.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 0);
  const nested = await scanLua(t, sql + 'logger.db:query(query)\n');
  assert.equal(nested.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 0);
  const overridden = await scanLua(t, sql + 'db.query = print\ndb:query(query)\n');
  assert.equal(overridden.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 0);
  const constructorOverridden = await scanLua(t, sql.replace('local db = mysql:new()\n', '') +
    'mysql.new = fakeNew\nlocal db = mysql:new()\ndb:query(query)\n');
  assert.equal(constructorOverridden.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 0);
  const quoterOverridden = await scanLua(t, sql + 'ngx.quote_sql_str = tostring\nlocal safeLooking = "SELECT " .. ngx.quote_sql_str(name)\ndb:query(safeLooking)\n');
  assert.equal(quoterOverridden.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 1);
  const quoterReturnsConstant = await scanLua(t, sql + 'ngx.quote_sql_str = function(_) return "fixed" end\nlocal safeLooking = "SELECT " .. ngx.quote_sql_str(name)\ndb:query(safeLooking)\n');
  assert.equal(quoterReturnsConstant.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 0);
  const conditional = await scanLua(t, sql.replace('mysql:new()', 'mysql:new() and { query = print }') + 'db:query(query)\n');
  assert.equal(conditional.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 0);
  const conditionalModule = await scanLua(t, sql.replace('require "resty.mysql"', 'require "resty.mysql" and other') + 'db:query(query)\n');
  assert.equal(conditionalModule.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 0);
  const formatted = await scanLua(t, sql.replace('"SELECT * FROM users WHERE name = " .. name', 'string.format("SELECT * FROM users WHERE name = %s", name)') + 'db:send_query(query)\n');
  assert.equal(formatted.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 1);
  const numeric = await scanLua(t, sql.replace('"SELECT * FROM users WHERE name = " .. name', 'string.format("SELECT * FROM users WHERE id = %d", name)') + 'db:query(query)\n');
  assert.equal(numeric.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 0);
  const mixed = await scanLua(t, sql.replace('"SELECT * FROM users WHERE name = " .. name', 'string.format("SELECT * FROM users WHERE id = %d AND status = %s", name, "active")') + 'db:query(query)\n');
  assert.equal(mixed.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 0);
  const rebound = await scanLua(t, sql + 'db, other = client, nil\ndb:query(query)\n');
  assert.equal(rebound.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 0);
  const safe = await scanLua(t, sql.replace(' .. name', ' .. ngx.quote_sql_str(name)') + 'db:query(query)\n');
  assert.equal(safe.findings.filter(f => f.ruleId === 'LUA-SQLI-001').length, 0);
  const shell = await scanLua(t, 'local cmd = ngx.quote_sql_str(ngx.var.arg_cmd)\nos.execute(cmd)\n');
  assert.equal(shell.findings.filter(f => f.ruleId === 'LUA-CMDI-001').length, 1);
});
