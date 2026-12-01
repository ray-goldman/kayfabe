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
  assert.equal(result.findings.length, 0);
});

test('over-budget Lua is incomplete and never claimed as analyzed', async t => {
  const result = await scanLua(t, '-- filler\n'.repeat(62000));
  assert.equal(result.coverage.source.languages.lua.partiallyAnalyzedFiles || 0, 0);
  assert.equal(result.coverage.source.lua.lexedFiles, 0);
  assert.ok(result.coverage.source.lua.diagnosticCounts['lua-budget'] >= 1);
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
