'use strict';

const MAX_BYTES = 512 * 1024;
const MAX_TOKENS = 20000;
const MAX_LONG_LEVEL = 16;

function lexLua(source) {
  if (typeof source !== 'string' || Buffer.byteLength(source, 'utf8') > MAX_BYTES) {
    return { complete: false, tokens: [], diagnostic: 'lua-budget' };
  }
  const tokens = [];
  let i = 0, line = 1, col = 1;
  const advance = end => {
    while (i < end) {
      if (source[i] === '\n') { line++; col = 1; }
      else col++;
      i++;
    }
  };
  const push = (kind, end) => {
    tokens.push({ kind, value: source.slice(i, end), line, col });
    advance(end);
    return tokens.length <= MAX_TOKENS;
  };
  const longOpen = start => {
    if (source[start] !== '[') return null;
    let j = start + 1;
    while (source[j] === '=') {
      if (j - start - 1 >= MAX_LONG_LEVEL) return { tooDeep: true };
      j++;
    }
    if (source[j] !== '[') return null;
    if (j - start - 1 > MAX_LONG_LEVEL) return { tooDeep: true };
    return { end: j + 1, close: ']' + '='.repeat(j - start - 1) + ']' };
  };
  while (i < source.length) {
    const ch = source[i];
    if (ch === '\r' && source[i + 1] !== '\n') return { complete: false, tokens: [], diagnostic: 'lua-lex' };
    if (ch === '\n') { if (!push('newline', i + 1)) return { complete: false, tokens: [], diagnostic: 'lua-budget' }; continue; }
    if (/\s/.test(ch)) { advance(i + 1); continue; }
    if (ch === '-' && source[i + 1] === '-') {
      const bracket = longOpen(i + 2);
      if (bracket?.tooDeep) return { complete: false, tokens: [], diagnostic: 'lua-lex' };
      if (bracket) {
        const close = source.indexOf(bracket.close, bracket.end);
        if (close < 0) return { complete: false, tokens: [], diagnostic: 'lua-lex' };
        advance(close + bracket.close.length);
      } else {
        let end = source.indexOf('\n', i + 2);
        if (end < 0) end = source.length;
        advance(end);
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      let end = i + 1, closed = false;
      while (end < source.length) {
        if (source[end] === '\\') { end += 2; continue; }
        if (source[end] === ch) { end++; closed = true; break; }
        if (source[end] === '\n' || source[end] === '\r') break;
        end++;
      }
      if (!closed || !push('string', end)) return { complete: false, tokens: [], diagnostic: closed ? 'lua-budget' : 'lua-lex' };
      continue;
    }
    const bracket = longOpen(i);
    if (bracket?.tooDeep) return { complete: false, tokens: [], diagnostic: 'lua-lex' };
    if (bracket) {
      const close = source.indexOf(bracket.close, bracket.end);
      if (close < 0 || !push('string', close + bracket.close.length)) return { complete: false, tokens: [], diagnostic: close < 0 ? 'lua-lex' : 'lua-budget' };
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let end = i + 1;
      while (end < source.length && /[A-Za-z0-9_]/.test(source[end])) end++;
      if (!push('name', end)) return { complete: false, tokens: [], diagnostic: 'lua-budget' };
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let end = i + 1;
      while (end < source.length && /[0-9]/.test(source[end])) end++;
      if (!push('number', end)) return { complete: false, tokens: [], diagnostic: 'lua-budget' };
      continue;
    }
    if (ch.charCodeAt(0) > 127 || ch === '\0') return { complete: false, tokens: [], diagnostic: 'lua-lex' };
    const compound = ['...', '..', '==', '~=', '<=', '>=', '::', '//', '<<', '>>'].find(s => source.startsWith(s, i));
    if (!push('symbol', i + (compound?.length || 1))) return { complete: false, tokens: [], diagnostic: 'lua-budget' };
  }
  return { complete: true, tokens, diagnostic: null };
}

const CONTROL = new Set(['function', 'if', 'for', 'while', 'repeat', 'until', 'do', 'end', 'else', 'elseif', 'goto']);
const BUILTINS = new Set(['ngx', 'arg', 'os', 'io', 'load', 'loadstring', 'require', 'tonumber', 'tostring', 'string']);
const NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const value = tokens => tokens.map(t => t.value).join('');
const untrusted = (source, indexable = false) => ({ tainted: true, sqlQuoted: false, source, indexable, fields: indexable ? new Map() : null });
const constant = () => ({ tainted: false, sqlQuoted: true, source: null, indexable: false });

function splitTop(tokens, separator) {
  const parts = [];
  let depth = 0, start = 0;
  for (let i = 0; i < tokens.length; i++) {
    const v = tokens[i].value;
    if (['(', '[', '{'].includes(v)) depth++;
    else if ([')', ']', '}'].includes(v)) depth--;
    if (depth < 0) return null;
    if (depth === 0 && v === separator) { parts.push(tokens.slice(start, i)); start = i + 1; }
  }
  if (depth !== 0) return null;
  parts.push(tokens.slice(start));
  return parts;
}

function wholeCall(tokens, prefix) {
  const values = tokens.map(t => t.value);
  const head = prefix.split('.').flatMap((part, i) => i ? ['.', part] : [part]);
  if (values.slice(0, head.length).join('') !== prefix || values[head.length] !== '(' || values.at(-1) !== ')') return null;
  const inside = tokens.slice(head.length + 1, -1);
  return splitTop(inside, ',');
}

function sourceValue(tokens, shadow) {
  const s = value(tokens);
  if (!shadow.has('ngx') && (/^ngx\.var\.(?:arg_[A-Za-z0-9_]+|request_uri)$/.test(s) ||
      /^ngx\.req\.(?:get_uri_args|get_post_args)\(\)(?:\.[A-Za-z_][A-Za-z0-9_]*|\[["'][^"']{1,80}["']\])?$/.test(s) ||
      s === 'ngx.req.get_body_data()'))
    return untrusted(s, /^ngx\.req\.(?:get_uri_args|get_post_args)\(\)$/.test(s));
  if (!shadow.has('arg') && /^arg\[[0-9]{1,4}\]$/.test(s)) return untrusted(s);
  return null;
}

function expression(tokens, env, shadow, depth = 0) {
  if (!tokens.length || depth > 8 || tokens.length > 120) return null;
  const direct = sourceValue(tokens, shadow);
  if (direct) return direct;
  if (tokens.length === 1 && ['string', 'number'].includes(tokens[0].kind)) return constant();
  const s = value(tokens);
  if (/^(?:true|false|nil)$/.test(s)) return constant();
  if (NAME.test(s)) return env.get(s) || null;
  const field = /^([A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z_][A-Za-z0-9_]*|\[["'][^"']{1,80}["']\])$/.exec(s);
  if (field && env.get(field[1])?.indexable) {
    const key = s.slice(field[1].length).replace(/^\./, '').replace(/^\[['"]|['"]\]$/g, '');
    const table = env.get(field[1]);
    return table.fields?.has(key) ? table.fields.get(key) : { ...table, indexable: false, fields: null };
  }
  if (tokens[0].value === '(' && tokens.at(-1).value === ')') {
    const parts = splitTop(tokens.slice(1, -1), ',');
    if (parts?.length === 1) return expression(parts[0], env, shadow, depth + 1);
  }
  const concat = splitTop(tokens, '..');
  if (concat?.length > 1) {
    const values = concat.map(part => expression(part, env, shadow, depth + 1));
    if (values.some(x => !x || x.indexable)) return null;
    return { tainted: values.some(x => x.tainted), sqlQuoted: values.every(x => x.sqlQuoted),
      source: values.find(x => x.tainted)?.source || null };
  }
  for (const wrapper of ['tonumber', 'ngx.quote_sql_str']) {
    const args = wholeCall(tokens, wrapper);
    if (!args || args.length !== 1) continue;
    const inner = expression(args[0], env, shadow, depth + 1);
    if (!inner) return null;
    if (wrapper === 'tonumber') return shadow.has('tonumber') ?
      (shadow.override('tonumber') === 'tostring' ? inner : null) : constant();
    return shadow.has('ngx') || shadow.has('ngx.quote_sql_str') ?
      (shadow.override('ngx.quote_sql_str') === 'tostring' ? inner : null) :
      { ...inner, sqlQuoted: true, indexable: false };
  }
  const args = wholeCall(tokens, 'string.format');
  if (args && !shadow.has('string') && !shadow.has('string.format') && args.length >= 2 && args.length <= 8 && args[0].length === 1 && args[0][0].kind === 'string') {
    const format = args[0][0].value.slice(1, -1);
    const placeholders = [];
    for (let i = 0; i < format.length; i++) {
      if (format[i] !== '%') continue;
      if (format[++i] === '%') continue;
      if (!['s', 'd', 'i', 'u', 'x', 'X', 'o', 'f', 'e', 'E', 'g', 'G'].includes(format[i])) return null;
      placeholders.push(format[i]);
    }
    if (placeholders.length !== args.length - 1) return null;
    const values = args.slice(1).map((arg, i) => placeholders[i] === 's' ? expression(arg, env, shadow, depth + 1) : constant());
    if (values.some(x => !x)) return null;
    return { tainted: values.some(x => x.tainted), sqlQuoted: values.every(x => x.sqlQuoted),
      source: values.find(x => x.tainted)?.source || null };
  }
  return null;
}

function statements(tokens) {
  const result = [];
  let current = [], depth = 0;
  for (const token of tokens) {
    const v = token.value;
    if (depth === 0 && (token.kind === 'newline' || v === ';')) {
      if (current.length) result.push(current);
      current = [];
      continue;
    }
    if (token.kind === 'newline') continue;
    if (['(', '[', '{'].includes(v)) depth++;
    else if ([')', ']', '}'].includes(v)) depth--;
    if (depth < 0) return null;
    current.push(token);
  }
  if (depth !== 0) return null;
  if (current.length) result.push(current);
  return result;
}

function firstArg(tokens, open) {
  let depth = 0;
  for (let i = open + 1; i < tokens.length; i++) {
    const v = tokens[i].value;
    if (['(', '[', '{'].includes(v)) depth++;
    else if ([')', ']', '}'].includes(v)) {
      if (depth === 0) return tokens.slice(open + 1, i);
      depth--;
    }
    if (v === ',' && depth === 0) return tokens.slice(open + 1, i);
  }
  return null;
}

function analyzeTokens(tokens) {
  const groups = statements(tokens);
  if (!groups) return { findings: [], diagnostic: 'lua-structure' };
  const findings = [], env = new Map(), mysql = new Set(), db = new Set();
  const globalShadow = new Set();
  const overrides = new Map();
  const frames = [{ kind: 'root', shadow: new Set(), inactive: false }];
  const shadow = {
    has: name => globalShadow.has(name) || frames.some(frame => frame.shadow.has(name)),
    override: name => overrides.get(name),
  };
  const inactive = () => frames.some(frame => frame.inactive);
  const mark = (name, local) => {
    if (!BUILTINS.has(name)) return;
    (local ? frames.at(-1).shadow : globalShadow).add(name);
  };
  const clearValues = () => { env.clear(); mysql.clear(); db.clear(); };
  const recordLhsShadow = stmt => {
    const local = stmt[0]?.value === 'local';
    const parts = splitTop(stmt, '=');
    if (!parts || parts.length < 2) return;
    const lhs = parts[0];
    const rhs = parts[1];
    const stringAlias = rhs.length === 1 && rhs[0].value === 'tostring' && !shadow.has('tostring') ? 'tostring' : 'unknown';
    const names = splitTop(lhs.slice(local ? 1 : 0), ',');
    if (names) for (const part of names) if (part.length === 1 && part[0].kind === 'name') {
      mark(part[0].value, local);
      if (part[0].value === '_ENV') (local ? frames.at(-1) : frames[0]).uncertainEnv = true;
      if (part[0].value === 'tonumber') overrides.set('tonumber', stringAlias);
      if (part[0].value === 'ngx') overrides.set('ngx.quote_sql_str',
        value(rhs) === '{quote_sql_str=tostring}' && !shadow.has('tostring') ? 'tostring' : 'unknown');
    }
    const member = value(lhs).replace(/\[['"]([A-Za-z_][A-Za-z0-9_]*)['"]\]/g, '.$1');
    if (['os.execute', 'io.popen', 'ngx.quote_sql_str', 'string.format'].includes(member)) globalShadow.add(member);
    if (member === 'ngx.quote_sql_str') overrides.set(member, stringAlias);
    if (member.startsWith('_G.')) {
      const target = member.slice(3);
      if (BUILTINS.has(target) || ['os.execute', 'io.popen', 'ngx.quote_sql_str', 'string.format'].includes(target)) globalShadow.add(target);
      if (target === 'tonumber' || target === 'ngx.quote_sql_str') overrides.set(target, stringAlias);
      if (target.startsWith('ngx.var.') || target.startsWith('ngx.req.')) globalShadow.add('ngx');
    }
  };
  let dead = false;
  const checkSink = (stmt, i) => {
    if (dead || inactive() || frames.some(frame => frame.uncertainEnv) || stmt[i - 1]?.value === 'function') return;
    let ruleId = null, open = -1;
    if (['load', 'loadstring'].includes(stmt[i].value) && stmt[i + 1]?.value === '(' &&
        !['.', ':'].includes(stmt[i - 1]?.value) && !shadow.has(stmt[i].value)) {
      ruleId = 'LUA-CODE-001'; open = i + 1;
    } else if (['os', 'io'].includes(stmt[i].value) && stmt[i + 1]?.value === '.' &&
        ((stmt[i].value === 'os' && stmt[i + 2]?.value === 'execute') ||
         (stmt[i].value === 'io' && stmt[i + 2]?.value === 'popen')) &&
        stmt[i + 3]?.value === '(' && !['.', ':'].includes(stmt[i - 1]?.value) &&
        !shadow.has(stmt[i].value) && !shadow.has(`${stmt[i].value}.${stmt[i + 2].value}`)) {
      ruleId = 'LUA-CMDI-001'; open = i + 3;
    } else if (db.has(stmt[i].value) && stmt[i + 1]?.value === ':' &&
        !['.', ':'].includes(stmt[i - 1]?.value) &&
        ['query', 'send_query'].includes(stmt[i + 2]?.value) && stmt[i + 3]?.value === '(') {
      ruleId = 'LUA-SQLI-001'; open = i + 3;
    }
    if (!ruleId) return;
    const arg = firstArg(stmt, open);
    const evaluated = arg && expression(arg, env, shadow);
    if (!evaluated?.tainted || evaluated.indexable || (ruleId === 'LUA-SQLI-001' && evaluated.sqlQuoted)) return;
    findings.push({ ruleId, line: stmt[i].line, col: stmt[i].col,
      taint: { kind: 'source', name: evaluated.source }, confidence: 'high' });
  };
  for (const stmt of groups) {
    if (dead && frames.length === 1) continue;
    if (stmt.some(t => t.kind === 'name' && CONTROL.has(t.value))) {
      const wasInactive = inactive();
      let wasDead = dead;
      let inlineReturn = false;
      let exited = null;
      if (!wasInactive && stmt[0]?.value === 'function') mark(stmt[1]?.value, false);
      if (!wasInactive && stmt[0]?.value === 'local' && stmt[1]?.value === 'function') mark(stmt[2]?.value, true);
      if (!wasInactive && stmt[1]?.value !== 'function') recordLhsShadow(stmt);
      for (let i = 0; i < stmt.length; i++) {
        const word = stmt[i].value;
        if (word === 'function') {
          const open = stmt.findIndex((t, j) => j > i && t.value === '(');
          const close = stmt.findIndex((t, j) => j > open && t.value === ')');
          const params = new Set();
          if (open >= 0 && close > open) for (const t of stmt.slice(open + 1, close)) if (BUILTINS.has(t.value)) params.add(t.value);
          frames.push({ kind: 'function', shadow: params, inactive: inactive() });
        } else if (word === 'if') {
          const literalFalse = stmt[i + 1]?.value === 'false' && stmt[i + 2]?.value === 'then';
          const literalTrue = stmt[i + 1]?.value === 'true' && stmt[i + 2]?.value === 'then';
          frames.push({ kind: 'if', shadow: new Set(), inactive: inactive() || literalFalse, literalTrue, literalFalse });
        } else if (['for', 'while', 'repeat'].includes(word) ||
            (word === 'do' && !stmt.some(t => ['for', 'while'].includes(t.value)))) {
          const loopShadow = new Set();
          if (word === 'for') {
            for (let j = i + 1; j < stmt.length && !['in', '='].includes(stmt[j].value); j++) {
              if (BUILTINS.has(stmt[j].value)) loopShadow.add(stmt[j].value);
            }
          }
          frames.push({ kind: word, shadow: loopShadow, inactive: inactive() ||
            (word === 'while' && stmt[i + 1]?.value === 'false' && stmt[i + 2]?.value === 'do') });
        } else if (word === 'else' || word === 'elseif') {
          wasDead = false;
          dead = false;
          const top = frames.at(-1);
          if (top.kind === 'if') { top.shadow.clear(); top.inactive = frames.slice(0, -1).some(frame => frame.inactive) ||
            top.literalTrue || (word === 'elseif' && stmt[i + 1]?.value === 'false' && stmt[i + 2]?.value === 'then');
            if (word === 'elseif' && stmt[i + 1]?.value === 'true' && stmt[i + 2]?.value === 'then') top.literalTrue = true;
            if (word === 'else' && top.literalFalse) top.literalTrue = true;
          }
        } else if (word === 'end' || word === 'until') {
          if (frames.length > 1) exited = frames.pop();
        } else if (word === 'return' && !inactive()) {
          inlineReturn = true;
        }
        checkSink(stmt, i);
      }
      clearValues();
      dead = !!((wasDead || inlineReturn) && (!exited || exited.kind === 'do' ||
        (exited.kind === 'if' && exited.literalTrue)));
      continue;
    }
    if (dead || inactive()) continue;
    const assignment = splitTop(stmt, '=');
    if (assignment?.length > 1 && assignment[0].some(t => t.value === ',')) {
      recordLhsShadow(stmt);
      clearValues();
      continue;
    }
    for (let i = 0; i < stmt.length; i++) checkSink(stmt, i);
    if (stmt[0]?.value === 'return') { dead = true; clearValues(); continue; }
    if (assignment?.length > 1 && stmt[0]?.kind === 'name' && ['.', '['].includes(stmt[1]?.value)) {
      recordLhsShadow(stmt);
      const lhs = assignment[0], rhs = assignment[1];
      const table = env.get(stmt[0].value);
      const member = value(lhs).replace(/\[['"]([A-Za-z_][A-Za-z0-9_]*)['"]\]/g, '.$1');
      const key = member.startsWith(`${stmt[0].value}.`) ? member.slice(stmt[0].value.length + 1) : null;
      if (table?.indexable && key && NAME.test(key)) table.fields.set(key, expression(rhs, env, shadow));
      else env.delete(stmt[0].value);
      if (db.has(stmt[0].value) && ['query', 'send_query'].includes(key)) db.delete(stmt[0].value);
      if (mysql.has(stmt[0].value) && key === 'new') mysql.delete(stmt[0].value);
      continue;
    }
    let offset = stmt[0].value === 'local' ? 1 : 0;
    if (stmt[offset]?.kind !== 'name' || stmt[offset + 1]?.value !== '=') {
      if (stmt[0]?.value === 'local' && stmt[1]?.kind === 'name') {
        mark(stmt[1].value, true);
        if (stmt[1].value === '_ENV') frames.at(-1).uncertainEnv = true;
      }
      continue;
    }
    const name = stmt[offset].value, rhs = stmt.slice(offset + 2);
    recordLhsShadow(stmt);
    env.delete(name); mysql.delete(name); db.delete(name);
    if (name !== 'require' && !shadow.has('require') && rhs[0]?.value === 'require' &&
        ((rhs.length === 2 && rhs[1]?.kind === 'string') ||
         (rhs.length === 4 && rhs[1]?.value === '(' && rhs[2]?.kind === 'string' && rhs[3]?.value === ')')) &&
        /^['"]resty\.mysql['"]$/.test(rhs[1]?.kind === 'string' ? rhs[1].value : rhs[2].value)) {
      mysql.add(name); continue;
    }
    if (rhs.length === 5 && mysql.has(rhs[0]?.value) && rhs[1]?.value === ':' && rhs[2]?.value === 'new' && rhs[3]?.value === '(' && rhs[4]?.value === ')') {
      db.add(name); continue;
    }
    const evaluated = expression(rhs, env, shadow);
    if (evaluated) env.set(name, evaluated);
  }
  return { findings, diagnostic: null };
}

function analyzeLuaFile(source) {
  const parsed = lexLua(source);
  if (!parsed.complete) return { findings: [], coverage: { lexed: false, analyzed: false, diagnostics: [parsed.diagnostic] } };
  const result = analyzeTokens(parsed.tokens);
  return { findings: result.findings, coverage: { lexed: true, analyzed: !result.diagnostic, diagnostics: result.diagnostic ? [result.diagnostic] : [] } };
}

module.exports = { lexLua, analyzeLuaFile };
