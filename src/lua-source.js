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

function analyzeLuaFile(source) {
  const parsed = lexLua(source);
  return { findings: [], coverage: { lexed: parsed.complete, diagnostics: parsed.diagnostic ? [parsed.diagnostic] : [] } };
}

module.exports = { lexLua, analyzeLuaFile };
