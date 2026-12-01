'use strict';

// Findings are produced by the bounded Lua source analyzer, not generic line regexes.
module.exports = [
  {
    id: 'LUA-CODE-001', title: 'Request data passed to Lua dynamic code loader',
    owasp: 'A05', cwe: [94], severity: 'high', confidence: 'high', languages: ['lua'],
    message: 'Visible request or CLI input reaches Lua load/loadstring as source code.',
    fix: 'Use an explicit dispatch table of permitted actions instead of compiling input as Lua code.',
    refs: ['https://www.lua.org/manual/5.4/manual.html#pdf-load'],
  },
  {
    id: 'LUA-CMDI-001', title: 'Request data passed to Lua shell command',
    owasp: 'A05', cwe: [78], severity: 'high', confidence: 'high', languages: ['lua'],
    message: 'Visible request or CLI input reaches os.execute/io.popen as a shell command.',
    fix: 'Use an explicit action table or a process API that passes arguments without a shell.',
    refs: ['https://www.lua.org/manual/5.4/manual.html#pdf-os.execute', 'https://www.lua.org/manual/5.4/manual.html#pdf-io.popen'],
  },
  {
    id: 'LUA-SQLI-001', title: 'OpenResty MySQL query built from request data',
    owasp: 'A05', cwe: [89], severity: 'high', confidence: 'high', languages: ['lua'],
    message: 'Visible request data reaches a resty.mysql query without SQL literal quoting.',
    fix: 'Quote SQL literals with ngx.quote_sql_str or use an API with bound parameters.',
    refs: ['https://github.com/openresty/lua-resty-mysql#sql-literal-quoting'],
  },
];
