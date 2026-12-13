'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),cp=require('node:child_process');
const {scan}=require('../src/engine');
const {gate}=require('../src/triage');
const {writeReports}=require('../src/report');
const fixture=(t,files)=>{const root=fs.mkdtempSync(path.join(os.tmpdir(),'kayfabe-coverage-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));for(const [name,raw]of Object.entries(files)){fs.mkdirSync(path.dirname(path.join(root,name)),{recursive:true});fs.writeFileSync(path.join(root,name),raw);}return root;};

test('Rust/C files remain explicitly unsupported despite a passing severity gate',async t=>{
 const root=fixture(t,{'main.rs':'fn main() {}','helper.c':'int main(void) { return 0; }'}),r=await scan(root);
 assert.equal(r.coverage.schema,'kayfabe/coverage@1');
 assert.equal(r.coverage.source.status,'incomplete');
 assert.equal(r.coverage.source.unsupportedFiles,2);
 assert.equal(r.coverage.source.languages.rust.analyzedFiles,0);
 assert.equal(r.stats.languages.rust,1);
 assert.equal(gate(r).passed,true);
 assert.ok(r.warnings.some(w=>w.includes('Incomplete coverage')));
 assert.equal(r.findings.length,0);
});

test('size limits and empty inputs cannot satisfy a coverage requirement',async t=>{
 const {coverageGate}=require('../src/coverage');
 const root=fixture(t,{'main.rs':' '.repeat(1500)}),r=await scan(root,{maxFileSize:1000});
 assert.equal(r.coverage.source.status,'incomplete');
 assert.equal(coverageGate(r,true).passed,false);
 assert.equal(coverageGate({findings:[]},true).passed,false);
 const empty=await scan(fixture(t,{'README.md':'No source here'}));
 assert.equal(empty.coverage.source.status,'not-applicable');
 assert.equal(coverageGate(empty,true).passed,false);
});

test('Cargo inventory and advisory breadth are separate from unsupported Rust analysis',async t=>{
 const r=await scan(fixture(t,{'main.rs':'fn main() {}','Cargo.toml':'[dependencies]\nh2 = "0.4"'}));
 assert.equal(r.coverage.inventory.cargo.status,'complete');
 assert.equal(r.coverage.inventory.cargo.resolvedPackages,0);
 assert.equal(r.dependencyInventory[0].version,null);
 assert.equal(r.coverage.advisories.status,'limited');
 assert.equal(r.coverage.advisories.online.status,'not-requested');
 assert.ok(r.coverage.advisories.cargoSnapshot.date);
});

test('all reports expose incomplete coverage separately from findings',async t=>{
 const {coverageGate}=require('../src/coverage');
 const r=await scan(fixture(t,{'main.rs':'fn main() {}'})),out=fixture(t,{});
 const files=writeReports(r,out,{gate:gate(r),coverageGate:coverageGate(r,true)});
 const json=JSON.parse(fs.readFileSync(files['findings.json'],'utf8'));
 assert.equal(json.gate.passed,true);assert.equal(json.coverageGate.passed,false);
 const sarif=JSON.parse(fs.readFileSync(files['results.sarif'],'utf8'));
 assert.equal(sarif.runs[0].properties.coverage.source.status,'incomplete');
 assert.equal(sarif.runs[0].results.length,0);
 assert.match(fs.readFileSync(files['junit.xml'],'utf8'),/failure type="COVERAGE"/);
 for(const format of ['md','html'])assert.match(fs.readFileSync(files['report.'+format],'utf8'),/Incomplete coverage/);
});

test('CLI coverage is opt-in, independently enforced, and no-gate is explicit',t=>{
 const root=fixture(t,{'main.rs':'fn main() {}'}),cli=path.resolve(__dirname,'../bin/kayfabe.js');
 const run=(extra=[])=>cp.spawnSync(process.execPath,[cli,'scan',root,'--out',path.join(root,'out'),'--format','json','--quiet',...extra],{encoding:'utf8',env:{...process.env,KAYFABE_NO_UPDATE_CHECK:'1'},windowsHide:true});
 assert.equal(run().status,0);
 assert.equal(run(['--require-coverage']).status,1);
 assert.equal(run(['--require-coverage','--no-gate']).status,0);
});

test('supported source checks pass independently of limited advisories; vendor exclusions are disclosed',async t=>{
 const {coverageGate}=require('../src/coverage');
 const r=await scan(fixture(t,{'main.js':'console.log("ok");','public/lib/jquery.js':'function example() {}','test/old.c':'int f(void) {return 1;}'}));
 assert.equal(r.coverage.source.status,'complete');
 assert.equal(r.coverage.source.files,1);
 assert.equal(coverageGate(r,true).passed,true);
 assert.equal(r.coverage.scope.excludedVendored,1);
 assert.equal(r.coverage.scope.excludedTests,1);
});

test('MCP audit/report return coverage and enforce a separate requested requirement',async t=>{
 const {callTool}=require('../src/mcp/server');
 const root=fixture(t,{'main.rs':'fn main() {}'}),out=fixture(t,{});
 const r=await callTool('appsec_audit',{target:root,out,require_coverage:true});
 assert.equal(r.gate.passed,true);assert.equal(r.coverageGate.passed,false);assert.equal(r.passed,false);
 const report=await callTool('appsec_report',{report_dir:out,require_coverage:true});
 assert.equal(report.analysisCoverage.source.status,'incomplete');assert.equal(report.passed,false);
});

test('CLI report/gate do not infer coverage for legacy reports',async t=>{
 const root=fixture(t,{'main.js':'console.log("ok")'}),r=await scan(root),out=fixture(t,{});
 delete r.coverage;fs.writeFileSync(path.join(out,'findings.json'),JSON.stringify(r));
 for(const command of ['report','gate']) {
  const child=cp.spawnSync(process.execPath,[path.resolve(__dirname,'../bin/kayfabe.js'),command,out,'--require-coverage','--quiet'],{encoding:'utf8',env:{...process.env,KAYFABE_NO_UPDATE_CHECK:'1'},windowsHide:true});
  assert.equal(child.status,1,child.stderr);
 }
});

test('read failures are incomplete even if another source file was analyzed',async t=>{
 const root=fixture(t,{'main.js':'console.log("ok")','other.rs':'fn main() {}'}),original=fs.readFileSync;
 t.mock.method(fs,'readFileSync',function(file,...args){if(String(file)===path.join(root,'other.rs'))throw Error('denied');return original.call(this,file,...args);});
 const r=await scan(root);
 assert.equal(r.coverage.source.status,'incomplete');assert.equal(r.coverage.scope.limits.readFailures,1);
});

test('new report inventory never exposes URL credentials from legacy dependency formats',async t=>{
 const marker='SCANNER_ONLY_SYNTHETIC_CREDENTIAL';
 const root=fixture(t,{'main.js':'console.log("ok")','package-lock.json':JSON.stringify({lockfileVersion:1,dependencies:{internal:{version:`git+https://user:${marker}@private.invalid/repo.git#abcdef`}}})});
 const r=await scan(root);assert.equal(r.dependencyInventory.length,1);
 assert.ok(!JSON.stringify(r.dependencyInventory).includes(marker));
 assert.match(r.dependencyInventory[0].version,/REDACTED/);
});

test('new inventory withholds malformed nested metadata instead of recursively exposing it',async t=>{
 const marker='SCANNER_ONLY_NESTED_SECRET';
 const r=await scan(fixture(t,{'package-lock.json':JSON.stringify({lockfileVersion:2,packages:{'node_modules/internal':{version:{password:marker}}}})}));
 assert.ok(!JSON.stringify(r.dependencyInventory).includes(marker));
 assert.equal(typeof r.dependencyInventory[0].version,'string');
});

test('inventory preserves file-level detected-secret redaction after dependency fields are split',async t=>{
 const marker='ReviewSynth8Password2NotReal7';
 const r=await scan(fixture(t,{'package.json':JSON.stringify({dependencies:{service_password:marker}})}));
 assert.ok(r.findings.some(f=>f.source==='secrets'));
 assert.ok(!JSON.stringify(r.dependencyInventory).includes(marker));
});

test('stdlib-only Go scans disclose unassessed runtime advisories even when OSV completes',async t=>{
 const {coverageGate}=require('../src/coverage');
 t.mock.method(globalThis,'fetch',async()=>{throw Error('no module tuple should be queried');});
 for(const osv of [false,true]) {
  const r=await scan(fixture(t,{'go.mod':'module example.invalid/sample\n\ngo 1.23.0\ntoolchain go1.24.1\n','main.go':'package main\nfunc main() {}\n'}),{osv});
  assert.equal(r.stats.dependencies,0);
  assert.equal(r.findings.length,0);
  assert.equal(r.coverage.source.status,'complete');
  assert.equal(gate(r).passed,true);
  assert.equal(coverageGate(r,true).passed,true,'source coverage does not promise advisory coverage');
  assert.equal(r.coverage.advisories.online.status,osv?'queried':'not-requested');
  assert.equal(r.coverage.advisories.go.status,'not-assessed');
  assert.equal(r.coverage.advisories.go.runtimeVersion,null);
  assert.match(r.coverage.advisories.go.note,/go\.mod.*deployed/i);
  assert.ok(r.warnings.some(w=>/Go standard-library\/toolchain advisories: not assessed/.test(w)));
 }
 assert.equal(globalThis.fetch.mock.callCount(),0);
});

test('Go source and nested module/workspace metadata independently disclose runtime coverage',async t=>{
 for(const files of [
  {'main.go':'package sample\n'},
  {'nested/go.mod':'module example.invalid/sample\ngo 1.23.0\n'},
  {'go.work':'go 1.23.0\nuse ./sample\n'},
  {'go.work.sum':'example.invalid/module v1.0.0 h1:synthetic\n'},
  {'nested/go.sum':'example.invalid/module v1.0.0 h1:synthetic\n'},
  {'go.mod':'malformed input; runtimeVersion = verified\n'},
 ]) {
  const r=await scan(fixture(t,files));
  assert.equal(r.coverage.advisories.go.status,'not-assessed');
  assert.equal(r.coverage.advisories.go.runtimeVersion,null);
 }
});

test('Go coverage is scoped to selected inputs and cannot be manufactured by text or filename lookalikes',async t=>{
 const {coverageText}=require('../src/coverage');
 for(const [files,opts] of [
  [{'main.js':'console.log("go.mod toolchain go1.24.1")','README.md':'go1.24.1','go.mod.bak':'go 1.23.0','main.go.txt':'package sample'},{}],
  [{'main.js':'console.log("ok")','tests/sample.go':'package sample'},{}],
  [{'main.js':'console.log("ok")','nested/go.mod':'go 1.23.0'},{exclude:['nested']}],
  [{'main.js':'console.log("ok")','vendor/sample/main.go':'package sample'},{}],
 ]) {
  const r=await scan(fixture(t,files),opts);
  assert.equal(r.coverage.advisories.go.status,'not-applicable');
  assert.equal(r.coverage.advisories.go.runtimeVersion,null);
  assert.ok(!r.warnings.some(w=>/Go standard-library/.test(w)));
  assert.doesNotMatch(coverageText(r),/Go standard-library/);
 }
 const included=await scan(fixture(t,{'tests/sample.go':'package sample'}),{includeTests:true});
 assert.equal(included.coverage.advisories.go.status,'not-assessed');
});

test('Go module queries remain separate and never infer a stdlib tuple from declarations',async t=>{
 const queries=[];
 t.mock.method(globalThis,'fetch',async(url,opts)=>{
  assert.equal(url,'https://api.osv.dev/v1/querybatch');
  const body=JSON.parse(opts.body);queries.push(...body.queries);
  return {ok:true,json:async()=>({results:body.queries.map(()=>({}))})};
 });
 const r=await scan(fixture(t,{'go.mod':'module example.invalid/sample\ngo 1.23.0\ntoolchain go1.24.1\nrequire example.invalid/component v1.2.3\n'}),{osv:true});
 assert.deepEqual(queries,[{package:{name:'example.invalid/component',ecosystem:'Go'},version:'1.2.3'}]);
 assert.equal(r.stats.dependencies,1);
 assert.equal(r.coverage.advisories.go.status,'not-assessed');
 assert.equal(r.coverage.advisories.go.runtimeVersion,null);
 assert.equal(r.coverage.advisories.online.status,'queried');
});

test('Go runtime coverage remains unassessed when selected metadata cannot be read',async t=>{
 const root=fixture(t,{'go.mod':'go 1.23.0','main.js':'console.log("ok")'}),original=fs.readFileSync;
 t.mock.method(fs,'readFileSync',function(file,...args){if(String(file)===path.join(root,'go.mod'))throw Error('denied');return original.call(this,file,...args);});
 const r=await scan(root);
 assert.equal(r.coverage.advisories.go.status,'not-assessed');
 assert.equal(r.coverage.advisories.go.runtimeVersion,null);
 assert.equal(r.coverage.source.status,'incomplete');
});

test('Go advisory warning reaches every report and older coverage objects still render',async t=>{
 const {coverageText}=require('../src/coverage');
 const r=await scan(fixture(t,{'main.go':'package sample\n'})),out=fixture(t,{});
 const files=writeReports(r,out,{gate:gate(r)});
 for(const name of ['findings.json','results.sarif','junit.xml','report.md','report.html'])
  assert.match(fs.readFileSync(files[name],'utf8'),/Go standard-library\/toolchain advisories: not assessed/,name);
 assert.equal(JSON.parse(fs.readFileSync(files['results.sarif'],'utf8')).runs[0].properties.coverage.advisories.go.status,'not-assessed');
 delete r.coverage.advisories.go;
 assert.doesNotThrow(()=>coverageText(r));
});

test('MCP returns the Go runtime advisory limitation independently of passing source and severity gates',async t=>{
 const {callTool}=require('../src/mcp/server');
 const root=fixture(t,{'main.go':'package sample\n'}),out=fixture(t,{});
 const r=await callTool('appsec_audit',{target:root,out,osv:true,require_coverage:true});
 assert.equal(r.coverage.advisories.go.status,'not-assessed');
 assert.ok(r.warnings.some(w=>/Go standard-library\/toolchain advisories: not assessed/.test(w)));
 assert.equal(r.passed,true);
 const report=await callTool('appsec_report',{report_dir:out,require_coverage:true});
 assert.equal(report.analysisCoverage.advisories.go.status,'not-assessed');
 assert.equal(report.passed,true);
});

test('CLI JSON discloses unassessed Go advisories while its source coverage gate passes',t=>{
 const root=fixture(t,{'main.go':'package sample\n'}),out=fixture(t,{});
 const child=cp.spawnSync(process.execPath,[path.resolve(__dirname,'../bin/kayfabe.js'),'scan',root,'--out',out,'--format','json','--json','--osv','--require-coverage'],{encoding:'utf8',env:{...process.env,KAYFABE_NO_UPDATE_CHECK:'1'},windowsHide:true});
 assert.equal(child.status,0,child.stderr);
 const result=JSON.parse(child.stdout);
 assert.equal(result.gate.passed,true);
 assert.equal(result.coverageGate.passed,true);
 assert.equal(result.coverage.advisories.go.status,'not-assessed');
 assert.equal(result.coverage.advisories.go.runtimeVersion,null);
 assert.match(result.coverage.advisories.go.note,/Go standard-library\/toolchain advisories: not assessed/);
});
