// Verification client only; not required by Reach or any MCP host.
const fs=require('fs'),assert=require('node:assert/strict');
const [base,tokenFile,reportFile]=process.argv.slice(2);assert(base&&tokenFile&&reportFile);
const token=fs.readFileSync(tokenFile,'utf8').trim();let id=0;
async function rpc(method,params){const r=await fetch(base+'/mcp',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json',Accept:'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'},body:JSON.stringify({jsonrpc:'2.0',id:++id,method,params})});assert.equal(r.status,200);const body=await r.json();assert(!body.error);return{body:body.result,headers:r.headers};}
(async()=>{
 const response=await fetch(base+'/health');assert.equal(response.status,401);
 const init=await rpc('initialize',{protocolVersion:'2025-11-25',capabilities:{},clientInfo:{name:'reach-release-verifier',version:'1'}});assert.equal(init.body.serverInfo.name,'reach');assert(!init.headers.get('Mcp-Session-Id'));
 const tools=(await rpc('tools/list',{})).body.tools.map(t=>t.name);
 assert(tools.includes('Exec')&&tools.includes('Wait'),'Expected Code Mode tools Exec/Wait, got '+tools.join(','));
 const probeFile=process.env.REACH_PROBE_FILE||'Cargo.toml';
 const code=`const info=await tools.info();const rd=await tools.read({path:${JSON.stringify(probeFile)}});const sh=await tools.shell({command:'Write-Output "Reach live verification"'});text(JSON.stringify({principal:info.principal,version:info.version,default_cwd:info.default_cwd,read_ok:typeof rd.text==='string'&&typeof rd.sha256==='string',shell_ok:sh.status==='exited'&&sh.exit_code===0}));`;
 const call=(await rpc('tools/call',{name:'Exec',arguments:{code}})).body;assert(!call.isError,JSON.stringify(call));
 const txt=call.content[0].text;const jsonLine=txt.split('\n').reverse().find(l=>l.trim().startsWith('{'));const parsed=JSON.parse(jsonLine);
 const expectedPrincipal=process.env.REACH_EXPECTED_PRINCIPAL;if(expectedPrincipal)assert.equal(parsed.principal,expectedPrincipal);
 assert(parsed.read_ok&&parsed.shell_ok,txt);
 const report={ok:true,...parsed,tools,authenticated:true,stateless:true,base};fs.writeFileSync(reportFile,JSON.stringify(report,null,2));console.log(JSON.stringify(report));
})().catch(e=>{console.error(e.message);process.exitCode=1;});
