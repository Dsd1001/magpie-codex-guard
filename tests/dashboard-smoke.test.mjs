import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {JSDOM} from 'jsdom';

const html=await readFile(new URL('../internal/check/web/index.html',import.meta.url),'utf8');
const js=await readFile(new URL('../internal/check/web/assets/app.js',import.meta.url),'utf8');

function fixture({modelsError='',apiUpstream=false,freshFingerprint=false}={}){
 const calls=[];
 const state={
  state:{
   config:{gateway_url:'http://127.0.0.1:3425',daily_limit:600},
   route:{schedule_enabled:false,auto_apply:false,auto_sync_accounts:true,probe_key_id:'probe'},
   holds:{},
   account_targets:{},
   account_results:[],
   auto_prompt_policy:freshFingerprint
    ?{configured:true,rotate:true,prompt_ids:['model-fingerprint'],fingerprint_mode:'off'}
    :{configured:false,rotate:true,prompt_ids:['milk'],fingerprint_mode:'off'},
   timing_policy:{
    normal_seconds:1800,suspect_seconds:120,quarantine_first_seconds:21600,
    quarantine_repeat_seconds:86400,recovery_seconds:120,unavailable_seconds:1800,
    request_timeout_seconds:180,scan_seconds:60
   },
   custom_prompts:[],
  },
  health:'',
  gateway_configured:false,
  accounts:[
   {id:'aaa',user:'a@example.com'},
   {id:'bbb',user:'<img src=x onerror=alert(1)>@example.com'},
  ],
  keys:[{id:'probe',name:'Detection'}, {id:'prod',name:'Business'}],
  prompts:[{id:'model-fingerprint',kind:'fingerprint',name:'模型指纹检测',automatic:false},{id:'milk',name:'牛奶推理',kind:'objective',automatic:true}],
 };
 if(apiUpstream)state.accounts.push({id:'api-test',user:'Example · API',provider:'example'});
 const dom=new JSDOM(html,{url:'http://127.0.0.1:3344/',runScripts:'outside-only'});
 const w=dom.window;
 w.HTMLElement.prototype.scrollIntoView=()=>{};
 w.confirm=()=>true;
 w.prompt=()=>''; // emergency restore refused without explicit typed phrase
 w.fetch=async (path,options={})=>{
  calls.push({path,options});
  let payload;
  const method=options.method||'GET';
  if(path==='/api/state')payload=state;
  else if(path==='/api/models'){
   if(modelsError)return {ok:false,status:503,text:async()=>modelsError};
   payload=[{id:'codex/gpt-6.1-sol',group:'codex'}];
   if(apiUpstream)payload.push({id:'example/gpt-6.1-sol',group:'example'});
  }
  else if(path==='/api/fingerprint-models')payload=[{id:'gpt-6-astra',name:'gpt-6-astra/6.1-sol'},{id:'gpt-6-sol',name:'gpt-6-sol'}];
  else if(path==='/api/timing'&&method==='POST'){
   const req=JSON.parse(options.body);
   if(req.account){
    const t=state.state.account_targets[req.account+'\x1f'+req.model];
    t.timing_override=req.inherit?null:req.policy;
   }else state.state.timing_policy=req.policy;
   payload={ok:true};
  }
  else if(path==='/api/fingerprint-expected'&&method==='POST'){
   const req=JSON.parse(options.body);
   const target=state.state.account_targets[req.account+'\x1f'+req.model];
   if(target)target.fingerprint_expected=req.expected;
   payload={ok:true};
  }
  else if(path==='/api/account-targets/sync'&&method==='POST'){
   state.state.account_targets['aaa\x1fcodex/gpt-6.1-sol']??={account:'aaa',model:'codex/gpt-6.1-sol',enabled:true,state:'passed'};
   payload={live_count:2,added:0,missing:0,restored:0};
  }
  else if(path==='/api/account-targets/auto-sync'&&method==='POST'){
   state.state.route.auto_sync_accounts=Boolean(JSON.parse(options.body).enabled);
   payload={enabled:state.state.route.auto_sync_accounts};
  }
  else if(path==='/api/routing/adopt-current'&&method==='POST'){
   state.state.route.last_error='';
   payload={mode:'active',keys:[],quarantined:[]};
  }
  else if(path==='/api/accounts/reset-all'&&method==='POST'){
   assert.deepEqual(JSON.parse(options.body),{});
   state.state.route.awaiting_detection=true;
   state.state.holds={};
   for(const target of Object.values(state.state.account_targets)){
    target.state='unverified';
    target.consecutive_fails=0;
    target.consecutive_unavailable=0;
   }
   payload={mode:'observe_only',keys:[],quarantined:[]};
  }
  else if(path==='/api/config'&&method==='POST'){
   state.gateway_configured=true;
   state.state.config.gateway_url=JSON.parse(options.body).gateway_url;
   payload={ok:true};
  }
  else if(path==='/api/account-target'&&method==='POST'){
   const t=JSON.parse(options.body);
   state.state.account_targets[t.account+'\x1f'+t.model]={...t,state:'unverified',consecutive_fails:0,consecutive_passes:0};
   payload={ok:true};
  }else if(path==='/api/auto-prompts'&&method==='POST'){
   const selected=JSON.parse(options.body);
   state.state.auto_prompt_policy={...selected,configured:true};
   payload=state.state.auto_prompt_policy;
  }else if(path==='/api/routing/preview') {
   payload={mode:'observe_only',quarantined:[],keys:[
    {key_id:'probe',before:[],after:[],is_probe:true,off_before:false,off_after:false},
    {key_id:'prod',before:[],after:[],is_probe:false,off_before:false,off_after:true},
   ]};
  }else payload={ok:true};
  return {ok:true,status:200,json:async()=>payload,text:async()=>JSON.stringify(payload)};
 };
 w.eval(js);
 return {dom,w,calls,state};
}
async function waitFor(fn,attempts=60){
 for(let i=0;i<attempts;i++){
  if(fn())return;
  await new Promise(r=>setTimeout(r,10));
 }
 assert.fail('UI was not updated');
}
test('dashboard renders safely and triggers account-scoped APIs',async()=>{
 const {dom,w,calls,state}=fixture();
 try{
  await waitFor(()=>w.document.querySelector('#modelSelect option[value="codex/gpt-6.1-sol"]'));
  assert.equal(w.document.querySelector('#statAccounts').textContent,'0');
  assert.match(w.document.querySelector('#modelHelp').textContent,/已读取 Magpie 的 1 个检测模型/);
  assert.match(w.document.querySelector('#modelHelp').textContent,/独立检测 Gateway Key/);
  assert.equal(w.document.querySelector('#addAccount').disabled,false);
  const selects=w.document.querySelector('#accountSelect');
  assert.equal(selects.options[2].text,'<img src=x onerror=alert(1)>@example.com');
  assert.equal(w.document.querySelector('img'),null,'untrusted account name MUST remain text, not HTML');

  selects.value='aaa';
  w.document.querySelector('#modelSelect').value='codex/gpt-6.1-sol';
  w.document.querySelector('#addAccount').click();
  await waitFor(()=>w.document.querySelector('#statAccounts').textContent==='1');
  assert.equal(Object.values(state.state.account_targets).length,1);
  assert.equal(w.document.querySelector('#accountRows tr td').textContent,'a@example.com');
  assert.ok(calls.some(c=>c.path==='/api/account-target'&&c.options.method==='POST'));
  w.document.querySelector('[data-tab="history"]').click();
  assert.equal(w.document.querySelector('#history').hidden,false);
  assert.equal(w.document.querySelector('#accounts').hidden,true);
  w.document.querySelector('[data-tab="rules"]').click();
  assert.equal(w.document.querySelector('#rules').hidden,false);
  w.document.querySelector('#saveAutoPrompts').click();
  await waitFor(()=>calls.some(c=>c.path==='/api/auto-prompts'));
  await new Promise(resolve=>setTimeout(resolve,65));
 }finally{dom.window.close()}
});
test('route preview reports disabled keys and never serializes raw secrets',async()=>{
 const {dom,w}=fixture();
 try{
  await waitFor(()=>w.document.querySelector('#liveStatus').textContent.includes('观察'));
  w.document.querySelector('[data-tab="settings"]').click();
  w.document.querySelector('#previewRoute').click();
  await waitFor(()=>w.document.querySelector('#routePreview').hidden===false);
  assert.match(w.document.querySelector('#routePreview').textContent,/Business/);
  assert.doesNotMatch(w.document.querySelector('#routePreview').textContent,/SECRET/);
  assert.match(w.document.querySelector('#routePreview').textContent,/暂时停用/);
  await new Promise(resolve=>setTimeout(resolve,65));
 }finally{dom.window.close()}
});

test('API upstream enrollment uses the selected provider model and stable identity',async()=>{
 const {dom,w,calls}=fixture({apiUpstream:true});
 try{
  await waitFor(()=>w.document.querySelector('#modelSelect option[value="example/gpt-6.1-sol"]'));
  assert.equal(w.document.querySelector('#accountSelect option[value="api-test"]').textContent,'Example · API');
  w.document.querySelector('#accountSelect').value='api-test';
  w.document.querySelector('#modelSelect').value='example/gpt-6.1-sol';
  w.document.querySelector('#addAccount').click();
  await waitFor(()=>w.document.querySelector('#accountRows').textContent.includes('Example · API'));
  const request=calls.find(c=>c.path==='/api/account-target'&&c.options.method==='POST');
  assert.deepEqual(JSON.parse(request.options.body),{account:'api-test',model:'example/gpt-6.1-sol',enabled:true});
  assert.match(w.document.querySelector('#accountRows').textContent,/example\/gpt-6\.1-sol/);
 }finally{dom.window.close()}
});

test('model loading errors are visible, not silently replaced with a gateway placeholder',async()=>{
 const {dom,w,calls}=fixture({modelsError:'本机 Magpie 模型目录查询失败'});
 try{
  const help=w.document.querySelector('#modelHelp');
  await waitFor(()=>help.textContent.includes('本机 Magpie 模型目录查询失败'));
  assert.match(help.textContent,/模型加载失败/);
  assert.equal(help.classList.contains('error'),true);
  assert.equal(w.document.querySelector('#addAccount').disabled,true);
  assert.equal(w.document.querySelector('#modelSelect').options.length,1);
  assert.doesNotMatch(w.document.querySelector('#modelSelect').textContent,/先保存网关/);
  w.document.querySelector('#refresh').click();
  await waitFor(()=>w.document.querySelector('#notice').textContent.includes('模型加载失败'));
  assert.ok(calls.filter(c=>c.path==='/api/models').length>=2,'refresh must retry the model catalog');
 }finally{dom.window.close()}
});

test('saving the connection reports catalog failure instead of a false success',async()=>{
 const {dom,w,calls}=fixture({modelsError:'Magpie 模型列表 HTTP 502'});
 try{
  await waitFor(()=>w.document.querySelector('#modelHelp').textContent.includes('HTTP 502'));
  w.document.querySelector('[data-tab="settings"]').click();
  assert.equal(w.document.querySelector('#gatewayKey'),null);
  assert.equal(w.document.querySelector('#gatewayURL').value,'http://127.0.0.1:3425');
  w.document.querySelector('#saveConfig').click();
  await waitFor(()=>w.document.querySelector('#notice').textContent.includes('已保存，但模型加载失败'));
  assert.equal(w.document.querySelector('#notice').classList.contains('error'),true);
  assert.equal(w.document.querySelector('#gatewayKey'),null);
  assert.deepEqual(JSON.parse(calls.findLast(c=>c.path==='/api/config').options.body),{gateway_url:'http://127.0.0.1:3425',daily_limit:600});
  assert.ok(calls.some(c=>c.path==='/api/config'&&c.options.method==='POST'));
  assert.doesNotMatch(w.document.querySelector('#notice').textContent,/操作已完成/);
 }finally{dom.window.close()}
});

test('new install defaults to fingerprint while routing and scheduling stay disabled',async()=>{
 const {dom,w,state}=fixture({freshFingerprint:true});
 try{
  await waitFor(()=>w.document.querySelector('#promptOptions input[value="model-fingerprint"]'));
  assert.equal(w.document.querySelector('#promptOptions input[value="model-fingerprint"]').checked,true);
  assert.equal(w.document.querySelector('#promptOptions input[value="milk"]').checked,false);
  assert.equal(state.state.route.schedule_enabled,false);
  assert.equal(state.state.route.auto_apply,false);
 }finally{dom.window.close()}
});

test('fingerprint is a normal checkbox beside ordinary questions, without legacy controls',async()=>{
 const {dom,w,calls,state}=fixture();
 try{
  await waitFor(()=>w.document.querySelector('#fingerprintExpected option[value="gpt-6-astra"]'));
  assert.equal(w.document.querySelector('#fingerprintAutomatic'),null);
  assert.equal(w.document.querySelector('#fingerprintMode'),null);
  const options=[...w.document.querySelectorAll('#promptOptions input')];
  assert.deepEqual(options.map(x=>x.value),['model-fingerprint','milk']);
  assert.equal(options[0].checked,false);
  assert.equal(options[1].checked,true);
  options[0].checked=true;
  w.document.querySelector('#saveAutoPrompts').click();
  await waitFor(()=>state.state.auto_prompt_policy.prompt_ids.includes('model-fingerprint'));
  const req=JSON.parse(calls.findLast(c=>c.path==='/api/auto-prompts').options.body);
  assert.deepEqual(req,{prompt_ids:['model-fingerprint','milk'],rotate:true});
  assert.match(w.document.querySelector('#rules .hint').textContent,/3 次/);
  await waitFor(()=>w.document.querySelector('#notice').textContent==='操作已完成');
  w.document.querySelector('#promptOptions input[value="model-fingerprint"]').checked=false;
  w.document.querySelector('#saveAutoPrompts').click();
  await waitFor(()=>state.state.auto_prompt_policy.prompt_ids.length===1);
  await new Promise(resolve=>setTimeout(resolve,85));
 }finally{dom.window.close()}
});

test('manual fingerprint selects account, saves bank reference, then runs independent detection',async()=>{
 const {dom,w,calls,state}=fixture();
 try{
  await waitFor(()=>w.document.querySelector('#modelSelect option[value="codex/gpt-6.1-sol"]'));
  await waitFor(()=>w.document.querySelector('#fingerprintExpected option[value="gpt-6-astra"]'));
  w.document.querySelector('#accountSelect').value='aaa';
  w.document.querySelector('#modelSelect').value='codex/gpt-6.1-sol';
  w.document.querySelector('#addAccount').click();
  await waitFor(()=>w.document.querySelector('#manualTarget').value.includes('aaa'));
  w.document.querySelector('[data-tab="rules"]').click();
  const prompt=w.document.querySelector('#manualPrompt');
  prompt.value='model-fingerprint';
  prompt.dispatchEvent(new w.Event('change'));
  assert.equal(w.document.querySelector('#fingerprintExpectation').hidden,false);
  const expected=w.document.querySelector('#fingerprintExpected');
  expected.value='gpt-6-astra';
  w.document.querySelector('#saveFingerprintExpected').click();
  await waitFor(()=>calls.some(c=>c.path==='/api/fingerprint-expected'));
  assert.equal(Object.values(state.state.account_targets)[0].fingerprint_expected,'gpt-6-astra');
  await waitFor(()=>w.document.querySelector('#notice').textContent.includes('操作已完成'));
  w.document.querySelector('#runManualTest').click();
  await waitFor(()=>calls.some(c=>c.path==='/api/account-test'));
  const body=JSON.parse(calls.findLast(c=>c.path==='/api/account-test').options.body);
  assert.deepEqual(body,{account:'aaa',model:'codex/gpt-6.1-sol',prompt:'model-fingerprint'});
  await waitFor(()=>w.document.querySelector('#notice').textContent.includes('不改变隔离状态'));
  assert.equal(state.state.route.auto_apply,false);
  // Never inject external reference labels as markup in the history UI.
  state.state.account_results.push({
   account:'aaa',model:'codex/gpt-6.1-sol',prompt:'model-fingerprint',
   prompt_name:'手动模型指纹检测',verdict:'mismatch',
   time:new Date().toISOString(),fingerprint:{
    verdict:'mismatch',version:'local-test',used_outputs:3,
    candidates:[{model:'test',name:'<img src=x onerror=alert(1)>',probability:.93}]
   }
  });
  w.document.querySelector('#refresh').click();
  await waitFor(()=>w.document.querySelector('#historyRows summary')?.textContent.includes('指纹不一致'));
  assert.equal(w.document.querySelector('#historyRows img'),null);
  await new Promise(resolve=>setTimeout(resolve,65));
 }finally{dom.window.close()}
});

test('account turned off in Magpie is shown as paused and stays testable by hand',async()=>{
 const {dom,w,state}=fixture();
 try{
  await waitFor(()=>w.document.querySelector('#modelSelect option[value="codex/gpt-6.1-sol"]'));
  const target=(account,extra)=>({account,model:'codex/gpt-6.1-sol',enabled:true,state:'passed',turned_off:true,...extra});
  state.state.account_targets={a:target('aaa'),b:target('bbb',{state:'quarantined'})};
  state.state.holds={bbb:{account:'bbb'}};
  state.account_use_error='无法从 Magpie 读取账号启用状态（HTTP 404）';
  w.document.querySelector('#refresh').click();
  await waitFor(()=>w.document.querySelector('#accountRows').textContent.includes('已停用'));
  const row=user=>[...w.document.querySelectorAll('#accountRows tr')].find(tr=>tr.textContent.includes(user));
  assert.equal(row('a@example.com').querySelector('.pill').textContent,'已停用');
  assert.match(row('a@example.com').textContent,/启用后检测/);
  assert.equal(row('a@example.com').querySelector('button').disabled,false);
  assert.equal(row('onerror').querySelector('.pill').textContent,'已隔离');
  assert.match(row('onerror').textContent,/复测，通过才恢复/);
  assert.equal(w.document.querySelector('#statHealthy').textContent,'0');
  assert.match(w.document.querySelector('#modelHelp').textContent,/HTTP 404.*仍会检测/);
 }finally{dom.window.close()}
});

test('deleted monitored login is archived, never probeable, and excluded from live count',async()=>{
 const {dom,w,state}=fixture();
 try{
  await waitFor(()=>w.document.querySelector('#modelSelect option[value="codex/gpt-6.1-sol"]'));
  state.state.account_targets={
   'aaa\x1fcodex/gpt-6.1-sol':{account:'aaa',model:'codex/gpt-6.1-sol',enabled:true,state:'passed'},
   'deleted-hex-id\x1fcodex/gpt-6.1-sol':{account:'deleted-hex-id',model:'codex/gpt-6.1-sol',enabled:true,missing:true,state:'quarantined_high'},
  };
  state.state.holds={'deleted-hex-id':{risk:'high'}};
  w.document.querySelector('#refresh').click();
  await waitFor(()=>w.document.querySelector('#accountRows').textContent.includes('账号已删除'));
  assert.equal(w.document.querySelector('#statAccounts').textContent,'1');
  assert.equal(w.document.querySelector('#statIsolated').textContent,'1');
  const archived=[...w.document.querySelectorAll('#accountRows tr')].find(tr=>tr.textContent.includes('账号已删除'));
  assert.ok(archived);
  assert.match(archived.textContent,/隔离留档/);
  assert.ok([...archived.querySelectorAll('button')].every(b=>b.disabled));
  assert.equal(w.document.querySelector('#accountRows img'),null);
 }finally{dom.window.close()}
});

test('automatic discovery and independent routing sync need no approval fields or raw credentials',async()=>{
 const {dom,w,calls}=fixture();
 try{
  await waitFor(()=>w.document.querySelector('#modelSelect option[value="codex/gpt-6.1-sol"]'));
  for(const id of ['gatewayKey','expectedCount','routeConfirm','approveLiveScopes','autoSyncAccountRoster','saveAutoSyncAccountRoster','restoreRoute'])assert.equal(w.document.getElementById(id),null);
  w.document.querySelector('#syncAccountRoster').click();
  await waitFor(()=>w.document.querySelector('#notice').textContent.includes('账号已同步'));
  w.document.querySelector('[data-tab="settings"]').click();
  w.document.querySelector('#enableSchedule').checked=true;
  w.document.querySelector('#enableRouting').checked=true;
  w.document.querySelector('#saveRoute').click();
  await waitFor(()=>calls.some(c=>c.path==='/api/routing/config'));
  const body=JSON.parse(calls.findLast(c=>c.path==='/api/routing/config').options.body);
  assert.deepEqual(body,{probe_key_id:'probe',auto_apply:true,schedule_enabled:true});
  assert.doesNotMatch(JSON.stringify(body),/Bearer |secret|gateway_key|confirm|expected_count/i);
  await waitFor(()=>w.document.querySelector('#notice').textContent==='操作已完成');
  w.document.querySelector('#syncRoute').click();
  await waitFor(()=>calls.some(c=>c.path==='/api/routing/apply'));
  assert.deepEqual(JSON.parse(calls.findLast(c=>c.path==='/api/routing/apply').options.body),{});
  await new Promise(resolve=>setTimeout(resolve,80));
 }finally{dom.window.close()}
});

test('fingerprint-only selection works without any special mode',async()=>{
 const {dom,w,calls,state}=fixture();
 try {
  await waitFor(()=>w.document.querySelector('#promptOptions input[value="model-fingerprint"]'));
  w.document.querySelector('[data-tab="rules"]').click();
  const fp=w.document.querySelector('#promptOptions input[value="model-fingerprint"]');
  const milk=w.document.querySelector('#promptOptions input[value="milk"]');
  fp.checked=true;
  milk.checked=false;
  w.document.querySelector('#rotatePrompts').checked=false;
  w.document.querySelector('#saveAutoPrompts').click();
  await waitFor(()=>state.state.auto_prompt_policy.prompt_ids.length===1);
  const body=JSON.parse(calls.findLast(c=>c.path==='/api/auto-prompts').options.body);
  assert.deepEqual(body,{prompt_ids:['model-fingerprint'],rotate:false});
  assert.equal(w.document.querySelector('#fingerprintAutomatic'),null);
  await new Promise(resolve=>setTimeout(resolve,85));
 }finally{dom.window.close()}
});

test('time policy edits persist global defaults and per-target overrides without automatic rescheduling',async()=>{
 const {dom,w,calls,state}=fixture();
 try {
  await waitFor(()=>w.document.querySelector('#modelSelect option[value="codex/gpt-6.1-sol"]'));
  w.document.querySelector('[data-tab="settings"]').click();
  assert.equal(w.document.querySelector('#timingNormal').value,'30');
  assert.equal(w.document.querySelector('#timingNormalUnit').value,'60');
  w.document.querySelector('#timingNormal').value='45';
  w.document.querySelector('#saveTiming').click();
  await waitFor(()=>state.state.timing_policy.normal_seconds===2700);
  assert.equal(JSON.parse(calls.findLast(c=>c.path==='/api/timing').options.body).reschedule,false);
  await waitFor(()=>w.document.querySelector('#notice').textContent==='操作已完成');
  // Separate add-account behavior is covered above; inject an enrolled target
  // here so this test isolates timing-policy form behavior from async model loading.
  state.state.account_targets['aaa\x1fcodex/gpt-6.1-sol']={
   account:'aaa',model:'codex/gpt-6.1-sol',enabled:true,state:'passed'
  };
  w.document.querySelector('#refresh').click();
  await waitFor(()=>w.document.querySelector('#timingScope').options.length>1);
  w.document.querySelector('#timingScope').value='aaa\x1fcodex/gpt-6.1-sol';
  w.document.querySelector('#timingScope').dispatchEvent(new w.Event('change'));
  assert.equal(w.document.querySelector('#timingInherit').checked,true);
  assert.equal(w.document.querySelector('#timingNormal').disabled,true);
  w.document.querySelector('#timingInherit').checked=false;
  w.document.querySelector('#timingInherit').dispatchEvent(new w.Event('change'));
  assert.equal(w.document.querySelector('#timingNormal').disabled,false);
  assert.equal(w.document.querySelector('#timingScan').disabled,true);
  w.document.querySelector('#timingNormal').value='10';
  w.document.querySelector('#saveTiming').click();
  await waitFor(()=>Object.values(state.state.account_targets)[0].timing_override?.normal_seconds===600);
  assert.equal(state.state.timing_policy.normal_seconds,2700);
  const body=JSON.parse(calls.findLast(c=>c.path==='/api/timing').options.body);
  assert.equal(body.account,'aaa');
  assert.equal(body.policy.normal_seconds,600);
  assert.equal(body.inherit,false);
  assert.equal(body.reschedule,false);
  assert.equal(state.state.route.auto_apply,false);
  await new Promise(resolve=>setTimeout(resolve,85));
 }finally{dom.window.close()}
});

test('reset uses one confirmation and preserves controller settings while clearing detection states',async()=>{
 const {dom,w,calls,state}=fixture();
 try{
  await waitFor(()=>w.document.querySelector('#resetAllAccountStates'));
  state.state.route.auto_apply=true;
  state.state.route.schedule_enabled=true;
  state.state.holds.aaa={account:'aaa',model:'codex/gpt-6.1-sol'};
  state.state.account_targets['aaa\x1fcodex/gpt-6.1-sol']={
   account:'aaa',model:'codex/gpt-6.1-sol',enabled:true,
   state:'quarantined',consecutive_fails:3,consecutive_unavailable:2
  };
  w.confirm=()=> false;
  w.document.querySelector('#resetAllAccountStates').click();
  assert.equal(calls.filter(c=>c.path==='/api/accounts/reset-all').length,0);
  w.confirm=()=> true;
  w.prompt=()=> {throw Error('reset must not request an approval phrase')};
  w.document.querySelector('#resetAllAccountStates').click();
  await waitFor(()=>calls.some(c=>c.path==='/api/accounts/reset-all'));
  await waitFor(()=>w.document.querySelector('#statIsolated').textContent==='0');
  assert.equal(state.state.route.auto_apply,true);
  assert.equal(state.state.route.schedule_enabled,true);
  assert.equal(state.state.account_targets['aaa\x1fcodex/gpt-6.1-sol'].state,'unverified');
  assert.match(w.document.querySelector('#notice').textContent,/检测及隔离状态已重置/);
 }finally{dom.window.close()}
});
