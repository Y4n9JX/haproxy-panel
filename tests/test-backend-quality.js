'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {parseStatCsv, serverQuality, qualityWindow} = require('../agent/haproxy-agent');
const [up, idle, unchecked] = parseStatCsv(
  '# pxname,svname,status,stot,ctime,ctime_max,qtime,check_status,check_duration,wretr,econ,chkfail,chkdown,downtime\n' +
  'a,s,UP,15,6,20,0,L4OK,0,81,120,4,1,90\n' +
  'b,s,UP,0,0,0,0,L4OK,2,,0,0,0,0\n' +
  'c,s,no check,55,21,41,3,,0,1,2,0,0,0\n');
assert.deepEqual(serverQuality(up),{ctime:6,ctime_max:20,qtime:0,check_duration:0,
  wretr:81,econ:120,chkfail:4,chkdown:1,downtime:90});
assert.equal(serverQuality(idle).ctime,null);
assert.equal(serverQuality(idle).check_duration,2);
assert.equal(serverQuality(idle).wretr,null);
assert.equal(serverQuality(unchecked).check_duration,null);
assert.equal(serverQuality(unchecked).chkdown,null);
assert.equal(serverQuality(unchecked).ctime,21);
assert.equal(serverQuality({...up,ctime:'-1'}).ctime,null);
assert.equal(serverQuality({}).econ,null);

const record=qualityWindow();
function sample(t, n, pid='7', addr='a') {
  const backends=['a','b'].map((name,i)=>({name,servers:[{name:'s',addr,
    quality:serverQuality({...up,econ:n*(i+1),wretr:n*3})}]}));
  record({ts:new Date(t*1000).toISOString(),haproxy_pid:pid,backends});
  return backends.map(b=>b.servers[0].quality);
}
assert.equal(sample(0,100)[0].recent_errors,undefined);
for(let i=1;i<=20;i++)sample(i*15,100+i);
const [a,b]=sample(315,121);
assert.equal(a.window_seconds,300);
assert.equal(a.recent_errors,20);
assert.equal(a.recent_retries,60);
assert.equal(b.recent_errors,40);
assert.equal(sample(330,1)[0].recent_errors,undefined);
assert.equal(sample(345,1)[0].recent_errors,0);
assert.equal(sample(360,99,'8')[0].recent_errors,undefined);
assert.equal(sample(375,100,'8','b')[0].recent_errors,undefined);
assert.equal(sample(450,101,'8','b')[0].recent_errors,undefined);
assert.equal(sample(445,102,'8','b')[0].recent_errors,undefined);

const config = `frontend tls
  acl match req.ssl_sni -i www.example.com api.example.com
  use_backend web if match
  default_backend fallback
frontend other
  acl unrelated req.ssl_sni -i wrong.example.com
  use_backend web if unrelated
backend web
  server s origin.example.net:1234 check inter 5s
  server second second.example.net:1234
  server ipv4 192.0.2.1:1234
  server ipv6 [2001:db8::1]:1234
  # server old disabled.example.net:1234
backend fallback
  server s fallback.example.net:443
backend hidden
  server s hidden.example.net:443`;
const snapshot = {frontend_name:'tls',backend_names:['web','fallback'],backends:[
  {name:'web',servers:['s','second','ipv4','ipv6','old'].map(name=>({name}))},
  {name:'fallback',servers:[{name:'s'}]},
  {name:'hidden',servers:[{name:'s'}]},
]};
const {qualityDomains}=require('../src/rules');
const domains=qualityDomains(config,snapshot);
assert.deepEqual(domains,[
  {backend:'web',sni:['www.example.com','api.example.com'],fallback:false,origins:[['s','origin.example.net'],['second','second.example.net']]},
  {backend:'fallback',sni:[],fallback:true,origins:[['s','fallback.example.net']]},
]);
assert.deepEqual(qualityDomains('',snapshot),[]);

process.env.DATA_DIR=fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'hp-quality-'));
const {db,now}=require('../src/db');
const probe=require('../src/probe');
try {
  db.prepare("INSERT INTO groups(id,name,created_at,updated_at) VALUES('g','g',?,?)").run(now(),now());
  db.prepare("INSERT INTO servers(id,name,group_id,host,username,created_at,updated_at) VALUES('s','dual','g','local','',?,?)").run(now(),now());
  probe.saveStats('s',{srv_total:1,backends:[{name:'a',servers:[{name:'s',status:'UP',quality:a}]}]});
  assert.deepEqual(probe.getStats('s',1).current.backends[0].servers[0].quality,a);
  db.prepare("UPDATE servers SET last_config=?,last_config_at=?,stats_json=? WHERE id='s'").run(config,now(),JSON.stringify(snapshot));
  const result=probe.getStats('s',1);
  assert.deepEqual(result.domains,domains);
  assert.ok(result.domains_at);
  assert.doesNotMatch(JSON.stringify(result),/check inter|hidden\.example|wrong\.example/);
} finally {
  db.close();
  fs.rmSync(process.env.DATA_DIR,{recursive:true,force:true});
}
console.log('PASS native server stats, per-backend 5 min deltas, partial data, resets and panel roundtrip');

const script=fs.readFileSync(require.resolve('../public/app.js'),'utf8');
const ui={};
require('node:vm').runInNewContext(script.match(/^const esc = .*$/m)[0]+'\n'+script.slice(script.indexOf('function fmtBytes('),script.indexOf('function healthTag(')),ui);
require('node:vm').runInNewContext(script.slice(script.indexOf('function uncheckedCount('),script.indexOf('function refreshQuality(')),ui);
const cur={backend_names:['web'], backends:[
  {name:'web',servers:[{name:'s',status:'no check',quality:{...a,window_seconds:285,check_duration:null}}]},
  {name:'unrelated',servers:[{name:'other',status:'UP'}]},
]};
const html=ui.qualityRows(cur);
assert.match(html,/未启用检查/);
assert.match(html,/<td>6 ms<\/td><td>—<\/td>/);
assert.match(html,/4 分 45 秒/);
assert.doesNotMatch(html,/unrelated|undefined|NaN/);
assert.match(ui.checkedTag(2,2,ui.uncheckedCount(cur)),/已通过 1 · 未检查 1/);
const server=cur.backends[0].servers[0];
server.quality={ctime:0,ctime_max:0,econ:1781};
server.bout=0;
assert.doesNotMatch(ui.qualityRows(cur),/0 ms/);
server.bout=42;
assert.match(ui.qualityRows(cur),/<td>0 ms<\/td>/);
delete server.quality;
assert.doesNotMatch(ui.qualityRows(cur),/0 ms|undefined|NaN/);
console.log('PASS quality view scopes 443 servers and distinguishes missing checks and legacy agents');

const annotated=ui.qualityRows(snapshot,domains);
assert.match(annotated,/SNI www\.example\.com、api\.example\.com/);
assert.match(annotated,/回源 origin\.example\.net/);
assert.match(annotated,/默认回源/);
assert.equal((annotated.match(/class="q-origin"/g)||[]).length,3);
assert.doesNotMatch(ui.qualityRows(snapshot),/class="q-origin"/);
console.log('PASS scoped SNI, named backend origins, fallback, IP literals and missing config');
