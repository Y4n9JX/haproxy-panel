'use strict';
const assert=require('node:assert/strict');
const {traffic443}=require('../agent/haproxy-agent');
const row=(name,n)=>({name,bin:n,bout:2*n,scur:1,stot:3});
const frontends=[row('tls',100),row('other443',500),row('v6',4)];
const backends=[row('a',50),row('b',30),row('default',20),row('monitor',900),row('shared',400)];
const config=`frontend tls
 bind *:443
 bind [::]:443
 use_backend a if foo
 use_backend a if bar
 # use_backend monitor if disabled
 default_backend default
frontend v6
 bind [::1]:443
 use_backend b if hello
frontend other443
 bind :8443
 default_backend monitor
 use_backend shared if test`;
const d=traffic443(frontends,backends,config);
assert.deepEqual([d.in_bytes,d.out_bytes,d.backend_in_bytes,d.backend_out_bytes],[104,208,100,200]);
assert.deepEqual(d.backend_names,['a','b','default']);
assert.equal(d.backend_status,'exact');
const shared=traffic443(frontends,backends,config.replace('bind *:443','bind *:443\n use_backend shared if yes'));
assert.equal(shared.backend_status,'partial');
assert.equal(shared.backend_in_bytes,100);
const mix=traffic443(frontends,backends,config.replace('bind *:443','bind *:80'));
assert.equal(mix.in_bytes,4);
assert.equal(mix.backend_in_bytes,30);
const none=traffic443(frontends,backends,'frontend other443\n bind :80\n default_backend monitor');
assert.equal(none.entrance_status,'unknown');
assert.equal(none.backend_in_bytes,0);
console.log('PASS 443 binds, SNI, fallback, deduplication, shared and unrelated counters');

const fs=require('node:fs');
process.env.DATA_DIR=fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'sni-'));
const {db,now}=require('../src/db');
const probe=require('../src/probe');
try {
  db.prepare("INSERT INTO groups(id,name,created_at,updated_at) VALUES('g','g',?,?)").run(now(),now());
  db.prepare("INSERT INTO servers(id,name,group_id,host,username,created_at,updated_at) VALUES('s','dual','g','local','',?,?)").run(now(),now());
  probe.saveStats('s',{in_bytes:40,backend_in_bytes:700,srv_total:1});
  probe.saveStats('s',{in_bytes:50,backend_in_bytes:900,srv_total:1});
  probe.saveStats('s',d);
  probe.saveStats('s',{...d,in_bytes:120,backend_in_bytes:110});
  const t=db.prepare('select * from daily_stats').get();
  assert.deepEqual([t.in_bytes,t.be_in_bytes,t.samples,t.scope443],[16,10,2,2]);
  assert.equal(db.prepare('select * from daily_pre443').get().be_in_bytes,200);
  const sample=(rx4,rx6,tx,a,b)=>({...d,backends:[row('a',a),row('b',b),row('monitor',9000)],destinations:{
    status:'ok',pid:'123',rows:[
      {ip:'192.0.2.1',in_bytes:rx4,out_bytes:tx},{ip:'2001:db8::1',in_bytes:rx6,out_bytes:tx}]}});
  probe.saveStats('s',sample(10,20,100,11,17));
  probe.saveStats('s',sample(14,29,9000,18,30));
  probe.saveStats('s',sample(14,29,9000,18,30));
  const report=probe.getStats('s',10).flow_today;
  assert.deepEqual(report.daily.map(d=>[d.v4,d.v6]),[[4,9]]);
  assert.deepEqual(report.backends.map(b=>[b.name,b.bytes]),[['b',39],['a',21]]);
  assert.deepEqual(report.daily.map(d=>[d.v4_down,d.v6_down]),[[8900,8900]]);
  assert.deepEqual(report.backends.map(b=>[b.upload,b.download,b.unsplit]),[[13,26,0],[7,14,0]]);
  assert.deepEqual(report.totals.map(t=>[t.upload,t.download,t.bytes]),[[20,40,60]]);
  db.prepare("UPDATE backend443 SET upload=NULL,download=NULL WHERE name='a'").run();
  probe.saveStats('s',sample(18,31,9050,21,30));
  const mixed=probe.getStats('s',10).flow_today;
  assert.deepEqual(mixed.totals.map(t=>[t.upload,t.download,t.unsplit,t.bytes]),[[16,32,21,69]]);
  console.log('PASS directional traffic and unsplit backend history');
  console.log('PASS legacy archive and isolated daily counters');
} finally { db.close();fs.rmSync(process.env.DATA_DIR,{recursive:true,force:true}); }
