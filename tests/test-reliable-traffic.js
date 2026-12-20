'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {trafficQueue}=require('../agent/haproxy-agent');
const ip=require('../src/ip-traffic');
const root=process.env.DATA_DIR=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'hp-queue-'));
const {db,now}=require('../src/db');
const probe=require('../src/probe');
const start=Date.parse('2026-01-01T15:59:30Z');
const stamp=i=>new Date(start+i*15000).toISOString();
function stats(n,pid='1',back=n) {
  return {ok:true,frontend_name:'tls',entrance_status:'exact',backend_status:'exact',backend_names:['echo'],
    in_bytes:n,out_bytes:2*n,backend_in_bytes:back,backend_out_bytes:2*n,
    destinations:{status:'ok',pid,rows:[{ip:'::1',in_bytes:n,out_bytes:2*n}]},
    backends:[{name:'echo',bin:back,bout:2*n,servers:[{status:'UP'}]}]};
}
async function test() {
  const cfg=ip.instrument('frontend tls\n bind :443\nfrontend other\n bind :8000');
  assert.equal(cfg.split('option contstats').length,2);
  assert.equal(ip.continuous(cfg),cfg);
  for (const id of ['a','b']) {
    db.prepare('INSERT INTO groups(id,name,created_at,updated_at) VALUES(?,?,?,?)').run(id,id,now(),now());
    db.prepare("INSERT INTO servers(id,name,group_id,host,username,created_at,updated_at) VALUES(?,?,?,?,'',?,?)").run(id,id,id,id,now(),now());
  }
  let queue=trafficQueue(root,'node-a');
  const events=[10,17,38,52,79].map(n=>queue.append(stats(n),'interval'));
  assert.equal(events[2].delta.in_bytes,21);
  const save=event=>{
    const i=events.findIndex(x=>x.seq===event.seq);
    return probe.saveStats('a',event.stats,{...event,ts:stamp(i)});
  };
  await assert.rejects(queue.drain(async event=>{save(event);throw Error('lost ack');}));
  queue=trafficQueue(root,'node-a');
  await queue.drain(async event=>{save(event);return {ack:event.seq};});
  await queue.drain(async()=>assert.fail('already confirmed'));
  const report=(group='')=>ip.report(db,2,'',stamp(20),group);
  assert.equal(db.prepare('SELECT count(*) n FROM server_stats').get().n,5);
  assert.deepEqual(report().daily.map(d=>d.v6),[62,7]);
  assert.equal(report().checks[0].audit.status,'ok');
  const send=(id,n,i,pid='1',back=n)=>probe.saveStats(id,stats(n,pid,back),{seq:events[4].seq+i+1,ts:stamp(i)});
  send('b',1,0);
  send('b',12,1);
  assert.deepEqual(report().backends.map(x=>[x.group_name,x.bytes]),[['a',207],['b',33]]);
  assert.equal(report('b').daily[0].v6,11);
  send('a',3000000,5,'1',79);
  assert.equal(report('a').checks[0].audit.status,'warn');
  send('a',4000000,6,'2');
  assert.equal(report('a').checks[0].audit.status,'waiting');
  assert.equal(report('a').daily[0].v6,6999983);
  assert.equal(report('a').backends[0].bytes,18000049);
  db.prepare("UPDATE servers SET group_id='b' WHERE id='a'").run();
  send('a',4000001,7,'2');
  assert.equal(report('b').backends[0].bytes,36);
  assert.deepEqual(report('b').daily.map(d=>[d.v6,d.v6_down]),[[1,2],[11,22]]);
  assert.deepEqual(report('b').backends.map(b=>[b.upload,b.download]),[[12,24]]);
  assert.equal(report('a').backends[0].bytes,18000049);
  console.log('PASS restart, lost ack, HK midnight, group move, audit, reload');
}
test().finally(()=>{db.close();fs.rmSync(root,{recursive:true,force:true});});
