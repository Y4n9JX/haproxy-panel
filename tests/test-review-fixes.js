'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {once}=require('node:events');
const root=process.env.DATA_DIR=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'hp-review-'));
process.env.API_TOKEN=require('node:crypto').randomUUID();
process.env.PORT='0';
process.env.HOST='127.0.0.1';
const {server}=require('../src/server');
const {db,now}=require('../src/db');
const probe=require('../src/probe');
const sync=require('../src/sync');
const ssh=require('../src/ssh');
const {trafficQueue,handleTask}=require('../agent/haproxy-agent');

async function test(){
  await once(server,'listening');
  const url='http://127.0.0.1:'+server.address().port;
  const headers={Authorization:'Bearer '+process.env.API_TOKEN,'Content-Type':'application/json'};
  async function api(method,route,body){
    const res=await fetch(url+'/api/'+route,{headers,method,body:JSON.stringify(body)});
    const json=await res.json();
    assert(res.ok,JSON.stringify(json));
    return json;
  }
  const ctl=new AbortController();
  const stream=await fetch(url+'/api/events/stream',{headers,signal:ctl.signal});
  const reader=stream.body.getReader();
  let buffer='';
  async function event(name){
    while(!buffer.includes(name)){
      const {done,value}=await reader.read();
      assert(!done);
      buffer+=Buffer.from(value).toString();
    }
    buffer='';
  }
  const timer=setTimeout(()=>ctl.abort(),8000);
  await event('event: hello');
  const group=await api('POST','groups',{name:'HK',template:'global'});
  await event('event: change');
  const node=await api('POST','servers',{group_id:group.id,name:'pve',management_mode:'probe',sync_enabled:false});
  const id=node.id;
  assert.equal(node.sync_enabled,false);
  assert.equal((await sync.syncGroup(group.id)).total,0);
  assert.equal((await sync.syncAll()).total,0);
  assert((await sync.syncServer(id)).skipped);
  assert.throws(()=>probe.createTask(id,'apply_config'),/关闭/);
  assert.equal(probe.pendingTask(id),null);
  await api('PUT','servers/'+id,{sync_enabled:true});
  const key=probe.ensureProbeKey(id);
  const sample=n=>({seq:n,ts:new Date(Date.now()-200000+15000*n).toISOString(),stats:{
    ok:true,entrance_status:'exact',backend_status:'exact',frontend_name:'443',backend_names:['echo'],
    in_bytes:n*3,out_bytes:n*7,backend_in_bytes:n*3,backend_out_bytes:n*7,
    destinations:{status:'ok',pid:'1',rows:[
      {ip:'192.0.2.1',in_bytes:n,out_bytes:3*n},{ip:'2001:db8::1',in_bytes:2*n,out_bytes:4*n}
    ]},backends:[{name:'echo',bin:3*n,bout:7*n,servers:[]}]}});
  await api('POST','probe/poll',{probe_key:key,heartbeat:true,sample:sample(1)});
  await event('probe_sample');
  ctl.abort();clearTimeout(timer);
  console.log('PASS live SSE, heartbeat and sync exclusion');
  const save=e=>probe.saveStats(id,e.stats,e);
  const audit=()=>JSON.parse(db.prepare('select audit from traffic_cursor').get().audit).status;
  for(let i=2;i<=5;i++) save(sample(i));
  assert.equal(audit(),'ok');
  db.exec('UPDATE servers SET ip_baseline=NULL');
  for(let i=6;i<=7;i++){
    const x=sample(i);
    x.stats.destinations={status:'error'};
    save(x);
    assert.equal(audit(),'incomplete');
  }
  save(sample(8));save(sample(8));
  assert.equal(audit(),'waiting');
  const d=db.prepare('SELECT sum(v4) a,sum(v6) b,sum(v4_down) c,sum(v6_down) d FROM split443').get();
  assert.deepEqual([d.a,d.b,d.c,d.d],[7,14,21,28]);
  console.log('PASS recovered IP counters after failed samples and deduplication');

  const expired=probe.createTask(id,'reload');
  assert.equal((await probe.waitTask(expired.id,5)).status,'timeout');
  assert.deepEqual(probe.poll(id),[]);
  assert.equal(probe.completeTask(expired.id,{status:'ok'}).status,'timeout');
  const running=probe.createTask(id,'apply_config');
  const waiting=probe.waitTask(running.id,50);
  const task=probe.poll(id)[0];
  assert.equal((await waiting).status,'running');
  assert.throws(()=>probe.createTask(id,'reload'),/重复/);
  await assert.rejects(handleTask(task),/过期/);
  probe.completeTask(running.id,{status:'error'});
  const read=probe.createTask(id,'read_config');
  probe.poll(id);
  probe.completeTask(read.id,{status:'ok'});
  const status=()=>db.prepare('select last_status from servers').get().last_status;
  assert.equal(status(),'error');
  const unchanged=sync.syncServer(id);
  const [request]=probe.poll(id);
  assert.equal(request.kind,'read_config');
  probe.completeTask(request.id,{status:'ok',result:{read_ok:true,content:'global\r\n'}});
  assert((await unchanged).skipped);
  assert.equal(status(),'error');
  assert.equal(probe.pendingTask(id),null);
  console.log('PASS deadlines, duplicate protection, read-only status and unchanged probe sync');

  db.exec("update servers set management_mode='ssh'");
  ssh.sshReadFileResult=async()=>({ok:true,content:'global\n'});
  const commands=[];
  ssh.sshExec=async(s,cmd)=>{commands.push(cmd);return {ok:!cmd.includes('reload'),stderr:'failed'};};
  assert((await sync.syncServer(id)).skipped);
  assert.equal(commands.length,0);
  ssh.sshReadFileResult=async()=>({ok:true,content:'old'});
  ssh.sshWriteFile=ssh.sshCheckConfig=async()=>({ok:true});
  const failed=await sync.syncServer(id,{ensureHaproxy:false});
  assert(!failed.ok && failed.rolledBack);
  assert.match(commands.at(-1),/^cp /);
  assert(!commands.join(' ').includes('restart'));

  const config=path.join(root,'haproxy.cfg');
  fs.writeFileSync(config,'original');
  fs.writeFileSync(path.join(root,'haproxy'),'#!/bin/sh\nexit 0\n',{mode:0o700});
  fs.writeFileSync(path.join(root,'systemctl'),'#!/bin/sh\necho "$1" >> "$DATA_DIR/calls"\n[ "$1" = cat ]\n',{mode:0o700});
  const oldPath=process.env.PATH;
  process.env.PATH=root;
  try {
    await assert.rejects(handleTask({kind:'apply_config',payload:{config_path:config,service_name:'haproxy',content:'new'}}),/reload 失败/);
  } finally {process.env.PATH=oldPath;}
  assert.equal(fs.readFileSync(config,'utf8'),'original');
  assert.equal(fs.readFileSync(path.join(root,'calls'),'utf8'),'cat\nreload\n');
  console.log('PASS SSH and Agent failed reload, restored config, no restart');

  let q=trafficQueue(root,'test');
  const events=[1,2,3,4].map(i=>q.append(sample(i).stats,'interval'));
  const dir=path.join(root,'traffic',fs.readdirSync(path.join(root,'traffic'))[0]);
  const files=fs.readdirSync(dir).sort();
  for(const i of [0,3]) fs.writeFileSync(path.join(dir,files[i]),'broken');
  q=trafficQueue(root,'test');
  const next=q.append(sample(5).stats,'interval');
  const sent=[];
  await q.drain(async e=>{sent.push(e.seq);return {ack:e.seq};});
  assert.deepEqual(sent,[events[1].seq,events[2].seq,next.seq]);
  assert.equal(fs.readdirSync(dir).filter(x=>x.includes('.corrupt.')).length,2);
  console.log('PASS quarantine at queue startup and during replay');
}
test().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>{
  server.close();server.closeAllConnections();db.close();fs.rmSync(root,{recursive:true,force:true});
});
