'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const root=process.env.DATA_DIR=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'hp-seven-'));
const {db,now}=require('../src/db');
const probe=require('../src/probe');
const scheduler=require('../src/scheduler');
const sync=require('../src/sync');
const ssh=require('../src/ssh');
const {handleTask}=require('../agent/haproxy-agent');
const sample=(id,seq,ts,n,ip=n)=>{
  const stats={ok:true,frontend_name:'443',entrance_status:'exact',backend_status:'exact',backend_names:['sni'],
    in_bytes:n,out_bytes:2*n,backend_in_bytes:n,backend_out_bytes:2*n,
    destinations:{status:'ok',pid:'1',rows:[{ip:'192.0.2.1',in_bytes:ip,out_bytes:0},{ip:'2001:db8::1',in_bytes:0,out_bytes:2*n}]},
    backends:[{name:'sni',bin:n,bout:2*n,servers:[{status:'UP'}]}]};
  return probe.saveStats(id,stats,{seq,ts});
};
async function test(){
  db.prepare("INSERT INTO groups(id,name,template,created_at,updated_at) VALUES('g','group','global',?,?)").run(now(),now());
  for(const id of ['audit','midnight','sync']) {
    db.prepare("INSERT INTO servers(id,name,group_id,host,username,last_seen,agent_status,created_at,updated_at) VALUES(?,?,'g','local','',?,'online',?,?)").run(id,id,now(),now(),now());
  }
  for(let i=1;i<=5;i++) sample('audit',i,new Date(Date.now()-(5-i)*15000).toISOString(),i*10000000,i*5000000);
  const a=JSON.parse(db.prepare("SELECT audit FROM traffic_cursor WHERE server_id='audit'").get().audit);
  assert.equal(a.status,'warn');
  assert.equal(a.front,a.back);
  assert.equal(a.errors,20000000);
  assert.equal(a.pairs.filter(p=>p.warn).length,2);
  for(let i=6;i<=10;i++) sample('audit',i,new Date().toISOString(),i*10000000,i*9000000);
  const skewed=JSON.parse(db.prepare("SELECT audit FROM traffic_cursor WHERE server_id='audit'").get().audit);
  assert(skewed.pct<5 && skewed.status==='warn');
  assert.deepEqual(skewed.pairs[0].directions,['上传']);
  console.log('PASS missing IP uploads detected with matching frontend and backend');

  sample('midnight',1,'2026-01-01T15:59:45Z',100);
  sample('midnight',2,'2026-01-01T16:00:15Z',131);
  const rows=(cols,table)=>db.prepare("SELECT day,"+cols+" FROM "+table+" WHERE server_id='midnight' ORDER BY day").all().map(Object.values);
  const daily=[['2026-01-01',16,31,1],['2026-01-02',15,31,1]];
  assert.deepEqual(rows('v4,v6_down,estimated','split443'),daily);
  assert.deepEqual(rows('upload,download,estimated','backend443'),daily);
  assert.deepEqual(rows('in_bytes,be_out_bytes,coverage','daily_stats'),daily);
  assert.equal(scheduler.getHealth('midnight').stale,true);
  assert(!scheduler.getHealth('audit').stale);
  assert(scheduler.diskUsage().available>0);
  console.log('PASS HK midnight split, conserved odd byte, stale online node and disk check');

  const old='2020-01-01T00:00:00.000Z';
  for (const status of ['running','pending','ok','timeout','error']) {
    db.prepare("INSERT INTO probe_tasks(id,server_id,kind,status,created_at,updated_at) VALUES(?,'audit','reload',?,?,?)").run(status,status,old,old);
  }
  for(const date of [old,now()]){
    db.prepare("INSERT INTO sync_logs(action,status,created_at) VALUES('sync','ok',?)").run(date);
    db.prepare("INSERT INTO audit_log(action,created_at) VALUES('sync',?)").run(date);
    db.prepare("INSERT INTO alert_events(type,created_at) VALUES('test',?)").run(date);
    db.prepare("INSERT INTO config_versions(server_id,created_at) VALUES('audit',?)").run(date);
  }
  assert.deepEqual(scheduler.pruneHistory(),{probe_tasks:3,sync_logs:1,alert_events:1,audit_log:1});
  assert.equal(db.prepare('SELECT count(*) n FROM config_versions').get().n,2);
  assert.deepEqual(db.prepare('SELECT status FROM probe_tasks ORDER BY status').all().map(x=>x.status),['pending','running']);
  assert.deepEqual(rows('upload,download,estimated','backend443'),daily);
  console.log('PASS retention preserves active tasks, versions and traffic');

  const kinds=[];
  probe.createTask=(_,kind)=>{kinds.push(kind);return {id:kind};};
  for(const reply of [{status:'timeout'},{status:'ok',result:{installed:false}},{status:'ok',result:{}}]){
    probe.waitTask=async id=>id==='read_config'?{status:'ok',result:{read_ok:true,content:'old'}}:reply;
    await assert.rejects(sync.syncServer('sync'),/停止同步/);
  }
  assert(!kinds.includes('apply_config'));
  db.exec("UPDATE servers SET management_mode='ssh' WHERE id='sync'");
  ssh.sshReadFileResult=async()=>({ok:true,content:'old'});
  ssh.sshExec=async()=>({ok:false,stdout:''});
  ssh.sshWriteFile=async()=>assert.fail('unexpected write');
  await assert.rejects(sync.syncServer('sync'),/环境检查失败/);
  const commands=[];
  ssh.sshExec=async(_,cmd)=>{commands.push(cmd);return {ok:true,stdout:'YES'};};
  ssh.sshWriteFile=async(_,file)=>{assert.match(file,/\.candidate\./);return {ok:true};};
  ssh.sshCheckConfig=async(_,file)=>{assert.match(file,/\.candidate\./);return {ok:false,output:'invalid'};};
  await assert.rejects(sync.syncServer('sync'),/正式配置未变/);
  assert(!commands.some(x=>/mv |reload/.test(x)));
  console.log('PASS failed, missing or timed out environment checks and SSH candidate rejection');

  const cfg=path.join(root,'active.cfg');
  fs.writeFileSync(cfg,'original');
  fs.chmodSync(cfg,0o640); // File creation mode is filtered by the process umask.
  const task={kind:'apply_config',payload:{config_path:cfg,content:'candidate',reload:false,service_name:'haproxy'}};
  const prev=process.env.PATH;
  try {
    process.env.PATH=root;
    const checker=path.join(root,'haproxy');
    fs.writeFileSync(checker,'#!/bin/sh\n/bin/cat "$DATA_DIR/active.cfg" > "$DATA_DIR/during"\nexit 1\n',{mode:0o700});
    await assert.rejects(handleTask(task),/正式配置未变/);
    assert.equal(fs.readFileSync(path.join(root,'during'),'utf8'),'original');
    assert.equal(fs.readFileSync(cfg,'utf8'),'original');
    fs.writeFileSync(checker,'#!/bin/sh\n[ "$3" != "$DATA_DIR/active.cfg" ] && [ "$(/bin/cat "$3")" = candidate ]\n');
    await handleTask(task);
    assert.equal(fs.readFileSync(cfg,'utf8'),'candidate');
    assert.equal(fs.statSync(cfg).mode&0o777,0o640);
    assert(!fs.readdirSync(root).some(x=>x.includes('.candidate.')));
  } finally {process.env.PATH=prev;}
  console.log('PASS original untouched during syntax check and file mode retained after publish');
}
test().finally(()=>{db.close();fs.rmSync(root,{recursive:true,force:true});});
