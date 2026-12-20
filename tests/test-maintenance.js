'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
process.env.DATA_DIR=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'panel-unit-'));
const {db,now}=require('../src/db');
const probe=require('../src/probe');
const sync=require('../src/sync');
const ssh=require('../src/ssh');
const daily=require('../src/daily');
async function run(){
  db.prepare("INSERT INTO groups(id,name,template,created_at,updated_at) VALUES('g','g','global',?,?)").run(now(),now());
  db.prepare("INSERT INTO servers(id,name,group_id,host,username,created_at,updated_at,last_seen,agent_status,last_config) VALUES('a','a','g','test','',?,?,?,'online','old cached')").run(now(),now(),now());
  for(const n of [1000,1010,1030,1030,5,10]) probe.saveStats('a',{in_bytes:n,backend_out_bytes:n,sessions:n});
  assert.equal(probe.saveStats('a',{ok:false,error:'no sample'}),null);
  assert.equal(probe.saveStats('a',{}),null);
  const first=probe.getStats('a',10).daily[0];
  assert.deepEqual([first.in_bytes,first.be_out_bytes,first.sessions,first.samples],[40,40,40,6]);
  db.exec("UPDATE daily_stats SET in_bytes=1030,coverage=-1");
  daily.migrate(db); daily.migrate(db);
  assert.equal(probe.getStats('a',10).daily[0].in_bytes,40);
  assert.equal(daily.dayOf('2026-12-19T16:00:00Z'),'2026-12-20');
  let prev;
  for (const [ts,n] of [['15:59',1000],['16:00',1010],['16:01',1030]]) {
    const row={server_id:'b',group_id:'g',ts:'2025-12-19T'+ts+':00Z',in_bytes:n,out_bytes:0,be_in_bytes:0,be_out_bytes:0,sessions:0,srv_up:0,srv_down:0,srv_total:0};
    daily.record(db,row,prev); prev=row;
  }
  assert.equal(db.prepare("select in_bytes from daily_stats where day='2025-12-20'").get().in_bytes,30);
  const calls=[];
  let reply={read_ok:false,read_error:'ENOENT',content:''};
  probe.createTask=(id,kind)=>{calls.push(kind);return {id:kind}};
  probe.waitTask=async id=>({status:'ok',result:id==='read_config'?reply:{}});
  assert.equal((await sync.syncAll({dryRun:true})).results[0].ok,false);
  await assert.rejects(sync.checkRemote('a'),/ENOENT/);
  reply={};await assert.rejects(sync.syncServer('a',{dryRun:true}));
  reply={read_ok:true,content:'old live'};
  assert.equal((await sync.syncServer('a',{dryRun:true})).identical,false);
  assert.deepEqual(calls,Array(4).fill('read_config'));
  assert.equal(db.prepare('select count(*) n from config_versions').get().n,0);
  await sync.syncServer('a',{ensureHaproxy:false});
  assert.deepEqual(db.prepare('select content from config_versions order by id').all().map(x=>x.content.trim()),['old live','global']);
  db.exec("update servers set management_mode='ssh'");
  ssh.sshExec=async ()=>{calls.push('exec');throw Error('unexpected SSH command')};
  ssh.sshReadFileResult=async ()=>({ok:false,kind:'not_found',error:'missing'});
  await assert.rejects(sync.syncServer('a',{dryRun:true}),/missing/);
  assert(!calls.includes('exec'));
  console.log('PASS maintenance');
}
run().catch(e=>{console.error(e);process.exitCode=1}).finally(()=>{db.close();fs.rmSync(process.env.DATA_DIR,{recursive:true,force:true})});
