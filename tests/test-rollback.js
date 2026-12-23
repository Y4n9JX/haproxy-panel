'use strict';
// SSH rollback: stub every remote operation; temporary SQLite and loopback HTTP only.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const {spawnSync} = require('node:child_process');

const root = process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'hp-rollback-'));
process.env.API_TOKEN = crypto.randomUUID();
process.env.PORT = '0';
process.env.HOST = '127.0.0.1';


const { db, now } = require('../src/db');
const sync = require('../src/sync');
const ssh = require('../src/ssh');
const versions = require('../src/versions');

const TARGET = 'global\nlisten_tcp\n  bind :443\n';
const CURRENT = 'global\ncurrent\n';

/** 建一个分组（复用第一个）+ 一台服务器 + 一个目标版本 */
function seedServer({ mode, name }) {
  let g = db.prepare('SELECT * FROM groups LIMIT 1').get();
  if (!g) {
    const gid = crypto.randomUUID();
    db.prepare('INSERT INTO groups (id,name,description,template,vars,created_at,updated_at) VALUES (?,?,?,?,?,?,?)')
      .run(gid, 'G-' + gid.slice(0, 8), '', 'global', '{}', now(), now());
    g = db.prepare('SELECT * FROM groups WHERE id = ?').get(gid);
  }
  const id = crypto.randomUUID();
  db.prepare(`INSERT INTO servers (id,group_id,name,host,ssh_port,username,auth_type,key_path,password_enc,
              config_path,service_name,reload_cmd,check_cmd,vars,extra_config,enabled,sync_enabled,management_mode,
              agent_status,last_seen,created_at,updated_at)
              VALUES (?,?,?,?,22,'root','none','','',?,'haproxy','','','{}','',1,1,?,'online',?,?,?)`)
    .run(id, g.id, name, '10.0.0.1', '/etc/haproxy/haproxy.cfg', mode, now(), now(), now());
  const v = versions.saveVersion(id, TARGET, { source: 'sync', message: '初始版本' });
  return { server: db.prepare('SELECT * FROM servers WHERE id = ?').get(id), version: v };
}

const serverRow = (id) => db.prepare('SELECT * FROM servers WHERE id = ?').get(id);
const lastStatus = (id) => serverRow(id).last_status;
const lastConfig = (id) => serverRow(id).last_config;
const rollbackVersions = (id) => db.prepare("SELECT * FROM config_versions WHERE server_id=? AND source='rollback'").all(id);
const rollbackLogs = (id) => db.prepare("SELECT * FROM sync_logs WHERE server_id=? AND action='rollback'").all(id);
async function test() {
  // ============ SSH 模式：成功 ============
  {
    const { server, version } = seedServer({ mode: 'ssh', name: 'ssh-ok' });
    const commands = [];
    let remoteContent = CURRENT;
    ssh.sshReadFileResult = async () => ({ ok: true, content: remoteContent });
    ssh.sshWriteFile = async (s, p, content) => { remoteContent = content; return { ok: true }; };
    ssh.sshCheckConfig = async () => ({ ok: true, output: '' });
    ssh.sshExec = async (s, cmd) => {
      commands.push(cmd);
      if (cmd.includes('reload')) return { ok: true, stdout: '', stderr: '' };
      return { ok: true, stdout: '', stderr: '' };
    };

    const r = await sync.rollbackToVersion(server, version.content, { message: '回滚到版本 #' + version.id });
    assert.equal(r.ok, true, 'SSH 回滚应成功：' + r.error);
    assert.equal(r.mode, 'ssh');
    assert.equal(remoteContent, version.content, '远端配置应被替换为目标版本');
    assert.equal(lastStatus(server.id), 'ok');
    assert.equal(lastConfig(server.id), version.content);
    assert.equal(rollbackVersions(server.id).length, 1, '应记一条 rollback 版本');
    assert.equal(rollbackLogs(server.id).length, 1);
    assert.equal(rollbackLogs(server.id)[0].status, 'ok');
    assert(commands.some(c => /mv -f/.test(c)), '应执行原子替换');
    assert(commands.some(c => /\.bak\./.test(c)), '应先做备份');
    assert(commands.some(c => /reload/.test(c)), '应执行 reload');
    console.log('PASS SSH rollback success writes remote, books version and marks ok');
  }

  // ============ SSH 模式：reload 失败 -> 恢复原配置，且不记成功 ============
  {
    const { server, version } = seedServer({ mode: 'ssh', name: 'ssh-reload-fail' });
    const commands = [];
    let remoteContent = CURRENT;
    ssh.sshReadFileResult = async () => ({ ok: true, content: remoteContent });
    ssh.sshWriteFile = async (s, p, content) => { remoteContent = content; return { ok: true }; };
    ssh.sshCheckConfig = async () => ({ ok: true, output: '' });
    ssh.sshExec = async (s, cmd) => {
      commands.push(cmd);
      if (cmd.includes('reload')) return { ok: false, stderr: 'reload failed', stdout: '' };
      return { ok: true, stdout: '', stderr: '' };
    };

    const r = await sync.rollbackToVersion(server, version.content, { message: '回滚到版本 #' + version.id });
    assert.equal(r.ok, false, 'reload 失败时回滚必须失败');
    assert.equal(r.rolledBack, true, '远端应已恢复原配置');
    assert.match(r.error, /重载失败/);
    assert.match(r.error, /配置已回滚/);
    assert(commands.some(c => c.includes('cmp -s') && c.includes('cp -p') && c.includes('.restore.') && c.includes('mv -f')), 'reload 失败后应尝试恢复备份');

    // 关键断言：失败不记成功
    assert.equal(lastStatus(server.id), 'error', '失败后 last_status 必须为 error，不能是 ok');
    assert.notEqual(lastConfig(server.id), version.content, '失败后不得写入目标配置');
    assert.equal(rollbackVersions(server.id).length, 0, '失败不得记 source=rollback 的版本');
    const logs = rollbackLogs(server.id);
    assert.equal(logs.length, 1, '失败应记一条 rollback 日志');
    assert.equal(logs[0].status, 'error');
    console.log('PASS SSH reload failure restores backup and never records success');
  }

  // ============ SSH 模式：候选配置校验失败 -> 正式配置未变，不记成功 ============
  {
    const { server, version } = seedServer({ mode: 'ssh', name: 'ssh-bad-cfg' });
    let remoteContent = CURRENT;
    let wrote = false;
    ssh.sshReadFileResult = async () => ({ ok: true, content: remoteContent });
    ssh.sshWriteFile = async () => { wrote = true; return { ok: true }; };
    ssh.sshCheckConfig = async () => ({ ok: false, output: 'syntax error' });
    ssh.sshExec = async () => ({ ok: true, stdout: '', stderr: '' });

    const r = await sync.rollbackToVersion(server, version.content, { message: '回滚到版本 #' + version.id });
    assert.equal(r.ok, false);
    assert.match(r.error, /校验失败/);
    assert.equal(remoteContent, CURRENT, '正式配置不应被改动');
    assert.equal(lastStatus(server.id), 'error');
    assert.equal(rollbackVersions(server.id).length, 0, '校验失败不得记 rollback 版本');
    assert.equal(rollbackLogs(server.id)[0].status, 'error');
    console.log('PASS SSH invalid candidate leaves live config untouched and records failure');
  }

  // ============ 服务器已停用 -> 拒绝回滚 ============
  {
    const { server, version } = seedServer({ mode: 'ssh', name: 'ssh-disabled' });
    db.prepare('UPDATE servers SET enabled=0 WHERE id=?').run(server.id);
    const r = await sync.rollbackToVersion(server, version.content, { message: 'x' });
    assert.equal(r.ok, false);
    assert.match(r.error, /停用|移组|取消/);
    assert.equal(rollbackVersions(server.id).length, 0);
    console.log('PASS rollback refused for disabled server');
  }

  // ============ 重复回滚同一版本：每次动作都留痕 ============
  {
    const { server, version } = seedServer({ mode: 'ssh', name: 'ssh-twice' });
    ssh.sshReadFileResult = async () => ({ ok: true, content: TARGET });
    db.prepare("UPDATE servers SET last_status='error' WHERE id=?").run(server.id);
    ssh.sshWriteFile = ssh.sshCheckConfig = ssh.sshExec = async () => assert.fail('unexpected remote mutation');
    const a = await sync.rollbackToVersion(server, version.content, { message: '第一次' });
    const b = await sync.rollbackToVersion(server, version.content, { message: '第二次' });
    assert.equal(a.ok, true);
    assert.equal(b.ok, true);
    assert(a.skipped && b.skipped);
    assert.equal(rollbackVersions(server.id).length, 0);
    assert.deepEqual(rollbackLogs(server.id).map(l=>l.status),['skipped','skipped']);
    assert.equal(lastStatus(server.id),'error');
    assert.equal(serverRow(server.id).last_sync_at,server.last_sync_at);
    console.log('PASS identical SSH rollback only logs the skip and preserves last sync');
  }
  // ============ SSH 模式：非法配置路径必须被拒绝 ============
  {
    const { server, version } = seedServer({ mode: 'ssh', name: 'ssh-bad-path' });
    let execCalled = false;
    ssh.sshReadFileResult = async () => ({ ok: true, content: CURRENT });
    ssh.sshWriteFile = async () => { execCalled = true; return { ok: true }; };
    ssh.sshCheckConfig = async () => ({ ok: true, output: '' });
    ssh.sshExec = async () => { execCalled = true; return { ok: true, stdout: '', stderr: '' }; };
    db.prepare('UPDATE servers SET config_path=? WHERE id=?').run('relative.cfg',server.id);
    const bad = serverRow(server.id);
    ssh.sshReadFileResult=async()=>{execCalled=true;throw Error('unexpected read');};
    const r = await sync.rollbackToVersion(bad, version.content, { message: 'x' });
    assert.equal(r.ok, false, '非法路径必须被拒绝');
    assert.match(r.error, /路径无效/, '错误信息应说明路径无效');
    assert.equal(execCalled, false, '非法路径不得拼进任何远端命令');
    assert.equal(rollbackVersions(server.id).length, 0);
    console.log('PASS SSH rollback rejects an invalid remote path');
  }

  await guards();
  if (process.platform==='linux' || process.platform==='darwin') await localFiles();
}
const {once}=require('node:events');
let panel;
const headers={Authorization:'Bearer '+process.env.API_TOKEN,'Content-Type':'application/json'};
const call=async(p,method='POST',data={})=>{const r=await fetch('http://127.0.0.1:'+panel.address().port+'/api/servers/'+p,{method,headers,body:JSON.stringify(data)});return [r.status,await r.json()]};
async function guards() {
  panel=require('../src/server').server;
  await once(panel,'listening');
  const seed=name=>seedServer({name,mode:'ssh'});
  const route=(s,v=s.version)=>s.server.id+'/versions/'+v.id+'/rollback';
  const calls=[];
  ssh.sshReadFileResult=async s=>{calls.push('read');return {ok:true,content:CURRENT};};
  ssh.sshWriteFile=async()=>{calls.push('write');return {ok:true};};
  ssh.sshCheckConfig=async()=>({ok:true});
  ssh.sshExec=async(s,cmd)=>{calls.push(cmd);return {ok:true};};
  const a=seed('A'),b=seed('B');
  assert.equal((await call(route(a,b.version)))[0],404);
  assert.deepEqual(calls,[]);
  console.log('PASS reject mismatched server/version before IO');

  const c=seed('C'), gate=Promise.withResolvers(),entered=Promise.withResolvers();
  ssh.sshCheckConfig=async()=>{entered.resolve();await gate.promise;return {ok:true};};
  const running=sync.rollbackToVersion(c.server,TARGET);
  await entered.promise;
  try {
    assert((await sync.rollbackToVersion(c.server,TARGET)).cancelled);
    await assert.rejects(sync.syncServer(c.server.id),/正在写入/);
    assert.equal((await call(c.server.id+'/reload'))[0],409);
    assert.equal((await call(c.server.id,'PUT',{host:'localhost',config_path:'/fixture/next.cfg'}))[0],409);
    assert.equal((await call(c.server.id,'DELETE'))[0],409);
  } finally { gate.resolve(); await running; }
  assert((await running).ok);
  assert(!sync.publishing(c.server.id));
  console.log('PASS rollback excludes reload, sync, second rollback, edit and delete');

  const d=seed('D');
  db.exec("CREATE TEMP TRIGGER fail_version BEFORE INSERT ON config_versions WHEN NEW.source='rollback' BEGIN SELECT RAISE(ABORT,'fixture-version-error'); END");
  const [code,body]=await call(route(d));
  db.exec('DROP TRIGGER fail_version');
  assert.equal(code,500);
  assert.equal(body.applied,true);
  assert.equal(lastStatus(d.server.id),'error');
  assert.notEqual(lastConfig(d.server.id),TARGET);
  assert.equal(rollbackVersions(d.server.id).length,0);
  assert.deepEqual(rollbackLogs(d.server.id).map(x=>x.status),['error']);
  console.log('PASS remote success and local bookkeeping failure never leaves partial success');

  calls.length=0;
  ssh.sshWriteFile=async()=>({ok:false});
  assert.equal((await sync.rollbackToVersion(a.server,TARGET)).ok,false);
  assert(calls.some(c=>c.startsWith('rm -f') && c.includes('.rollback.')));
  ssh.sshWriteFile=async()=>({ok:true});
  for(const [reply,expected] of [[{ok:false,timedOut:true,code:-1},null],[{ok:false,code:1},false],[{ok:true},true]]) {
    ssh.sshExec=async(s,cmd)=>cmd.includes('reload')?{ok:false}:cmd.includes('cmp -s') && !cmd.includes('sha256sum')?reply:{ok:true};
    const [status,result]=await call(route(b));
    assert.equal(status,500);
    assert.equal(result.rolled_back,expected);
    assert.equal(result.ok,undefined);
    assert(!sync.publishing(b.server.id));
    assert.equal(rollbackVersions(b.server.id).length,0);
  }
  ssh.sshReadFileResult=async()=>({ok:false,kind:'not_found'});
  calls.length=0;
  ssh.sshExec=async(s,cmd)=>{calls.push(cmd);return {ok:!cmd.includes('reload')};};
  assert.equal((await sync.rollbackToVersion(b.server,TARGET)).rolledBack,true);
  assert(calls.some(c=>c.includes('cmp -s') && c.endsWith('rm -f '+b.server.config_path)));
  console.log('PASS upload cleanup and restore true/false/unknown incl. initially absent file');

  const identical=seed('same-ssh');
  ssh.sshReadFileResult=async()=>({ok:true,content:TARGET});
  ssh.sshExec=ssh.sshWriteFile=async()=>assert.fail('no remote write expected');
  const [sameCode,sameBody]=await call(route(identical));
  assert.equal(sameCode,200);
  assert(sameBody.skipped);
  assert.match(sameBody.message,/已跳过/);
  const agent=seedServer({name:'same-probe',mode:'probe'});
  const readConfig=sync.probeReadConfig;
  try {
    sync.probeReadConfig=async()=>({read_ok:true,content:TARGET});
    const [status,result]=await call(route(agent));
    assert.equal(status,200);
    assert(result.skipped);
    assert.equal(rollbackLogs(agent.server.id)[0].status,'skipped');
    assert.equal(db.prepare('SELECT count(*) AS n FROM probe_tasks WHERE server_id=?').get(agent.server.id).n,0);
  } finally { sync.probeReadConfig=readConfig; }
  console.log('PASS SSH and probe API report skipped without publishing');
}

// Exercise actual file operations on temporary fixtures, never ssh or systemctl.
async function localFiles() {
  const scenarios=['edited','deleted','appeared','symlink'];
  if (process.platform==='linux') scenarios.push('publish','create','restore','late-edit');
  for (const scenario of scenarios) {
    const node=seedServer({name:'local-'+scenario,mode:'ssh'});
    const dir=fs.mkdtempSync(path.join(root,'fixture-'));
    const file=path.join(dir,"proxy's config.cfg");
    const manual='manual edit\n';
    db.prepare('UPDATE servers SET config_path=? WHERE id=?').run(file,node.server.id);
    const missing=['appeared','create'].includes(scenario);
    if (!missing) fs.writeFileSync(file,CURRENT);
    let reloads=0;
    ssh.sshReadFileResult=async()=>missing?{ok:false,kind:'not_found'}:{ok:true,content:fs.readFileSync(file,'utf8')};
    ssh.sshWriteFile=async(s,p,content)=>{assert.equal(path.dirname(p),dir);fs.writeFileSync(p,content);return {ok:true};};
    ssh.sshCheckConfig=async()=>{
      if (scenario==='edited' || scenario==='appeared') fs.writeFileSync(file,manual);
      if (scenario==='deleted' || scenario==='symlink') fs.unlinkSync(file);
      if (scenario==='symlink') {
        fs.writeFileSync(path.join(dir,'other'),CURRENT);
        fs.symlinkSync('other',file);
      }
      return {ok:true};
    };
    ssh.sshExec=async(s,cmd)=>{
      if (cmd==='systemctl reload haproxy') {
        reloads++;
        assert.equal(fs.readFileSync(file,'utf8'),TARGET);
        if (scenario==='late-edit') fs.writeFileSync(file,manual);
        return {ok:!['restore','late-edit'].includes(scenario)};
      }
      assert(cmd.includes(dir) && !cmd.includes('systemctl'));
      const out=spawnSync('/bin/sh',['-c',cmd],{cwd:dir,env:{PATH:'/usr/bin:/bin:/sbin:/usr/sbin'},encoding:'utf8'});
      return {ok:out.status===0,code:out.status,stderr:out.stderr};
    };
    const [status,body]=await call(node.server.id+'/versions/'+node.version.id+'/rollback');
    if (['publish','create'].includes(scenario)) {
      assert.equal(status,200,JSON.stringify(body));
      assert.equal(reloads,1);
      assert.equal(fs.readFileSync(file,'utf8'),TARGET);
    } else if (['restore','late-edit'].includes(scenario)) {
      assert.equal(status,500);
      assert.equal(reloads,1);
      assert.equal(body.rolled_back,scenario==='restore');
      assert.equal(fs.readFileSync(file,'utf8'),scenario==='restore'?CURRENT:manual);
    } else {
      assert.equal(status,409,scenario+JSON.stringify(body));
      assert.match(body.error,/远端配置已变化/);
      assert.equal(reloads,0);
      assert.equal(rollbackVersions(node.server.id).length,0);
      assert.equal(rollbackLogs(node.server.id)[0].status,'skipped');
      if (scenario==='deleted') assert(!fs.existsSync(file));
      else if (scenario==='symlink') assert.equal(fs.readlinkSync(file),'other');
      else assert.equal(fs.readFileSync(file,'utf8'),manual);
    }
    assert(!sync.publishing(node.server.id));
    assert(!fs.readdirSync(dir).some(f=>/\.(rollback|restore)\./.test(f)));
    console.log('PASS isolated rollback filesystem fixture',scenario);
  }
}
test().catch(e=>{console.error(e);process.exitCode=1;}).finally(()=>{
  if(panel){panel.close();panel.closeAllConnections();}
  db.close();fs.rmSync(root,{recursive:true,force:true});
});
