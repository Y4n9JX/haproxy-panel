const fs=require("fs"),path=require("path"),os=require("os"),vm=require("vm");
const root=process.env.DATA_DIR=fs.mkdtempSync(path.join(os.tmpdir(),"review-other-"));
process.env.API_TOKEN=require("crypto").randomUUID();process.env.PORT="0";process.env.HOST="127.0.0.1";
const {server}=require("../src/server"),{db,now}=require("../src/db"),p=require("../src/probe"),sync=require("../src/sync"),scheduler=require("../src/scheduler"),traffic=require("../src/ip-traffic");
const {once}=require('events');
const assert=require('node:assert/strict');
async function run(){
  await once(server,"listening");
  const url='http://127.0.0.1:'+server.address().port+'/api/';
  async function api(method,slug,body){
    const r=await fetch(url+slug,{method,headers:{Authorization:'Bearer '+process.env.API_TOKEN,'Content-Type':'application/json'},body:JSON.stringify(body)});
    return [r.status,await r.json()];
  }
  const group=async name=>(await api("POST","groups",{name,template:'global\n#'+name+'\n'}))[1].id;
  const a=await group('A'),b=await group('B');
  const add=async name=>(await api("POST","servers",{group_id:a,management_mode:'probe',name}))[1].id;
  const foo=await add("foo"),bar=await add("bar"),monitor=await add("monitor");
  const get=(q,...args)=>db.prepare(q).get(...args);

  const template=()=>get("SELECT template FROM groups WHERE id=?",a).template;
  const original=template();
  const edit=name=>api('PUT','servers/'+foo,{name,import_config:true,overwrite_group_template:true,template:'overwritten'});
  assert.equal((await edit('bar'))[0],409);
  assert.equal(template(),original);
  db.exec("CREATE TRIGGER reject_edit BEFORE UPDATE OF name ON servers WHEN NEW.name='abort' BEGIN SELECT RAISE(ABORT,'forced'); END");
  assert.ok((await edit('abort'))[0]>=400);
  assert.equal(template(),original);

  const settings=body=>api('PUT','alerts/settings',body);
  assert.equal((await settings({offline_minutes:23,sync_fail:true}))[1].offline_minutes,23);
  assert.equal((await settings({offline_minutes:0}))[0],400);
  assert.equal((await api('GET','alerts/settings'))[1].offline_minutes,23);
  const alerts=()=>get("SELECT count(*) n FROM alert_events").n;
  await api('POST','servers/'+bar+'/sync',{});
  assert.equal(alerts(),1);
  assert.equal(get("SELECT last_status FROM servers WHERE id=?",bar).last_status,'error');
  await settings({sync_fail:false});
  db.prepare("UPDATE groups SET auto_sync=1 WHERE id=?").run(a);
  scheduler.forceDue(a);
  await scheduler.runAutoSync();
  assert.equal(alerts(),1);
  await api('POST','servers/'+foo+'/sync',{});
  assert.equal(alerts(),1);
  await settings({sync_fail:true});
  scheduler.forceDue(a);
  await scheduler.runAutoSync();
  assert.ok(get("SELECT count(*) n FROM alert_events WHERE type='auto_sync_partial'").n>0);
  db.exec("UPDATE groups SET auto_sync=0");
  const lastSeen=minutes=>new Date(Date.now()-minutes*60000).toISOString();
  db.prepare("UPDATE servers SET last_seen=?").run(lastSeen(22));
  assert.equal(scheduler.checkOfflineAlerts(),0);
  db.prepare("UPDATE servers SET last_seen=? WHERE id=?").run(lastSeen(24),foo);
  assert.equal(scheduler.checkOfflineAlerts(),1);
  db.prepare("UPDATE servers SET last_seen=?,agent_status='online'").run(now());
  await api('PUT','servers/'+monitor,{sync_enabled:false});

  const ui=fs.readFileSync(path.join(__dirname,'../public/features.js'),'utf8');
  const ctx={};
  vm.runInNewContext(ui.slice(ui.indexOf('function batchSummary'),ui.indexOf('window.batchAction ='))+
    ui.slice(ui.indexOf('function flowSum'),ui.indexOf('function backendFlow')),ctx);
  const batch=async(action,ids,group_id)=>(await api('POST','servers/batch',{action,ids,group_id}))[1];
  async function one(action,id){
    const result=await batch(action,[id,id]);
    assert.equal(result.count,1);
    assert.equal(ctx.batchSummary(result).text,'完成 1/1');
  }
  const queued=p.createTask(foo,'apply_config');
  assert.equal((await batch('move',[foo],b)).moved.length,1);
  assert.equal(p.getTask(queued.id).status,'skipped');
  await batch('move',[foo],a);
  const busy=p.createTask(foo,'apply_config');
  p.poll(foo);
  assert.equal((await batch('move',[foo],b)).failed.length,1);
  assert.equal(get('SELECT group_id FROM servers WHERE id=?',foo).group_id,a);
  p.completeTask(busy.id,{status:'ok',result:{}});
  const origWait=p.waitTask;
  const tasks=[];
  p.waitTask=async id=>{
    const t=p.getTask(id);
    tasks.push([t.kind,t.server_name]);
    p.poll(t.server_id);
    let result={};
    if(t.kind==='read_config') result={read_ok:true,content:'different'};
    if(t.kind==='ensure_haproxy') result={installed:true};
    p.completeTask(id,{status:'ok',result});
    return p.getTask(id);
  };
  const upgrade=p.createTask(foo,'upgrade');
  await one('disable',foo);
  assert.equal(p.getTask(upgrade.id).status,'skipped');
  assert.deepEqual(p.poll(foo),[]);
  assert.equal((await api('POST','servers/'+foo+'/haproxy',{batch:true,action:'install'}))[1].skipped,true);
  for(const [action,id] of [['sync',foo],['reload',foo],['upgrade-agent',foo],['reload',monitor]]) {
    assert.ok((await batch(action,[id])).results[0].skipped,action);
  }
  assert.equal(tasks.length,0);
  await one('enable',foo);
  const next=p.waitTask;
  p.waitTask=async id=>{
    const task=p.getTask(id);
    if(task.kind==='read_config' && task.server_id===foo) await batch('move',[foo],b);
    return next(id);
  };
  await sync.syncGroup(a);
  assert.deepEqual(tasks.filter(t=>t[0]==='apply_config').map(t=>t[1]),['bar']);
  p.waitTask=origWait;

  const agent=require('../agent/haproxy-agent');
  assert.equal(agent.workerPid('Name: HAProxy\nPid: 123\n# pxname,svname'),'123');
  // 样本时间必须基于测试启动时刻推算，不能锚定固定日历时刻：
  // 旧实现 base=昨天04:00 UTC + setUTCHours(4) 会让「第二天」的样本落在未来
  // （当前 UTC 时刻早于 04:00 时），saveStats 的未来防护必然拒绝 → 每天随机挂。
  // 这里改为：base 取启动时刻往前 24h 再多退 15 分钟，并向下对齐到 15 分钟刻度。
  // 保留原本验证的结构：15s 步进、跨天（day2 = base+86400000 起）。
  // 额外余量保证所有样本（含跨天那批）严格早于当前时刻，不依赖容差窗口。
  const base=new Date(Math.floor((Date.now()-86400000-15*60*1000)/(15*60*1000))*(15*60*1000));
  const stamp=i=>new Date(+base+i*15000).toISOString();
  const sample=(id,seq,n,pid='1',fail=false,ts=stamp(seq))=>p.saveStats(id,{
    ok:true,haproxy_pid:pid,entrance_status:'exact',backend_status:'exact',frontend_name:'tls',backend_names:['echo'],
    in_bytes:n,out_bytes:n,backend_in_bytes:n,backend_out_bytes:n,
    destinations:fail?{status:'error'}:{pid,status:'ok',rows:[{ip:'192.0.2.1',in_bytes:n,out_bytes:n}]},
    backends:[{name:'echo',bin:n,bout:n,servers:[{status:'UP'}]}]
  },{seq,ts});

  sample(foo,1,100);
  sample(foo,2,200,'1',true);
  for(let i=3;i<=8;i++) sample(foo,i,400+(i-3)*50,'2');
  const report=id=>traffic.report(db,1,id,stamp(8));
  const row=report(foo).daily[0];
  assert.equal(row.v4,650);
  assert.equal(row.unknown_up,100);
  assert.equal(row.unknown_down,100);
  assert.equal(ctx.entranceFlow([row]).bytes,1500);
  assert.equal(report(foo).totals[0].upload,750);
  assert.equal(get("SELECT in_bytes FROM daily_stats WHERE server_id=?",foo).in_bytes,750);
  assert.equal(report(foo).checks[0].audit.status,'gap');
  sample(bar,1,100);
  sample(bar,2,200,'1',true);
  sample(bar,3,310);
  assert.equal(report(bar).daily[0].v4,210);
  assert.equal(report(bar).daily[0].unknown_up,0);
  sample(monitor,1,100);
  sample(monitor,2,200,'1',true);
  sample(monitor,3,350,'2',true);
  sample(monitor,4,410,'2');
  assert.equal(report(monitor).daily[0].v4,410);
  assert.equal(report(monitor).daily[0].unknown_up,100);
  assert.ok(sample(monitor,4,410,'2').duplicate);
  assert.equal(report(monitor).daily[0].unknown_up,100);
  // On a later day the audit can return to normal once fresh samples agree.
  for(let i=9;i<=15;i++) sample(foo,i,650+(i-8)*50,'2',false,new Date(+base+86400000+i*15000).toISOString());
  assert.equal(report(foo).checks[0].audit.status,'ok');
  assert.equal(report(foo).daily[0].ip_gap,1);

  const counts=()=>[...report('').daily,...report('').totals,
    traffic.summary(db,5).reduce((sum,r)=>sum+r.in_bytes,0)];
  const before=counts();
  assert.equal((await api('DELETE','servers/'+foo))[0],200);
  assert.deepEqual(counts(),before);
  await one('delete',bar);
  assert.deepEqual(counts(),before);
  assert.equal((await api('DELETE','groups/'+a))[0],200);
  assert.equal(get("SELECT count(*) n FROM servers").n,0);
  assert.deepEqual(counts(),before);
  assert.ok(traffic.summary(db,5).every(r=>r.server_name.includes('已删除')));
  assert.ok(report(monitor).backends[0].group_name.includes('已删除'));
  console.log('✓ 模板事务、移组互斥、归档、重载期间 IP 缺口、批量操作与告警');
}
run().catch(e=>{console.error(e);process.exitCode=1}).finally(()=>{
  server.close();server.closeAllConnections();db.close();fs.rmSync(root,{recursive:true,force:true});
});
