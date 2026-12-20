'use strict';
const {dayOf} = require('./daily');
const valid = n => Number.isSafeInteger(n) && n>=0;
const bill = (r,dir) => dir==='tx' ? r.tx : dir==='rx' ? r.rx : r.rx+r.tx;
function record(db,id,data,ts=new Date().toISOString()) {
  if (!Array.isArray(data?.links) || !data.links.length || data.links.length>64 ||
      !data.links.every(l=>l && typeof l.name==='string' && l.name.length<=64 && valid(l.rx) && valid(l.tx)) ||
      new Set(data.links.map(l=>l.name)).size!==data.links.length) return;
  const last=db.prepare('SELECT sample,ts FROM network_state WHERE server_id=?').get(id);
  const old=last?.sample && JSON.parse(last.sample);
  const day=dayOf(ts);
  const restart=old && old.boot!==data.boot;
  let partial=!old || restart || old.links.length!==data.links.length || Date.parse(ts)-Date.parse(last.ts)>600000;
  function delta(a,b) {
    if (!valid(a) || !valid(b)) return 0;
    if (restart || a<b) { partial=true; return a; }
    return a-b;
  }
  let rx=0,tx=0;
  for (const link of data.links) {
    const prev=old?.links.find(x=>x.name===link.name);
    if (!prev) partial=true;
    rx+=delta(link.rx,prev?.rx);
    tx+=delta(link.tx,prev?.tx);
  }
  const v4=delta(data.v4,old?.v4),v6=delta(data.v6,old?.v6);
  db.exec('BEGIN IMMEDIATE');
  try {
    db.prepare(`INSERT INTO network_state(server_id,sample,ts) VALUES(?,?,?)
      ON CONFLICT(server_id) DO UPDATE SET sample=excluded.sample,ts=excluded.ts`).run(id,JSON.stringify({...data,complete:!!old}),ts);
    if (old) db.prepare(`INSERT INTO network_daily(server_id,day,rx,tx,v4,v6,partial) VALUES(?,?,?,?,?,?,?)
      ON CONFLICT(server_id,day) DO UPDATE SET rx=rx+excluded.rx,tx=tx+excluded.tx,v4=v4+excluded.v4,
      v6=v6+excluded.v6,partial=max(partial,excluded.partial)`)
      .run(id,day,rx,tx,v4,v6,Number(partial || (!old.complete && dayOf(last.ts)===day)));
    db.exec('COMMIT');
  } catch(e) { db.exec('ROLLBACK'); throw e; }
}

function overview(db,iso=new Date().toISOString()) {
  const day=dayOf(iso), first=day.slice(0,8)+'01';
  const result=new Map();
  for (const s of db.prepare('SELECT * FROM network_state').all()) {
    const sample=JSON.parse(s.sample || 'null');
    result.set(s.server_id,{day,ts:s.ts,devices:sample?.links.map(x=>x.name)||[],quota:s.quota,direction:s.direction,
      anchor_day:s.anchor_day>=first?s.anchor_day:null,anchor_used:s.anchor_used,anchor_total:s.anchor_total,
      today:null,month:{rx:0,tx:0,days:0,partial:false}});
  }
  for (const r of db.prepare('SELECT * FROM network_daily WHERE day BETWEEN ? AND ?').all(first,day)) {
    const u=result.get(r.server_id);
    if (!u) continue;
    if (r.day===day) u.today=r;
    u.month.days++;
    u.month.rx+=r.rx;
    u.month.tx+=r.tx;
    if (r.partial && (!u.anchor_day || r.day>u.anchor_day)) u.month.partial=true;
  }
  for (const u of result.values()) {
    const total=bill(u.month,u.direction);
    u.month.partial ||= u.month.days < Number(day.slice(-2)) && !u.anchor_day;
    u.used=u.anchor_day ? u.anchor_used+Math.max(0,total-u.anchor_total) : u.month.days ? total : null;
    u.remaining=u.quota && u.used!==null ? u.quota-u.used : null;
  }
  return result;
}

function setPlan(db,id,{quota,direction,used},iso=new Date().toISOString()) {
  if ((quota!==null && (!valid(quota) || !quota)) || !['rx','tx','both'].includes(direction) ||
      (used!==undefined && used!==null && !valid(used))) throw Error('请检查套餐额度、已用量和计费方向');
  const prev=overview(db,iso).get(id);
  const keep=used===undefined && prev?.direction===direction && prev.anchor_day;
  const calibrate=valid(used);
  db.prepare(`INSERT INTO network_state(server_id,quota,direction,anchor_day,anchor_used,anchor_total)
    VALUES(?,?,?,?,?,?) ON CONFLICT(server_id) DO UPDATE SET quota=excluded.quota,direction=excluded.direction,
    anchor_day=excluded.anchor_day,anchor_used=excluded.anchor_used,anchor_total=excluded.anchor_total`)
    .run(id,quota,direction,calibrate?dayOf(iso):keep||null,calibrate?used:keep?prev.anchor_used:null,
      calibrate?(prev?bill(prev.month,direction):0):keep?prev.anchor_total:null);
}
module.exports={record,overview,setPlan};
