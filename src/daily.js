'use strict';
// Each raw reading is a cumulative counter. The first reading is only a baseline.
const counters = ['in_bytes','out_bytes','be_in_bytes','be_out_bytes','sessions'];
const dayOf = ts => new Date(Date.parse(ts) + 8 * 3600000).toISOString().slice(0,10);
function missing(r) {
  return r.srv_total===0 && counters.every(k=>r[k]===0);
}
function delta(row, prev) {
  return counters.map(k => !prev ? 0 : row[k] >= prev[k] ? row[k] - prev[k] : row[k]);
}
// 仅在跨日漏采时估算。按累计比例取整再相减，各天字节之和严格等于增量。
function portions(from,to,reset=false) {
  const a=Date.parse(from), b=Date.parse(to);
  if (reset || !Number.isFinite(a) || b-a<=25000 || dayOf(from)===dayOf(to)) {
    return [{day:dayOf(to),take:n=>n,estimated:false}];
  }
  const parts=[];
  for(let t=a;t<b;) {
    const day=dayOf(new Date(t).toISOString());
    const end=Math.min(b,Date.parse(day+'T00:00:00+08:00')+86400000);
    const lo=t-a,hi=end-a;
    parts.push({day,estimated:true,take:n=>Math.round(n*(hi/(b-a)))-Math.round(n*(lo/(b-a)))});
    t=end;
  }
  return parts;
}
function record(db, row, prev) {
  const day = dayOf(row.ts);
  const coverage = !prev || Date.parse(row.ts)-Date.parse(prev.ts)>600000 ? 1 : 2;
  db.prepare(`INSERT INTO daily_stats
    (server_id,day,group_id,in_bytes,out_bytes,be_in_bytes,be_out_bytes,sessions,srv_up,srv_down,srv_total,samples,updated_at,coverage)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,1,?,?)
    ON CONFLICT(server_id,day) DO UPDATE SET
    in_bytes=in_bytes+excluded.in_bytes, out_bytes=out_bytes+excluded.out_bytes,
    be_in_bytes=be_in_bytes+excluded.be_in_bytes, be_out_bytes=be_out_bytes+excluded.be_out_bytes,
    sessions=sessions+excluded.sessions, srv_up=excluded.srv_up, srv_down=excluded.srv_down,
    srv_total=excluded.srv_total, samples=samples+1, updated_at=excluded.updated_at,
    coverage=CASE WHEN coverage=0 THEN 1 ELSE min(coverage,excluded.coverage) END`)
    .run(row.server_id,day,row.group_id,...delta(row,prev),row.srv_up,row.srv_down,row.srv_total,row.ts,coverage);
}

// -1 = legacy, 0 = no raw data, 1 = partial, 2 = all available with previous baseline.
function migrate(db) {
  if (!db.prepare('SELECT 1 FROM daily_stats WHERE coverage=-1 LIMIT 1').get()) return;
  db.exec('BEGIN IMMEDIATE');
  try {
    const days = new Map();
    for (const r of db.prepare('SELECT server_id,day,samples FROM daily_stats WHERE coverage=-1').all()) {
      days.set(r.server_id+'/'+r.day,{samples:r.samples,n:0,counts:counters.map(()=>0),coverage:2});
    }
    let prev;
    for (const r of db.prepare('SELECT * FROM server_stats ORDER BY server_id,id').iterate()) {
      if (prev && prev.server_id!==r.server_id) prev=null;
      const d=days.get(r.server_id+'/'+dayOf(r.ts));
      if (missing(r)) continue;
      if (d) {
        d.n++;
        if (!prev || Date.parse(r.ts)-Date.parse(prev.ts)>600000) d.coverage=1;
        delta(r,prev).forEach((v,i)=>d.counts[i]+=v);
      }
      prev=r;
    }
    const update=db.prepare(`UPDATE daily_stats SET in_bytes=?,out_bytes=?,be_in_bytes=?,be_out_bytes=?,sessions=?,coverage=?
      WHERE server_id=? AND day=? AND coverage=-1`);
    for (const [key,d] of days) {
      const coverage=!d.n ? 0 : d.samples!==d.n ? 1 : d.coverage;
      update.run(...d.counts,coverage,key.slice(0,-11),key.slice(-10));
    }
    db.exec('COMMIT');
  } catch(e) { db.exec('ROLLBACK'); throw e; }
}
// Keep prior daily rows for history. On the cutover day start a fresh baseline
// for the narrower backend set. Older rows are explicitly marked as legacy.
function record443(db,row,prev,stats) {
  if (stats.entrance_status==='unknown') return;
  const day=dayOf(row.ts);
  const old=db.prepare('SELECT scope443 FROM daily_stats WHERE server_id=? AND day=?').get(row.server_id,day);
  if (old && !old.scope443) {
    db.prepare('INSERT OR IGNORE INTO daily_pre443 SELECT * FROM daily_stats WHERE server_id=? AND day=?').run(row.server_id,day);
    db.prepare('DELETE FROM daily_stats WHERE server_id=? AND day=?').run(row.server_id,day);
    prev=null;
  }
  const parts=portions(prev?.ts,row.ts,row.reset || counters.slice(0,4).some(k=>row[k]<prev?.[k]));
  if (parts[0].estimated) {
    const diffs=delta(row,prev);
    for(const part of parts) {
      const fields=Object.fromEntries(counters.map((k,i)=>[k,part.take(diffs[i])]));
      const ts=part.day===day?row.ts:part.day+'T15:59:59.999Z';
      const existing=db.prepare('SELECT scope443 FROM daily_stats WHERE server_id=? AND day=?').get(row.server_id,part.day);
      if (existing && !existing.scope443) {
        db.prepare('INSERT OR IGNORE INTO daily_pre443 SELECT * FROM daily_stats WHERE server_id=? AND day=?').run(row.server_id,part.day);
        db.prepare('DELETE FROM daily_stats WHERE server_id=? AND day=?').run(row.server_id,part.day);
      }
      record(db,{...row,...fields,ts},Object.fromEntries(counters.map(k=>[k,0])));
      db.prepare('UPDATE daily_stats SET coverage=1,scope443=1 WHERE server_id=? AND day=?').run(row.server_id,part.day);
    }
    return;
  }
  record(db,row,prev);
  const scope=stats.entrance_status==='exact' && stats.backend_status==='exact' ? 2 : 1;
  db.prepare('UPDATE daily_stats SET scope443=? WHERE server_id=? AND day=?')
    .run(old?.scope443===1?1:scope,row.server_id,day);
}
module.exports={portions,record443,record,migrate,dayOf,delta,missing};
