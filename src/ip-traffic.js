'use strict';
const { isIP } = require('node:net');
const { dayOf, portions } = require('./daily');

// Only edit the frontends/listens that contain our 443 counter rule.
function continuous(content) {
  const lines=content.split('\n');
  let start=-1, tracked=false, enabled=false;
  const insert=[];
  for(let i=0;i<=lines.length;i++) {
    const line=(lines[i]||'').split('#')[0].trim();
    if(i===lines.length || /^(?:global|defaults|frontend|listen|backend|peers|resolvers|userlist|program|cache|ring|mailers|log-forward)\b/i.test(line)) {
      if(start>=0 && tracked && !enabled) insert.push(start+1);
      start=/^(frontend|listen)\s/i.test(line)?i:-1;
      tracked=false; enabled=false;
    }
    if(/\btable\s+hp_panel_dst443\b/.test(line)) tracked=true;
    if(/^(?:no\s+)?option\s+contstats\b/i.test(line)) enabled=true;
  }
  for(const index of insert.reverse()) lines.splice(index,0,'    option contstats');
  return lines.join('\n');
}

function instrument(content) {
  if (/\bhp_panel_dst443\b/.test(content.replace(/#.*$/gm, ''))) {
    throw new Error('模板已使用 hp_panel_dst443，请先移除重复的统计配置');
  }
  const code = content.replace(/#.*$/gm, '');
  const slot = [2,1,0].find(i => !new RegExp(`\\b(?:track-sc${i}|sc${i}_)`,'i').test(code));
  if (slot === undefined) throw new Error('没有空闲的 HAProxy 连接跟踪槽位，无法按 IP 统计');
  const lines = content.split('\n');
  let start = -1;
  const inserts = new Set();
  for (let n=0; n<lines.length; n++) {
    const line = lines[n].split('#')[0].trim();
    if (/^(?:global|defaults|frontend|listen|backend|peers|resolvers|userlist|program|cache|ring|mailers|log-forward)\b/i.test(line)) {
      start = /^(frontend|listen)\s/i.test(line) ? n : -1;
    }
    if (start < 0) continue;
    const bind = line.match(/^bind\s+(\S+)/i);
    if (!bind) continue;
    for (const address of bind[1].split(',')) {
      const m = address.match(/:(\d+)(?:-(\d+))?$/);
      if (m && +m[1] <= 443 && +(m[2] || m[1]) >= 443) inserts.add(start);
    }
  }
  if (!inserts.size) throw new Error('按 IP 统计需要 frontend 或 listen 中的 443 监听地址');
  for (const index of [...inserts].reverse()) {
    lines.splice(index+1,0,`    tcp-request connection track-sc${slot} dst table hp_panel_dst443 if { dst_port 443 }`);
  }
  return continuous(lines.join('\n')) + '\nbackend hp_panel_dst443\n    mode tcp\n    stick-table type ipv6 size 4k store bytes_in_cnt,bytes_out_cnt\n';
}

function valid(d) {
  if (!d || !['ok','full'].includes(d.status) || !Array.isArray(d.rows) || d.rows.length>4096) return false;
  const seen=new Set();
  for (const row of d.rows) {
    if (!row || !isIP(row.ip) || seen.has(row.ip) ||
        ![row.in_bytes,row.out_bytes].every(v=>Number.isSafeInteger(v) && v>=0)) return false;
    seen.add(row.ip);
  }
  return true;
}
function record(db, server, data, ts, prev) {
  if (!valid(data)) return;
  if (prev===undefined) try { prev = JSON.parse(server.stats_json || '{}')?.destinations; } catch { /* first baseline */ }
  const before = new Map(valid(prev) && prev.pid===data.pid ? prev.rows.filter(r=>r && isIP(r.ip)).map(r=>[r.ip,r]) : []);
  const hasBaseline = valid(prev);
  const insert = db.prepare(`INSERT INTO ip_traffic_daily(server_id,day,ip,family,in_bytes,out_bytes,updated_at)
    VALUES(?,?,?,?,?,?,?) ON CONFLICT(server_id,day,ip) DO UPDATE SET
    in_bytes=in_bytes+excluded.in_bytes,out_bytes=out_bytes+excluded.out_bytes,updated_at=excluded.updated_at`);
  const reset=hasBaseline && (prev.pid!==data.pid || data.rows.some(r=>{
    const old=before.get(r.ip);
    return old && (r.in_bytes<old.in_bytes || r.out_bytes<old.out_bytes);
  }));
  const parts=portions(server.stats_at,ts,!hasBaseline || reset);
  const totals=[0,0];
  for (const part of parts) {
    const up={4:0,6:0},down={4:0,6:0};
    for (const row of data.rows) {
      const last = before.get(row.ip);
      const diff = key => !hasBaseline ? 0 : last && row[key]>=last[key] ? row[key]-last[key] : row[key];
      const family=isIP(row.ip), upload=part.take(diff('in_bytes')), download=part.take(diff('out_bytes'));
      up[family]+=upload;
      down[family]+=download;
      insert.run(server.id,part.day,row.ip,family,upload,download,ts);
    }
    if (!hasBaseline) continue;
    totals[0]+=up[4]+up[6];
    totals[1]+=down[4]+down[6];
    const gap = !server.stats_at || part.estimated || Date.parse(ts)-Date.parse(server.stats_at)>600000;
    db.prepare(`INSERT INTO split443(server_id,group_id,day,v4,v6,v4_down,v6_down,partial,estimated) VALUES(?,?,?,?,?,?,?,?,?)
      ON CONFLICT(server_id,group_id,day) DO UPDATE SET v4=v4+excluded.v4,v6=v6+excluded.v6,
      v4_down=v4_down+excluded.v4_down,v6_down=v6_down+excluded.v6_down,partial=max(partial,excluded.partial),
      estimated=max(estimated,excluded.estimated)`)
      .run(server.id,server.group_id ?? db.prepare('SELECT group_id FROM servers WHERE id=?').get(server.id).group_id,part.day,up[4],up[6],down[4],down[6],Number(gap || reset ||
        data.status!=='ok' || prev.status!=='ok' || !prev.baseline_ready && dayOf(server.stats_at || ts)===part.day),Number(part.estimated));
  }
  return hasBaseline && !reset ? totals : null;
}

// Pending exact frontend deltas are discarded when the IP table recovers in
// the same worker. Only commit them as unclassified when that worker is gone.
function pendingIP(db,srv,baseline,prev,row,stats,changed,restarted) {
  const pending=baseline.pending || [];
  if (restarted && pending.length) {
    const save=db.prepare(`INSERT INTO split443
      (server_id,group_id,day,v4,v6,partial,ip_gap,unknown_up,unknown_down,estimated)
      VALUES(?,?,?,0,0,1,1,?,?,?) ON CONFLICT(server_id,group_id,day) DO UPDATE SET
      partial=1,ip_gap=1,unknown_up=unknown_up+excluded.unknown_up,
      unknown_down=unknown_down+excluded.unknown_down,estimated=max(estimated,excluded.estimated)`);
    for(const p of pending) save.run(srv.id,p.group,p.day,p.up,p.down,p.estimated);
    pending.length=0;
  }
  if(valid(stats.destinations)) return {destinations:stats.destinations,ts:row.ts};
  if(!valid(baseline.destinations)) return baseline;
  const exact=prev && !changed && stats.entrance_status==='exact';
  const diff=k=>!exact?0:restarted?row[k]:Math.max(0,row[k]-prev[k]);
  for(const part of portions(prev?.ts,row.ts,restarted)) {
    let p=pending.find(x=>x.group===srv.group_id && x.day===part.day);
    if(!p) {
      p={group:srv.group_id,day:part.day,up:0,down:0,estimated:0};
      pending.push(p);
    }
    p.up+=part.take(diff('in_bytes'));
    p.down+=part.take(diff('out_bytes'));
    if(part.estimated) p.estimated=1;
  }
  return {...baseline,pending};
}

function recordBackends(db,id,stats,previous,ts,groupId,priorTs,restarted) {
  if (!stats.backend_status || !previous?.backend_status) return;
  const select = st => {
    const names=new Set(st.backend_names || []);
    return new Map((st.backends||[]).filter(b=>names.has(b.name) &&
      [b.bin,b.bout].every(n=>Number.isSafeInteger(n) && n>=0)).map(b=>[b.name,b]));
  };
  const before=select(previous);
  const insert=db.prepare(`INSERT INTO backend443(server_id,group_id,day,name,bytes,upload,download,estimated) VALUES(?,?,?,?,?,?,?,?)
    ON CONFLICT(server_id,group_id,day,name) DO UPDATE SET bytes=bytes+excluded.bytes,
    upload=coalesce(upload,0)+excluded.upload,download=coalesce(download,0)+excluded.download,estimated=max(estimated,excluded.estimated)`);
  for(const [name,b] of select(stats)) {
    const old=before.get(name);
    if (!old) continue;
    const diff=k=>restarted || b[k]<old[k] ? b[k] : b[k]-old[k];
    const upload=diff('bin'),download=diff('bout');
    for (const part of portions(priorTs,ts,restarted || b.bin<old.bin || b.bout<old.bout)) {
      const u=part.take(upload),d=part.take(download);
      insert.run(id,groupId,part.day,name,u+d,u,d,Number(part.estimated));
    }
  }
}

const entranceSums=`sum(unknown_up) unknown_up,sum(unknown_down) unknown_down,max(ip_gap) ip_gap,sum(v4) v4,sum(v6) v6,sum(v4_down) v4_down,sum(v6_down) v6_down,
  max(estimated) estimated,max(down_partial) down_partial,max(partial) partial`;
const backendSums=`max(estimated) estimated,sum(bytes) bytes,sum(upload) upload,sum(download) download,
  sum(bytes-coalesce(upload,0)-coalesce(download,0)) unsplit`;

function report(db,days=1,id='',iso=new Date().toISOString(),group='') {
  const end=dayOf(iso),start=dayOf(new Date(Date.parse(iso)-(days-1)*86400000).toISOString());
  const where=`WHERE day BETWEEN ? AND ? AND (?='' OR server_id=?) AND (?='' OR group_id=?)`;
  const args=[start,end,id,id,group,group];
  const daily=db.prepare(`SELECT day,${entranceSums},count(distinct server_id) nodes
    FROM history_split443 ${where} GROUP BY day ORDER BY day DESC`).all(...args);
  const backends=db.prepare(`SELECT group_id,coalesce((SELECT name FROM groups WHERE id=history_backend443.group_id),
    (SELECT name||'（已删除）' FROM retired_groups WHERE id=history_backend443.group_id)) group_name,name,${backendSums},count(distinct server_id) nodes
    FROM history_backend443 ${where} GROUP BY group_id,name ORDER BY bytes DESC,group_id,name`).all(...args);
  const totals=db.prepare(`SELECT day,${backendSums} FROM history_backend443 ${where} GROUP BY day ORDER BY day DESC`).all(...args);
  const checks=db.prepare(`SELECT s.id,s.name,s.group_id,c.sampled_at,c.received_at,c.audit
    FROM traffic_cursor c JOIN servers s ON s.id=c.server_id
    WHERE (?='' OR s.id=?) AND (?='' OR s.group_id=?) ORDER BY s.name`)
    .all(id,id,group,group).map(r=>({...r,audit:JSON.parse(r.audit||'null')}));
  return {daily,backends,totals,checks};
}

function summary(db, days, serverId='') {
  const start = dayOf(new Date(Date.now()-(days-1)*86400000).toISOString());
  return db.prepare(`SELECT d.server_id,coalesce(s.name,r.name||'（已删除）') server_name,ip,family,sum(in_bytes) in_bytes,
    sum(out_bytes) out_bytes,max(d.updated_at) updated_at
    FROM history_ip_traffic_daily d LEFT JOIN servers s ON s.id=d.server_id LEFT JOIN retired_servers r ON r.id=d.server_id
    WHERE day>=? AND (?='' OR d.server_id=?) GROUP BY d.server_id,ip
    ORDER BY sum(in_bytes+out_bytes) DESC,s.name,ip`).all(start,serverId,serverId);
}
module.exports = { pendingIP, entranceSums, backendSums, continuous, instrument, record, summary, report, recordBackends, valid };
