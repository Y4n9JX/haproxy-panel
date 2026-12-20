'use strict';
const { isIP } = require('node:net');
const { dayOf } = require('./daily');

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
  return lines.join('\n') + '\nbackend hp_panel_dst443\n    mode tcp\n    stick-table type ipv6 size 4k store bytes_in_cnt,bytes_out_cnt\n';
}

function valid(d) {
  return d && ['ok','full'].includes(d.status) && Array.isArray(d.rows) && d.rows.length<=4096;
}
function record(db, server, data, ts) {
  if (!valid(data)) return;
  let prev;
  try { prev = JSON.parse(server.stats_json || '{}')?.destinations; } catch { /* first baseline */ }
  const before = new Map(valid(prev) && prev.pid===data.pid ? prev.rows.filter(r=>r && isIP(r.ip)).map(r=>[r.ip,r]) : []);
  const hasBaseline = valid(prev);
  const insert = db.prepare(`INSERT INTO ip_traffic_daily(server_id,day,ip,family,in_bytes,out_bytes,updated_at)
    VALUES(?,?,?,?,?,?,?) ON CONFLICT(server_id,day,ip) DO UPDATE SET
    in_bytes=in_bytes+excluded.in_bytes,out_bytes=out_bytes+excluded.out_bytes,updated_at=excluded.updated_at`);
  const seen = new Set();
  const bytes={4:0,6:0};
  for (const row of data.rows) {
    if (!row || !isIP(row.ip) || seen.has(row.ip) ||
        ![row.in_bytes,row.out_bytes].every(v=>Number.isSafeInteger(v) && v>=0)) continue;
    seen.add(row.ip);
    const last = before.get(row.ip);
    const diff = key => !hasBaseline ? 0 : last && row[key]>=last[key] ? row[key]-last[key] : row[key];
    bytes[isIP(row.ip)]+=diff('in_bytes');
    insert.run(server.id,dayOf(ts),row.ip,isIP(row.ip),diff('in_bytes'),diff('out_bytes'),ts);
  }
  if (hasBaseline) {
    const gap = !server.stats_at || Date.parse(ts)-Date.parse(server.stats_at)>600000;
    db.prepare(`INSERT INTO split443(server_id,day,v4,v6,partial) VALUES(?,?,?,?,?)
      ON CONFLICT(server_id,day) DO UPDATE SET v4=v4+excluded.v4,v6=v6+excluded.v6,
      partial=max(partial,excluded.partial)`)
      .run(server.id,dayOf(ts),bytes[4],bytes[6],Number(gap || prev.pid!==data.pid ||
        data.status!=='ok' || prev.status!=='ok' || !prev.baseline_ready && dayOf(server.stats_at || ts)===dayOf(ts)));
  }
}

function recordBackends(db,id,stats,previous,ts) {
  if (!stats.backend_status || !previous?.backend_status) return;
  const select = st => {
    const names=new Set(st.backend_names || []);
    return new Map((st.backends||[]).filter(b=>names.has(b.name) &&
      [b.bin,b.bout].every(n=>Number.isSafeInteger(n) && n>=0)).map(b=>[b.name,b]));
  };
  const before=select(previous);
  const insert=db.prepare(`INSERT INTO backend443(server_id,day,name,bytes) VALUES(?,?,?,?)
    ON CONFLICT(server_id,day,name) DO UPDATE SET bytes=bytes+excluded.bytes`);
  const restarted=stats.destinations?.pid && previous.destinations?.pid &&
    stats.destinations.pid!==previous.destinations.pid;
  for(const [name,b] of select(stats)) {
    const old=before.get(name);
    if (!old) continue;
    const diff=k=>restarted || b[k]<old[k] ? b[k] : b[k]-old[k];
    insert.run(id,dayOf(ts),name,diff('bin')+diff('bout'));
  }
}

function report(db,days=1,id='',iso=new Date().toISOString()) {
  const end=dayOf(iso),start=dayOf(new Date(Date.parse(iso)-(days-1)*86400000).toISOString());
  const where=`WHERE day BETWEEN ? AND ? AND (?='' OR server_id=?)`;
  const args=[start,end,id,id];
  const daily=db.prepare(`SELECT day,sum(v4) v4,sum(v6) v6,count(*) nodes,max(partial) partial
    FROM split443 ${where} GROUP BY day ORDER BY day DESC`).all(...args);
  const backends=db.prepare(`SELECT name,sum(bytes) bytes,count(distinct server_id) nodes
    FROM backend443 ${where} GROUP BY name ORDER BY bytes DESC,name`).all(...args);
  const totals=db.prepare(`SELECT day,sum(bytes) bytes FROM backend443 ${where} GROUP BY day ORDER BY day DESC`).all(...args);
  return {daily,backends,totals};
}

function summary(db, days, serverId='') {
  const start = dayOf(new Date(Date.now()-(days-1)*86400000).toISOString());
  return db.prepare(`SELECT d.server_id,s.name server_name,ip,family,sum(in_bytes) in_bytes,
    sum(out_bytes) out_bytes,max(d.updated_at) updated_at
    FROM ip_traffic_daily d JOIN servers s ON s.id=d.server_id
    WHERE day>=? AND (?='' OR d.server_id=?) GROUP BY d.server_id,ip
    ORDER BY sum(in_bytes+out_bytes) DESC,s.name,ip`).all(start,serverId,serverId);
}
module.exports = { instrument, record, summary, report, recordBackends, valid };
