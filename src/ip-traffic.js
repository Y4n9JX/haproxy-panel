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
    if(i===lines.length || SECTION.test(line)) {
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

const TABLE = 'hp_panel_dst443';
const SECTION = /^(global|defaults|frontend|listen|backend|peers|resolvers|userlist|program|cache|ring|mailers|log-forward|http-errors|fcgi-app|traces|acme)(?:\s|$)/;
const TRACK = /^tcp-request connection track-sc([012]) dst table hp_panel_dst443(?: if \{\s*dst_port 443\s*\})?$/;

function ports(line) {
  const bind = line.match(/^bind (\S+)/);
  if (!bind) return [];
  return bind[1].split(',').map(address => {
    const m = address.match(/:(\d+)(?:-(\d+))?$/);
    if (!m) return 'other';
    const first = Number(m[1]), last = Number(m[2] || m[1]);
    if (first === 443 && last === 443) return '443';
    return first <= 443 && last >= 443 ? 'mixed' : 'other';
  });
}

function conflict(n, reason) {
  throw new Error('443 统计配置冲突（' + TABLE + '，第 ' + (n+1) + ' 行）：' + reason);
}

function checkTable(section) {
  const tables = section.body.filter(e => e.code.startsWith('stick-table '));
  if (tables.length !== 1) conflict(section.index, '统计 backend 必须有且仅有一条 stick-table');
  const {code, index} = tables[0];
  const stores = code.match(/\bstore (\S+)/)?.[1].split(',') || [];
  const size = code.match(/\bsize (\d+)([kK]?)(?: |$)/);
  const capacity = size && Number(size[1]) * (size[2] ? 1024 : 1);
  if (!/\btype ipv6\b/.test(code) || !capacity || capacity > 4096 ||
      !stores.includes('bytes_in_cnt') || !stores.includes('bytes_out_cnt')) {
    conflict(index, '统计表需要 type ipv6、容量不超过 4096，并同时记录 bytes_in_cnt 和 bytes_out_cnt');
  }
  if (section.body.some(e => /^(?:server|server-template|mode (?!tcp$))/.test(e.code))) {
    conflict(section.index, '统计表名称已用于其他后端，请为业务后端改名');
  }
}

// Work on the rendered configuration, including server-specific additions.
// Keep the original lines so a second render cannot create a spurious reload.
function instrument(content) {
  const lines = content.split('\n');
  const sections = [];
  let section = {body: []};
  const refs = [];
  const used = new Set();
  lines.forEach((raw,index) => {
    const code = raw.split('#',1)[0].trim().replace(/\s+/g,' ');
    if (!code) return;
    const header = code.match(SECTION);
    if (header) {
      section = {kind:header[1], name:code.split(' ')[1], index, body:[]};
      sections.push(section);
    } else {
      section.body.push({code,index});
    }
    if (/\bhp_panel_dst443\b/.test(code)) refs.push({section,code,index});
    if (!TRACK.test(code)) {
      for (const m of code.matchAll(/\b(?:track-sc([012])\b|sc([012])_)/g)) used.add(m[1] || m[2]);
    }
  });
  const inputs = sections.filter(s => s.kind === 'frontend' || s.kind === 'listen');
  for (const input of inputs) input.ports = input.body.flatMap(e => ports(e.code));
  const targets = inputs.filter(s => s.ports.some(p => p !== 'other'));
  if (!targets.length) return content;

  let table;
  for (const {section:s,code,index} of refs) {
    if (s.index === index && s.kind === 'backend' && s.name === TABLE) {
      if (table) conflict(index, '重复定义统计 backend');
      table = s;
      continue;
    }
    const match = code.match(TRACK);
    if (!match || !targets.includes(s)) conflict(index, '表名被占用或跟踪规则不兼容，需要按入口目标地址 dst 统计 443');
    if (s.track) conflict(index, '入口 ' + s.name + ' 重复跟踪同一张统计表');
    if (!code.includes(' if ') && s.ports.some(p => p !== '443')) {
      conflict(index, '混合端口入口必须限制为 if { dst_port 443 }');
    }
    if (s.body.some(e => !TRACK.test(e.code) && e.code.includes('track-sc' + match[1] + ' '))) {
      conflict(index, '入口 ' + s.name + ' 的 track-sc' + match[1] + ' 已被其他规则使用');
    }
    s.track = match[1];
    // The existing agent detects the literal string "table hp_panel_dst443".
    lines[index] = lines[index].replace(/\btable[ \t]+hp_panel_dst443\b/, 'table ' + TABLE);
  }
  if (table) checkTable(table);
  const slot = ['2','1','0'].find(i => !used.has(i));
  for (const s of targets.reverse()) {
    if (s.track !== undefined) continue;
    if (slot === undefined) conflict(s.index, '没有空闲的 HAProxy 连接跟踪槽位');
    lines.splice(s.index+1, 0, '    tcp-request connection track-sc' + slot + ' dst table ' + TABLE + ' if { dst_port 443 }');
  }
  const result = continuous(lines.join('\n'));
  return table ? result : result + '\nbackend hp_panel_dst443\n    mode tcp\n    stick-table type ipv6 size 4k store bytes_in_cnt,bytes_out_cnt\n';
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
