/**
 * 归一化 agent 上报的 stats。
 *
 * 背景：haproxy 对**未配置健康检查**（server 行没有 check 选项）的后端，
 * stats 的 status 字段输出 "no check"，既没有 UP 也没有 DOWN。
 * 老版本 agent 只把含 "UP" 的状态计为在线，导致这类机器整体显示 0/N（实际转发正常）。
 *
 * 这里在面板端再兜一层：把 "no check" 的 server 归一化为在线，
 * 并重算 srv_up / srv_down 及各 backend 的计数。
 * 这样即使目标机上的 agent 版本较旧，面板也能给出正确的健康度。
 */
function normalizeStats(stats) {
  if (!stats || typeof stats !== 'object') return stats;
  const isNoCheck = (st) => /no\s*check/i.test(String(st || ''));

  const backends = Array.isArray(stats.backends) ? stats.backends : null;
  if (!backends) return stats;

  let up = 0, down = 0, total = 0;
  for (const b of backends) {
    const servers = Array.isArray(b.servers) ? b.servers : [];
    let bUp = 0, bDown = 0;
    for (const sv of servers) {
      const st = String(sv.status || '');
      const hard = st.indexOf('DOWN') !== -1 || st.indexOf('MAINT') !== -1 || st.indexOf('NOLB') !== -1;
      if (isNoCheck(st)) {
        // 未配置健康检查：没有 UP/DOWN 概念，非硬故障即视为在线
        if (!hard) { bUp++; up++; } else { bDown++; down++; }
      } else {
        if (st.indexOf('UP') !== -1 && !hard) { bUp++; up++; }
        else if (hard) { bDown++; down++; }
      }
      total++;
    }
    b.srv_up = bUp;
    b.srv_down = bDown;
    b.srv_total = servers.length;
  }

  stats.srv_up = up;
  stats.srv_down = down;
  stats.srv_total = total;
  return stats;
}

/**
 * 探针模式核心：中心端。
 *
 * 与「中心 SSH 登录被管机」相反，这里是被管机上的 agent 主动连接中心：
 *   1. register : agent 携带本机信息 + 现有 haproxy.cfg 全文注册
 *   2. poll     : agent 周期性地来领取任务
 *   3. task     : agent 回传任务执行结果
 *
 * 中心不需要被管机的 SSH 密码，也不需要能主动连入被管机端口。
 */
const crypto = require('node:crypto');
const { db, uid, now, parseJson } = require('./db');
const { logSync } = require('./log');
const scheduler = require('./scheduler');

const TASK_TIMEOUT_MS = Number(process.env.PROBE_TASK_TIMEOUT_MS || 5 * 60 * 1000);
const INSTALL_TOKEN_TTL_MINUTES = 120;
const INSTALL_TOKEN_BYTES = 24;
// 组级安装令牌：一条命令可在同一分组的任意多台机器上复用
const GROUP_TOKEN_TTL_MINUTES = Number(process.env.GROUP_TOKEN_TTL_MINUTES || 7 * 24 * 60);
const GROUP_TOKEN_BYTES = 24;

/** 生成/获取某台服务器的探针凭据 */
function ensureProbeKey(serverId) {
  const s = db.prepare('SELECT probe_key FROM servers WHERE id = ?').get(serverId);
  if (!s) throw new Error('server not found');
  if (s.probe_key) return s.probe_key;
  const key = crypto.randomBytes(32).toString('hex');
  db.prepare('UPDATE servers SET probe_key = ?, updated_at = ? WHERE id = ?').run(key, now(), serverId);
  return key;
}

function findByProbeKey(key) {
  if (!key) return null;
  return db.prepare('SELECT * FROM servers WHERE probe_key = ?').get(String(key));
}

/**
 * agent 注册：绑定 agent 信息，并接收首次上报的现有配置。
 *
 * 两种入参：
 *  - install_token : 面板生成的「一次性安装 Token」，仅能消费一次，且绑定到指定 server_id
 *  - probe_key     : 面板签发的正式探针凭据
 */
function normalizeIp(ip) {
  let v = String(ip || '').trim();
  if (!v) return '';
  if (v.startsWith('::ffff:')) v = v.slice(7);
  if (v === '::1') v = '127.0.0.1';
  v = v.replace(/^\[|\]$/g, '');
  return v;
}

function isPrivateIp(ip) {
  const v = String(ip || '').trim();
  if (!v) return true;
  if (v === '127.0.0.1' || v === '::1') return true;
  if (/^10\./.test(v)) return true;
  if (/^192\.168\./.test(v)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(v)) return true;
  if (/^169\.254\./.test(v)) return true;
  if (/^f[cd][0-9a-f]{2}:/i.test(v)) return true;
  if (/^fe80:/i.test(v)) return true;
  return false;
}

function register({ install_token, group_token, probe_key, hostname, platform, agent_version, haproxy_version, config_path, service_name, config_content, machine_id, host_ip, remote_ip }) {
  let server = null;
  let consumed = null;

  // 真实来源 IP（面板看到的客户端公网地址）优先于 agent 自报 IP
  const remote = normalizeIp(remote_ip);
  const reported = normalizeIp(host_ip);
  // 注意：绝不能在两者都是私网/回环时兜底采用它们。
  // 面板机自身的 agent 用 --panel http://127.0.0.1:8787 连接，
  // 兜底逻辑会把 host 写成 127.0.0.1，导致面板再也连不回这台机器。
  // 没有可用的公网地址时保持 host 原样不动。
  const effectiveHostIp = (remote && !isPrivateIp(remote)) ? remote
    : (reported && !isPrivateIp(reported) ? reported : '');

  if (group_token) {
    // 组级令牌：在同组内可被多台机器复用，Agent 自动建档
    consumed = consumeGroupToken(group_token, { hostname, machine_id, host_ip: effectiveHostIp });
    if (!consumed) {
      const err = new Error('组安装 Token 无效或已过期（请到面板分组页重新生成）');
      err.status = 401;
      throw err;
    }
    server = consumed.server;
  } else if (install_token) {
    consumed = consumeInstallToken(install_token);
    if (!consumed) {
      const err = new Error('安装 Token 无效或已过期（Token 与服务器绑定，不能跨服务器复用）');
      err.status = 401;
      throw err;
    }
    server = consumed.server;
  } else {
    server = findByProbeKey(probe_key);
    if (!server) {
      const err = new Error('探针凭据无效（probe_key 不匹配）');
      err.status = 401;
      throw err;
    }
  }

  const info = {
    hostname: hostname || '',
    machine_id: machine_id || '',
    host_ip: effectiveHostIp,
    platform: platform || '',
    haproxy_version: haproxy_version || '',
    config_path: config_path || server.config_path,
    service_name: service_name || server.service_name,
  };
  db.prepare(`UPDATE servers SET last_seen = ?, agent_status = ?, agent_info = ?, agent_version = ?,
              config_path = ?, service_name = ?, updated_at = ? WHERE id = ?`)
    .run(now(), 'online', JSON.stringify(info), agent_version || '', info.config_path, info.service_name, now(), server.id);
  // 组级令牌建档的机器：记录 host / machine_id，便于再次装机时命中同一条记录
  if (machine_id) db.prepare('UPDATE servers SET machine_id = ? WHERE id = ?').run(String(machine_id), server.id);
  if (effectiveHostIp) {
    // 探针自管机器：以 agent 上报的 IP 为准（重装/换 IP 后可自动纠正）
    const isProbeMode = (server.management_mode || 'probe') === 'probe';
    const prevHost = server.host || '';
    let changed = false;
    if (consumed && consumed.viaGroup) {
      db.prepare('UPDATE servers SET host = ? WHERE id = ? AND (host IS NULL OR host = ? OR auto_managed = 1)')
        .run(String(effectiveHostIp), server.id, '');
      changed = String(prevHost) !== String(effectiveHostIp);
    } else if (isProbeMode) {
      // 探针模式下 host 仅代表本机地址（探针不走 SSH），以 agent 上报值为准
      db.prepare('UPDATE servers SET host = ?, updated_at = ? WHERE id = ? AND management_mode = \'probe\'')
        .run(String(effectiveHostIp), now(), server.id);
      changed = String(prevHost) !== String(effectiveHostIp);
    }
    // 记录 IP 变化（agent 重装/换 IP 后回溯用）
    if (changed) {
      console.log('[probe] 注册时 IP 变化：' + server.id + ' ' + (prevHost || '(空)') + ' -> ' + effectiveHostIp);
      try {
        db.prepare('INSERT INTO sync_logs (server_id,server_name,group_id,action,status,message,changes,created_at) VALUES (?,?,?,?,?,?,?,?)')
          .run(server.id, server.name || '', server.group_id || '', 'ip-change', 'ok',
            'IP 自动更新: ' + (prevHost || '(空)') + ' -> ' + effectiveHostIp, '{}', now());
      } catch (e) { /* 审计写入失败不影响注册 */ }
    }
  }

  // 上报的现有 haproxy 配置全文入库 —— 这就是「添加服务器后自动读取现成配置」
  let configStored = false;
  const content = typeof config_content === 'string' ? config_content : '';
  if (content.trim()) {
    db.prepare('UPDATE servers SET last_config = ?, last_config_at = ?, updated_at = ? WHERE id = ?')
      .run(content, now(), now(), server.id);
    configStored = true;
  }

  const fresh = db.prepare('SELECT * FROM servers WHERE id = ?').get(server.id);
  return {
    server: fresh,
    agent_info: info,
    config_content: content,
    config_stored: configStored,
    probe_key: fresh.probe_key,
    registered_via: consumed ? (consumed.viaGroup ? 'group_token' : 'install_token') : 'probe_key',
  };
}

/**
 * 签发一次性安装 Token。
 * Token 只以哈希形式落库，明文只在签发时返回一次。
 */
function createInstallToken(serverId, panelUrl = '', ttlMinutes = INSTALL_TOKEN_TTL_MINUTES) {
  const s = db.prepare('SELECT id,name FROM servers WHERE id = ?').get(serverId);
  if (!s) {
    const err = new Error('server not found');
    err.status = 404;
    throw err;
  }
  const token = crypto.randomBytes(INSTALL_TOKEN_BYTES).toString('hex');
  const tokenHash = hashToken(token);
  const expires = new Date(Date.now() + ttlMinutes * 60 * 1000).toISOString();
  db.prepare(`INSERT INTO probe_installs (id,server_id,token_hash,panel_url,created_at,expires_at,used_at)
              VALUES (?,?,?,?,?,?,NULL)`)
    .run(uid(), serverId, tokenHash, String(panelUrl || ''), now(), expires);
  // 同时确保该服务器有正式探针凭据
  ensureProbeKey(serverId);
  return {
    token,
    server_id: serverId,
    server_name: s.name,
    panel_url: String(panelUrl || ''),
    expires_at: expires,
    ttl_minutes: ttlMinutes,
  };
}

/** 消费安装 Token：一次性，绑定 server_id，过期无效 */
function consumeInstallToken(token) {
  const t = String(token || '').trim();
  if (!t) return null;
  const row = db.prepare('SELECT * FROM probe_installs WHERE token_hash = ?').get(hashToken(t));
  if (!row) return null;
  if (row.expires_at && new Date(row.expires_at).getTime() < Date.now()) return null; // 已过期
  const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(row.server_id);
  if (!server) return null;
  // Token 与 server_id 绑定，重复注册同一台机器是幂等操作，允许重放
  // （否则首次响应丢包/agent 崩溃后，重跑同一 token 会必然 401）
  if (!row.used_at) {
    db.prepare('UPDATE probe_installs SET used_at = ? WHERE id = ? AND used_at IS NULL')
      .run(now(), row.id);
  }
  return { server, install: db.prepare('SELECT * FROM probe_installs WHERE id = ?').get(row.id) };
}

/** Token 哈希（sha256） */
function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

/** 列出某服务器尚未使用 / 已使用的安装 Token（不返回明文） */
function listInstallTokens(serverId) {
  return db.prepare('SELECT id,server_id,panel_url,created_at,expires_at,used_at FROM probe_installs WHERE server_id = ? ORDER BY created_at DESC')
    .all(serverId);
}

/** 创建任务 */
function createTask(serverId, kind, payload = {}) {
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
  if (!s) throw new Error('server not found');
  const id = uid();
  db.prepare(`INSERT INTO probe_tasks (id,server_id,server_name,group_id,kind,payload,status,created_at,updated_at)
              VALUES (?,?,?,?,?,?,'pending',?,?)`)
    .run(id, serverId, s.name, s.group_id, kind, JSON.stringify(payload || {}), now(), now());
  return db.prepare('SELECT * FROM probe_tasks WHERE id = ?').get(id);
}

/**
 * 全局清理超时任务：把过期且仍处于 pending/running 的任务标记为 timeout。
 * 与具体服务器无关，任何一次 agent 轮询或面板侧调用都会触发。
 */
function cleanupStaleTasks() {
  const stale = db.prepare("SELECT * FROM probe_tasks WHERE status IN ('pending','running') AND created_at < ?")
    .all(new Date(Date.now() - TASK_TIMEOUT_MS).toISOString());
  for (const t of stale) {
    db.prepare("UPDATE probe_tasks SET status = 'timeout', error = ?, updated_at = ? WHERE id = ?")
      .run('任务超时未回传', now(), t.id);
  }
  return stale.length;
}

/**
 * agent 领取任务。
 * 返回待执行任务列表，并顺带把超时的任务标记为 timeout。
 */
/**
 * 探针轮询。
 *
 * hostIp：agent 心跳时上报的本机 IP。
 * 机器换 IP（云厂商漂移 / 重装 / 换机）后，面板必须能自动纠正 host，
 * 否则面板永远显示旧 IP，SSH 模式也会连不上。
 */
function poll(serverId, hostIpRaw, haproxyInstalledRaw, haproxyVersionRaw, remoteIpRaw) {
  // 超时清理（全局，不限于当前服务器）。
  // pending 与 running 都要处理：running 是 agent 已领取但执行中，若 agent 中途掉线，
  // 任务会永远卡在 running，导致面板侧 waitTask 一直等到超时。
  // 之前只在「该服务器的 agent 来轮询时」才清理，agent 再也不上线就永远不清理，
  // 会堆积大量僵尸 pending/running 任务，这里改成全局清理。
  cleanupStaleTasks();

  const tasks = db.prepare("SELECT * FROM probe_tasks WHERE server_id = ? AND status = 'pending' ORDER BY created_at LIMIT 5")
    .all(serverId);

  // 标记为已领取
  for (const t of tasks) {
    db.prepare("UPDATE probe_tasks SET status = 'running', updated_at = ? WHERE id = ?").run(now(), t.id);
  }

  db.prepare('UPDATE servers SET last_seen = ?, agent_status = ?, updated_at = ? WHERE id = ?')
    .run(now(), 'online', now(), serverId);

  // agent 心跳上报的 haproxy 安装状态：面板据此决定显示「安装」还是「卸载」按钮
  if (haproxyInstalledRaw !== null && haproxyInstalledRaw !== undefined) {
    try {
      db.prepare('UPDATE servers SET haproxy_installed = ?, haproxy_version = ?, updated_at = ? WHERE id = ?')
        .run(haproxyInstalledRaw ? 1 : 0, String(haproxyVersionRaw || ''), now(), serverId);
    } catch (e) { /* 忽略 */ }
  }

  // ---- IP 自动纠正 ----
  // 候选 IP 的优先级：
  //   1) remoteIp —— 面板在 TCP 层看到的连接来源地址。这是**最权威**的值：
  //      云厂商 1:1 NAT 机器上，网卡上只有内网地址（10.x），agent 自己根本算不出公网 IP，
  //      但面板看到的对端地址就是它真实的公网 IP。没有这一路，NAT 机器换 IP 永远纠正不了。
  //   2) hostIp —— agent 自报（agent 能自报时作为冗余来源）。
  // 两个来源都是私网/回环时不做任何修改（面板机自身 agent 走 127.0.0.1）。
  const remote = normalizeIp(remoteIpRaw);
  const reported = normalizeIp(hostIpRaw);
  const candidate = (remote && !isPrivateIp(remote)) ? remote
    : (reported && !isPrivateIp(reported) ? reported : '');
  if (candidate) {
    const cur = db.prepare('SELECT host, auto_managed, management_mode, name, group_id FROM servers WHERE id = ?').get(serverId);
    // 纠正条件：探针模式下 host 就是"这台机器的公网地址"（探针不走 SSH，host 仅用于展示/回连），
    // 因此上报的 IP 是权威值；SSH 模式的 host 是用户手填的跳板/目标 IP，绝不能覆盖。
    const canCorrect = cur && (cur.management_mode === 'probe' || cur.auto_managed === 1);
    if (canCorrect && cur.host !== candidate) {
      // 占用保护：candidate 已被别的服务器记录占用时不能改，
      // 否则共用同一个 NAT 出口的多台机器会互相覆盖成同一个 IP。
      const taken = db.prepare('SELECT name FROM servers WHERE host = ? AND id <> ?').get(candidate, serverId);
      if (taken) {
        try {
          logSync({
            serverId: serverId, serverName: cur.name || '', groupId: cur.group_id || '',
            action: 'ip-conflict', status: 'warn',
            message: '上报 IP ' + candidate + ' 已被「' + (taken.name || '其它服务器') + '」占用，跳过自动纠正',
            changes: { reported: candidate, current: cur.host || '' },
          });
        } catch (e) { /* 审计写入失败不影响轮询 */ }
      } else {
        const oldHost = cur.host || '';
        db.prepare('UPDATE servers SET host = ?, updated_at = ? WHERE id = ?').run(candidate, now(), serverId);
        console.log('[probe] IP 变化：' + serverId + ' ' + oldHost + ' -> ' + candidate);
        // 记录一条审计轨迹，便于回溯"IP 什么时候变的"
        try {
          logSync({
            serverId: serverId, serverName: cur.name || '', groupId: cur.group_id || '',
            action: 'ip-change', status: 'ok',
            message: 'IP 自动更新: ' + (oldHost || '(空)') + ' -> ' + candidate,
            changes: { from: oldHost, to: candidate },
          });
        } catch (e) { /* 审计写入失败不影响轮询 */ }
      }
    }
  }

  return tasks.map(t => ({
    id: t.id,
    kind: t.kind,
    payload: parseJson(t.payload, {}),
  }));
}

function saveStats(serverId, stats) {
  if (!stats || typeof stats !== 'object') return null;
  stats = normalizeStats(stats);
  const srv = db.prepare('SELECT id, group_id FROM servers WHERE id = ?').get(serverId);
  if (!srv) return null;
  const ts = now();
  db.prepare('UPDATE servers SET stats_json = ?, stats_at = ? WHERE id = ?').run(JSON.stringify(stats), ts, serverId);
  const inb = num(stats.in_bytes);
  const outb = num(stats.out_bytes);
  const beIn = num(stats.backend_in_bytes);
  const beOut = num(stats.backend_out_bytes);
  const sessions = num(stats.sessions);
  const cur = num(stats.current_sessions);
  const up = num(stats.srv_up);
  const down = num(stats.srv_down);
  const total = num(stats.srv_total);
  db.prepare('INSERT INTO server_stats (server_id, group_id, ts, in_bytes, out_bytes, be_in_bytes, be_out_bytes, sessions, current_sess, srv_up, srv_down, srv_total) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)')
    .run(serverId, srv.group_id, ts, inb, outb, beIn, beOut, sessions, cur, up, down, total);
  // 后端健康去抖：连续 N 个周期异常才判定异常，避免瞬时抖动误报
  try { scheduler.updateHealth(serverId, up, down, total); } catch (e) { /* 忽略 */ }
  // 按天汇总（长期保留，供"每日流量"趋势使用）
  try { updateDailyStats(serverId, srv.group_id, ts, inb, outb, beIn, beOut, sessions, up, down, total); } catch (e) { /* 忽略 */ }
  db.prepare('DELETE FROM server_stats WHERE server_id = ? AND id NOT IN (SELECT id FROM server_stats WHERE server_id = ? ORDER BY id DESC LIMIT 2000)').run(serverId, serverId);
  return { ts, in_bytes: inb, out_bytes: outb, backend_in_bytes: beIn, backend_out_bytes: beOut };
}

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
}

/**
 * 按天汇总流量，写入 daily_stats。
 *
 * server_stats 里存的是 haproxy 累计计数，所以当天流量 = 当天最新值 − 当天基准值。
 * 基准值取当天零点之前的最后一条快照；没有则从 0 开始。
 * haproxy 重启导致计数归零时差分为负，钳制为 0。
 */
function updateDailyStats(serverId, groupId, ts, inb, outb, beIn, beOut, sessions, up, down, total) {
  const day = localDate(ts);
  if (!day) return;
  const prev = db.prepare('SELECT * FROM daily_stats WHERE server_id = ? AND day = ?').get(serverId, day);
  if (!prev) {
    // 当天第一条：找当天零点之前的最后一条快照作为基准
    const before = db.prepare('SELECT * FROM server_stats WHERE server_id = ? AND ts < ? ORDER BY id DESC LIMIT 1').get(serverId, day + 'T00:00:00.000Z');
    const base = before || { in_bytes: 0, out_bytes: 0, be_in_bytes: 0, be_out_bytes: 0, sessions: 0 };
    const diff = (a, b) => Math.max(0, Number(a || 0) - Number(b || 0));
    db.prepare(`INSERT INTO daily_stats (server_id,day,group_id,in_bytes,out_bytes,be_in_bytes,be_out_bytes,sessions,srv_up,srv_down,srv_total,samples,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,1,?)
                ON CONFLICT(server_id,day) DO UPDATE SET
                  in_bytes=excluded.in_bytes, out_bytes=excluded.out_bytes,
                  be_in_bytes=excluded.be_in_bytes, be_out_bytes=excluded.be_out_bytes,
                  sessions=excluded.sessions, srv_up=excluded.srv_up, srv_down=excluded.srv_down,
                  srv_total=excluded.srv_total, samples=daily_stats.samples+1, updated_at=excluded.updated_at`)
      .run(serverId, day, groupId || '',
        diff(inb, base.in_bytes), diff(outb, base.out_bytes),
        diff(beIn, base.be_in_bytes), diff(beOut, base.be_out_bytes),
        diff(sessions, base.sessions),
        up, down, total, now());
  } else {
    // 当天已有记录：累计当日新增量
    db.prepare(`UPDATE daily_stats SET in_bytes = in_bytes + ?, out_bytes = out_bytes + ?,
                  be_in_bytes = be_in_bytes + ?, be_out_bytes = be_out_bytes + ?, sessions = sessions + ?,
                  srv_up = ?, srv_down = ?, srv_total = ?, samples = samples + 1, updated_at = ?
                  WHERE server_id = ? AND day = ?`)
      .run(Math.max(0, inb - Number(prev.in_bytes || 0)), Math.max(0, outb - Number(prev.out_bytes || 0)),
        Math.max(0, beIn - Number(prev.be_in_bytes || 0)), Math.max(0, beOut - Number(prev.be_out_bytes || 0)),
        Math.max(0, sessions - Number(prev.sessions || 0)),
        up, down, total, now(), serverId, day);
  }
}

/** 时区偏移（分钟），用于按天聚合 */
const TZ_OFFSET_MIN = 8 * 60;

/** 把 ISO 时间戳转换成本地日期字符串（YYYY-MM-DD） */
function localDate(ts) {
  const d = new Date(String(ts || ''));
  if (isNaN(d.getTime())) return '';
  return new Date(d.getTime() + TZ_OFFSET_MIN * 60000).toISOString().slice(0, 10);
}

/**
 * 按天聚合流量。
 *
 * server_stats 存的是 haproxy 的累计计数，所以每日流量 = 当天最后一条 − 基准值，
 * 基准值取「当天零点之前最近一条快照」；没有则视为从 0 开始。
 * 若 haproxy 中途重启导致计数归零，差分会出现负值，这里钳制为 0。
 */
function aggregateDaily(rows) {
  const byDay = new Map();
  for (const r of rows) {
    const day = localDate(r.ts);
    if (!day) continue;
    if (!byDay.has(day)) byDay.set(day, []);
    byDay.get(day).push(r);
  }
  const days = Array.from(byDay.keys()).sort();
  const out = [];
  let prevLast = null;
  for (const day of days) {
    const list = byDay.get(day);
    const first = list[0];
    const last = list[list.length - 1];
    const base = prevLast || { in_bytes: 0, out_bytes: 0, be_in_bytes: 0, be_out_bytes: 0 };
    const diff = (a, b) => Math.max(0, Number(a || 0) - Number(b || 0));
    out.push({
      date: day,
      in_bytes: diff(last.in_bytes, base.in_bytes),
      out_bytes: diff(last.out_bytes, base.out_bytes),
      be_in_bytes: diff(last.be_in_bytes, base.be_in_bytes),
      be_out_bytes: diff(last.be_out_bytes, base.be_out_bytes),
      sessions: diff(last.sessions, base.sessions),
      srv_up: Number(last.srv_up || 0),
      srv_down: Number(last.srv_down || 0),
      srv_total: Number(last.srv_total || 0),
      samples: list.length,
    });
    prevLast = last;
  }
  return out.reverse();
}

function getStats(serverId, limit) {
  const s = db.prepare('SELECT stats_json, stats_at FROM servers WHERE id = ?').get(serverId);
  // 全部历史（最多 2000 条 ≈ 33 天，用于按天聚合）
  const all = db.prepare('SELECT ts,in_bytes,out_bytes,be_in_bytes,be_out_bytes,sessions,current_sess,srv_up,srv_down,srv_total FROM server_stats WHERE server_id = ? ORDER BY id DESC LIMIT 2000')
    .all(serverId);
  const asc = all.slice().reverse();
  const lim = Math.min(Number(limit) || 120, 2000);
  const history = asc.slice(Math.max(0, asc.length - lim));
  const daily = aggregateDaily(asc);
  return {
    current: parseJson(s && s.stats_json, null),
    current_at: (s && s.stats_at) || null,
    history: history,
    daily: daily,
  };
}

/** agent 回传任务结果 */
function completeTask(taskId, { status, result, error }) {
  const t = db.prepare('SELECT * FROM probe_tasks WHERE id = ?').get(taskId);
  if (!t) return null;
  const st = ['ok', 'error', 'skipped'].includes(status) ? status : 'error';
  db.prepare('UPDATE probe_tasks SET status = ?, result = ?, error = ?, updated_at = ? WHERE id = ?')
    .run(st, JSON.stringify(result || {}), error || '', now(), taskId);

  // 兼容性错误（agent 版本过旧、任务类型不认识）不代表服务器异常，不污染 last_status
  const compatError = /未知任务类型|unknown task type/i.test(String(error || ''));
  if (st === 'error' && !compatError) {
    db.prepare('UPDATE servers SET last_status = ?, updated_at = ? WHERE id = ?').run('error', now(), t.server_id);
  } else if (st === 'ok') {
    db.prepare('UPDATE servers SET last_status = ?, updated_at = ? WHERE id = ?').run('ok', now(), t.server_id);
  }
  return db.prepare('SELECT * FROM probe_tasks WHERE id = ?').get(taskId);
}

function getTask(taskId) {
  const t = db.prepare('SELECT * FROM probe_tasks WHERE id = ?').get(taskId);
  if (!t) return null;
  return { ...t, payload: parseJson(t.payload, {}), result: parseJson(t.result, {}) };
}

/** 等待任务结束（中心侧轮询，超时返回 null） */
async function waitTask(taskId, timeoutMs = TASK_TIMEOUT_MS) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const t = getTask(taskId);
    if (!t) return null;
    if (['ok', 'error', 'skipped', 'timeout'].includes(t.status)) return t;
    await new Promise(r => setTimeout(r, 700));
  }
  return getTask(taskId);
}

/**
 * 探针在线判定：agent_status 必须为 online，且 last_seen 在心跳容忍窗口内。
 * agent 每 5 秒轮询一次，正常应 15~60 秒内有心跳；超时即视为离线。
 * 只看 agent_status 会让已掉线数小时的机器仍显示"在线"。
 */
const OFFLINE_AFTER_MS = Number(process.env.PROBE_OFFLINE_AFTER_MS || 3 * 60 * 1000);
function isProbeOnline(row) {
  if (!row) return false;
  if (row.agent_status !== 'online') return false;
  if (!row.last_seen) return false;
  const t = Date.parse(row.last_seen);
  if (Number.isNaN(t)) return false;
  return Date.now() - t <= OFFLINE_AFTER_MS;
}

/** 某服务器当前是否有正在执行的任务 */
function pendingTask(serverId) {
  return db.prepare("SELECT * FROM probe_tasks WHERE server_id = ? AND status IN ('pending','running') ORDER BY created_at DESC LIMIT 1")
    .get(serverId) || null;
}


/* ============================================================
 * 组级安装令牌（批量装机）
 * 一条命令可以在同一分组的任意多台服务器上执行，Agent 自动注册并以 hostname 建档。
 * ============================================================ */

/**
 * 创建组级安装 Token。
 * 明文只返回一次，库里只存哈希。
 */
function createGroupToken(groupId, panelUrl = '', ttlMinutes = GROUP_TOKEN_TTL_MINUTES, maxUses = 0, label = '') {
  const g = db.prepare('SELECT id,name FROM groups WHERE id = ?').get(groupId);
  if (!g) {
    const err = new Error('分组不存在');
    err.status = 404;
    throw err;
  }
  const token = crypto.randomBytes(GROUP_TOKEN_BYTES).toString('hex');
  const tokenHash = hashToken(token);
  const expires = new Date(Date.now() + ttlMinutes * 60 * 1000).toISOString();
  const id = uid();
  db.prepare(`INSERT INTO group_installs (id,group_id,token_hash,panel_url,label,max_uses,used_count,created_at,expires_at,revoked_at)
              VALUES (?,?,?,?,?,?,0,?,?,NULL)`)
    .run(id, groupId, tokenHash, String(panelUrl || ''), String(label || ''), Number(maxUses) || 0, now(), expires);
  return {
    token,
    group_id: groupId,
    group_name: g.name,
    panel_url: String(panelUrl || ''),
    label: String(label || ''),
    expires_at: expires,
    ttl_minutes: ttlMinutes,
    max_uses: Number(maxUses) || 0,
  };
}

/** 列出某分组的组令牌（不含明文） */
function listGroupTokens(groupId) {
  return db.prepare('SELECT id,group_id,panel_url,label,max_uses,used_count,created_at,expires_at,revoked_at FROM group_installs WHERE group_id = ? ORDER BY created_at DESC')
    .all(groupId);
}

/** 吊销组令牌 */
function revokeGroupToken(groupId, tokenId) {
  const row = db.prepare('SELECT * FROM group_installs WHERE id = ? AND group_id = ?').get(tokenId, groupId);
  if (!row) {
    const err = new Error('令牌不存在');
    err.status = 404;
    throw err;
  }
  db.prepare('UPDATE group_installs SET revoked_at = ? WHERE id = ?').run(now(), tokenId);
  return { ok: true, id: tokenId };
}

/**
 * 在分组内找一个不冲突的服务器名（同名加 -2 / -3 后缀）
 */
function uniqueServerName(groupId, base) {
  const clean = String(base || '').trim() || 'server';
  let name = clean;
  let i = 2;
  while (db.prepare('SELECT 1 FROM servers WHERE group_id = ? AND name = ?').get(groupId, name)) {
    name = clean + '-' + i;
    i++;
  }
  return name;
}

/**
 * 消费组令牌：校验 + 自动建档 + 签发 probe_key。
 *
 * 幂等策略：
 *   1. 优先按 machine_id（/etc/machine-id）匹配同组已有服务器 —— 重装不重复建档；
 *   2. 其次按 hostname 匹配；
 *   3. 都没有则新建一条，名字取 hostname（冲突自动加序号）。
 */
function consumeGroupToken(token, meta = {}) {
  const t = String(token || '').trim();
  if (!t) return null;
  const row = db.prepare('SELECT * FROM group_installs WHERE token_hash = ?').get(hashToken(t));
  if (!row) return null;
  if (row.revoked_at) return null;
  if (row.expires_at && new Date(row.expires_at).getTime() < Date.now()) return null;
  if (Number(row.max_uses) > 0 && Number(row.used_count) >= Number(row.max_uses)) return null;

  const groupId = row.group_id;
  const machineId = String(meta.machine_id || '').trim();
  const hostname = String(meta.hostname || '').trim();
  const hostIp = String(meta.host_ip || '').trim();

  let server = null;
  if (machineId) {
    // 按 machine_id 去重，但必须同时校验 host：
    // 克隆机（/etc/machine-id 与 product_uuid 相同）会算出同一个 machine_id，
    // 只按 machine_id 匹配会把两台不同物理机合并成同一条记录（跨机器串档）。
    const byMachine = db.prepare("SELECT * FROM servers WHERE machine_id = ? AND machine_id <> ''").all(machineId);
    if (hostIp) {
      server = byMachine.find(x => x.host && x.host === hostIp) || null;
      if (!server) {
        // 同 machine_id 但 host 不同 —— 视为另一台机器，另建档
        const conflict = byMachine.find(x => x.host && x.host !== hostIp) || null;
        if (conflict) {
          const g = db.prepare('SELECT name FROM groups WHERE id = ?').get(groupId);
          void g;
          console.warn('[probe] machine_id 冲突：host ' + hostIp + ' 与已有记录 ' + conflict.host + ' 相同 machine_id，按新机器建档');
        }
      }
    } else {
      server = byMachine[0] || null;
    }
  }
  if (!server && hostname) {
    server = db.prepare('SELECT * FROM servers WHERE group_id = ? AND name = ?').get(groupId, hostname);
    // hostname 撞名但不是同一台机器（machine_id 不同）时，不复用
    if (server && machineId && server.machine_id && server.machine_id !== machineId) server = null;
    // hostname 撞名且 machine_id 相同，但 host 不同 —— 同样是克隆机，另建档
    if (server && hostIp && server.host && server.host !== hostIp) server = null;
  }
  if (server && server.group_id !== groupId) {
    // 该机器已存在于其它分组：迁移到本次令牌所属分组，并保证组内名称唯一
    const g = db.prepare('SELECT name FROM groups WHERE id = ?').get(groupId);
    const gname = g ? g.name : groupId;
    let newName = server.name;
    const dup = db.prepare('SELECT id FROM servers WHERE group_id = ? AND name = ? AND id <> ?').get(groupId, newName, server.id);
    if (dup) newName = uniqueServerName(groupId, newName);
    db.prepare('UPDATE servers SET group_id = ?, name = ?, updated_at = ? WHERE id = ?').run(groupId, newName, now(), server.id);
    server = db.prepare('SELECT * FROM servers WHERE id = ?').get(server.id);
    void gname;
  }

  if (!server) {
    const id = uid();
    const name = uniqueServerName(groupId, hostname || hostIp || ('node-' + id.slice(0, 8)));
    db.prepare(`INSERT INTO servers (id,group_id,name,host,ssh_port,username,auth_type,key_path,password_enc,
                config_path,service_name,reload_cmd,check_cmd,vars,extra_config,enabled,management_mode,
                machine_id,auto_managed,created_at,updated_at)
                VALUES (?,?,?,?,22,'', 'none','','',?,?,'','','{}','',1,'probe',?,1,?,?)`)
      .run(id, groupId, name, hostIp || hostname || '', '/etc/haproxy/haproxy.cfg', 'haproxy', machineId, now(), now());
    server = db.prepare('SELECT * FROM servers WHERE id = ?').get(id);
  }

  // 保证有正式探针凭据
  const probeKey = ensureProbeKey(server.id);
  db.prepare('UPDATE group_installs SET used_count = used_count + 1 WHERE id = ?').run(row.id);

  return { server, install: row, viaGroup: true, probe_key: probeKey };
}

module.exports = {
  ensureProbeKey, findByProbeKey, register, createTask, poll,
  completeTask, getTask, waitTask, pendingTask, logSync, TASK_TIMEOUT_MS, cleanupStaleTasks,
  isProbeOnline, OFFLINE_AFTER_MS,
  createInstallToken, consumeInstallToken, listInstallTokens, hashToken,
  INSTALL_TOKEN_TTL_MINUTES,
  createGroupToken, listGroupTokens, revokeGroupToken, consumeGroupToken,
  saveStats, getStats, normalizeStats,
  GROUP_TOKEN_TTL_MINUTES,
};
