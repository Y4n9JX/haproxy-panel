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

const TASK_TIMEOUT_MS = Number(process.env.PROBE_TASK_TIMEOUT_MS || 5 * 60 * 1000);
const INSTALL_TOKEN_TTL_MINUTES = 30;
const INSTALL_TOKEN_BYTES = 24;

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
function register({ install_token, probe_key, hostname, platform, agent_version, haproxy_version, config_path, service_name, config_content }) {
  let server = null;
  let consumed = null;

  if (install_token) {
    consumed = consumeInstallToken(install_token);
    if (!consumed) {
      const err = new Error('安装 Token 无效、已过期或已被使用');
      err.status = 401;
      throw err;
    }
    server = consumed.server;
  } else {
    server = findByProbeKey(probe_key);
    if (!server) {
      const err = new Error('探针凭据无效');
      err.status = 401;
      throw err;
    }
  }

  const info = {
    hostname: hostname || '',
    platform: platform || '',
    haproxy_version: haproxy_version || '',
    config_path: config_path || server.config_path,
    service_name: service_name || server.service_name,
  };
  db.prepare(`UPDATE servers SET last_seen = ?, agent_status = ?, agent_info = ?, agent_version = ?,
              config_path = ?, service_name = ?, updated_at = ? WHERE id = ?`)
    .run(now(), 'online', JSON.stringify(info), agent_version || '', info.config_path, info.service_name, now(), server.id);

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
    registered_via: consumed ? 'install_token' : 'probe_key',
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
  if (row.used_at) return null;                       // 已被使用
  if (row.expires_at && new Date(row.expires_at).getTime() < Date.now()) return null; // 已过期
  const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(row.server_id);
  if (!server) return null;
  db.prepare('UPDATE probe_installs SET used_at = ? WHERE id = ? AND used_at IS NULL')
    .run(now(), row.id);
  // 并发下可能已被另一个请求消费
  const after = db.prepare('SELECT used_at FROM probe_installs WHERE id = ?').get(row.id);
  if (!after || !after.used_at || after.used_at !== row.used_at) {
    if (row.used_at) return null;
  }
  return { server, install: row };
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
 * agent 领取任务。
 * 返回待执行任务列表，并顺带把超时的任务标记为 timeout。
 */
function poll(serverId) {
  // 超时清理
  const stale = db.prepare("SELECT * FROM probe_tasks WHERE status = 'pending' AND server_id = ? AND created_at < ?")
    .all(serverId, new Date(Date.now() - TASK_TIMEOUT_MS).toISOString());
  for (const t of stale) {
    db.prepare("UPDATE probe_tasks SET status = 'timeout', error = ?, updated_at = ? WHERE id = ?")
      .run('任务超时未回传', now(), t.id);
  }

  const tasks = db.prepare("SELECT * FROM probe_tasks WHERE server_id = ? AND status = 'pending' ORDER BY created_at LIMIT 5")
    .all(serverId);

  // 标记为已领取
  for (const t of tasks) {
    db.prepare("UPDATE probe_tasks SET status = 'running', updated_at = ? WHERE id = ?").run(now(), t.id);
  }

  db.prepare('UPDATE servers SET last_seen = ?, agent_status = ?, updated_at = ? WHERE id = ?')
    .run(now(), 'online', now(), serverId);

  return tasks.map(t => ({
    id: t.id,
    kind: t.kind,
    payload: parseJson(t.payload, {}),
  }));
}

/** agent 回传任务结果 */
function completeTask(taskId, { status, result, error }) {
  const t = db.prepare('SELECT * FROM probe_tasks WHERE id = ?').get(taskId);
  if (!t) return null;
  const st = ['ok', 'error', 'skipped'].includes(status) ? status : 'error';
  db.prepare('UPDATE probe_tasks SET status = ?, result = ?, error = ?, updated_at = ? WHERE id = ?')
    .run(st, JSON.stringify(result || {}), error || '', now(), taskId);

  if (st === 'error') {
    db.prepare('UPDATE servers SET last_status = ?, updated_at = ? WHERE id = ?').run('error', now(), t.server_id);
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

/** 某服务器当前是否有正在执行的任务 */
function pendingTask(serverId) {
  return db.prepare("SELECT * FROM probe_tasks WHERE server_id = ? AND status IN ('pending','running') ORDER BY created_at DESC LIMIT 1")
    .get(serverId) || null;
}

module.exports = {
  ensureProbeKey, findByProbeKey, register, createTask, poll,
  completeTask, getTask, waitTask, pendingTask, logSync, TASK_TIMEOUT_MS,
  createInstallToken, consumeInstallToken, listInstallTokens, hashToken,
  INSTALL_TOKEN_TTL_MINUTES,
};
