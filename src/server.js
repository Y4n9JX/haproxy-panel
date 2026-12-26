const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');
const {
  db, uid, now, rowToGroup, rowToServer, encryptSecret, parseJson,
  createUser, getUserByName, getUser, listUsers, setUserPassword, deleteUser, countAdmins,
  createSession, getSessionUser, deleteSession, purgeSessions, publicUser, verifyPassword,
  listAudit,
} = require('./db');
const sync = require('./sync');
const ssh = require('./ssh');
const inspect = require('./inspect');
const probe = require('./probe');
const rules = require('./rules');
const alert = require('./alert');
const versions = require('./versions');
const scheduler = require('./scheduler');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');
const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '0.0.0.0';

// ---------------- auth ----------------
// API_TOKEN 保留为「运维/免登录后门」，正常交互走帐密登录 + 会话 Cookie
const API_TOKEN = process.env.API_TOKEN || '';
const SESSION_COOKIE = 'hap_session';
const SESSION_TTL_HOURS = Number(process.env.SESSION_TTL_HOURS || 12);
const SECURE_COOKIE = String(process.env.SECURE_COOKIE || '0') === '1';

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie;
  if (!raw) return out;
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

/** 取当前登录用户（会话 Cookie 优先，其次 Bearer token） */
function currentUser(req) {
  const cookieToken = parseCookies(req)[SESSION_COOKIE];
  const u = getSessionUser(cookieToken);
  if (u) return u;
  const h = req.headers['authorization'] || '';
  const bearer = h.startsWith('Bearer ') ? h.slice(7) : '';
  if (bearer && bearer === API_TOKEN) {
    const admin = db.prepare("SELECT * FROM users WHERE role='admin' AND enabled=1 ORDER BY created_at LIMIT 1").get();
    return admin || { id: 'apikey', username: 'api-token', role: 'admin', enabled: 1 };
  }
  return null;
}

/** 取请求来源 IP（面板看到的客户端地址），兼容 IPv4-mapped IPv6 */
function clientIp(req) {
  let ip = (req.socket && req.socket.remoteAddress) || '';
  ip = String(ip).trim();
  if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  if (ip === '::1') ip = '127.0.0.1';
  return ip;
}

/* ============ 变更通知：rev + SSE 推送（替代盲轮询） ============ */
/**
 * 分层刷新策略：
 *   1) rev：写操作让 rev +1，前端用 ?since=rev 廉价探测；
 *   2) SSE：rev 一变立刻推给所有订阅的浏览器，秒级生效；
 *   3) 轮询兜底：SSE 断了退回 30 秒轮询。
 */
let dataRevision = 0;
const sseClients = new Map();
let lastChangeReason = '';
let lastChangeAt = '';

function notifyChange(reason) {
  dataRevision++;
  lastChangeReason = reason || '';
  lastChangeAt = new Date().toISOString();
  broadcastSse();
  return dataRevision;
}

// 多台 Agent 同时补报时，只通知浏览器刷新一次。
let sampleNotice;
function notifySamples() {
  if (sampleNotice) return;
  sampleNotice=setTimeout(()=>{
    sampleNotice=null;
    notifyChange('probe_sample');
  },2000);
}

function broadcastSse() {
  const payload = 'event: change\n' +
    'data: ' + JSON.stringify({ rev: dataRevision, reason: lastChangeReason, at: lastChangeAt }) + '\n\n';
  for (const [req,res] of sseClients) {
    try { res.write(payload); } catch { sseClients.delete(req); }
  }
}
function checkAuth(req, url) {
  if (API_TOKEN) {
    const h = req.headers['authorization'] || '';
    const bearer = h.startsWith('Bearer ') ? h.slice(7) : '';
    const q = url.searchParams.get('token') || '';
    if (bearer === API_TOKEN || q === API_TOKEN) return true;
  }
  return !!currentUser(req);
}

function setSessionCookie(res, token, maxAgeSec) {
  const bits = [
    SESSION_COOKIE + '=' + token,
    'Path=/',
    'HttpOnly',
    'SameSite=Strict',
    'Max-Age=' + maxAgeSec,
  ];
  if (SECURE_COOKIE) bits.push('Secure');
  res.setHeader('Set-Cookie', bits.join('; '));
}
function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', SESSION_COOKIE + '=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
}

// ---------------- helpers ----------------
function json(res, code, data) {
  const body = JSON.stringify(data);
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Connection': 'close',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 5 * 1024 * 1024) throw new Error('payload too large');
    chunks.push(c);
  }
  if (!chunks.length) return {};
  const raw = Buffer.concat(chunks).toString('utf8');
  try { return JSON.parse(raw); } catch { throw new Error('invalid JSON'); }
}

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.json': 'application/json' };

function serveStatic(req, res, pathname) {
  let rel = pathname === '/' ? '/index.html' : pathname;
  const filePath = path.join(PUBLIC_DIR, path.normalize(rel).replace(/^([/\\])+/, ''));
  if (!filePath.startsWith(PUBLIC_DIR)) { res.writeHead(403); res.end('forbidden'); return; }
  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('not found');
    return;
  }
  const ext = path.extname(filePath);
  const headers = {
    'Content-Type': MIME[ext] || 'application/octet-stream',
    // 静态资源必须禁用缓存：否则浏览器会用启发式缓存旧版 app.js，
    // 导致后端已更新但界面仍是旧版（表现为"新功能看不到"）。
    'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    'Pragma': 'no-cache',
    'Expires': '0',
    'X-Content-Type-Options': 'nosniff',
  };
  res.writeHead(200, headers);
  fs.createReadStream(filePath).pipe(res);
}

// ---------------- routes ----------------
const routes = [];
function route(method, pattern, handler) {
  const keys = [];
  const re = new RegExp('^' + pattern.replace(/:([A-Za-z_]+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '$');
  routes.push({ method, re, keys, handler, pattern });
}

// ---- probe (agent) public API ----
// 这些接口免登录（白名单），但每个接口内部自行校验安装 Token / 探针凭据。
route('POST', '/api/probe/register', async (req, res) => {
  const b = await readBody(req).catch(() => ({}));
  try {
    const r = probe.register({
      install_token: b.install_token,
      probe_key: b.probe_key,
      hostname: b.hostname,
      platform: b.platform,
      agent_version: b.agent_version,
      haproxy_version: b.haproxy_version,
      config_path: b.config_path,
      service_name: b.service_name,
      config_content: b.config_content,
      group_token: b.group_token,
      machine_id: b.machine_id,
      host_ip: b.host_ip,
      host_ipv6: b.host_ipv6,
      remote_ip: clientIp(req),
    });
    json(res, 200, {
      ok: true,
      server_id: r.server.id,
      server_name: r.server.name,
      probe_key: r.probe_key,
      registered_via: r.registered_via,
      config_stored: r.config_stored,
      group_id: r.server.group_id,
    });
  } catch (e) {
    json(res, e.status || 400, { error: String(e.message) });
  }
});

route('POST', '/api/probe/poll', async (req, res) => {
  const b = await readBody(req).catch(() => ({}));
  const key = String(b.probe_key || '').trim();
  const server = probe.findByProbeKey(key);
  if (!server) return json(res, 401, { error: '探针凭据无效' });
  // 心跳携带的 host_ip 用于 IP 自动纠正（换 IP / 云厂商漂移）
  const tasks = probe.poll(server.id, b.host_ip, b.haproxy_installed, b.haproxy_version, clientIp(req), b.heartbeat === true, b.host_ipv6);
  if (!probe.isProbeOnline(server)) notifySamples();
  if(b.heartbeat===true && b.sample) {
    const saved=probe.saveStats(server.id,b.sample.stats,b.sample);
    if (saved && !saved.duplicate) notifySamples();
    return json(res,200,{ok:true,ack:saved?b.sample.seq:null,tasks:[]});
  }
  // Legacy agents
  if (b.stats && typeof b.stats === 'object') {
    try { if (probe.saveStats(server.id, b.stats)) notifySamples(); } catch (e) { console.error('[stats]',e.message); }
  }
  json(res, 200, { ok: true, server_id: server.id, tasks });
});

route('POST', '/api/probe/task/:id/complete', async (req, res, p) => {
  const b = await readBody(req).catch(() => ({}));
  const key = String(b.probe_key || '').trim();
  const server = probe.findByProbeKey(key);
  if (!server) return json(res, 401, { error: '探针凭据无效' });
  const t = probe.getTask(p.id);
  if (!t) return json(res, 404, { error: 'task not found' });
  if (t.server_id !== server.id) return json(res, 403, { error: '任务不属于该探针' });
  const out = probe.completeTask(p.id, { status: b.status, result: b.result, error: b.error });
  json(res, 200, { ok: true, task: out ? { id: out.id, status: out.status } : null });
});

// ---- auth ----
/* 登录失败计数：连续失败 N 次锁定 IP 一段时间，防暴力破解 */
const loginAttempts = new Map();
const MAX_LOGIN_FAILS = 5;
const LOGIN_LOCK_MS = 5 * 60 * 1000;

route('POST', '/api/auth/login', async (req, res) => {
  const b = await readBody(req);
  const username = String(b.username || '').trim();
  const password = String(b.password || '');
  const ip = String(req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  const lock = loginAttempts.get(ip);
  if (lock && lock.until > Date.now()) {
    return json(res, 429, { error: '登录失败次数过多，请 ' + Math.ceil((lock.until - Date.now()) / 1000) + ' 秒后重试' });
  }
  if (!username || !password) return json(res, 400, { error: '用户名和密码不能为空' });
  const u = getUserByName(username);
  if (!u || !u.enabled || !verifyPassword(password, u.password_hash)) {
    const fails = (lock ? lock.count : 0) + 1;
    if (fails >= MAX_LOGIN_FAILS) loginAttempts.set(ip, { count: 0, until: Date.now() + LOGIN_LOCK_MS });
    else loginAttempts.set(ip, { count: fails, until: 0 });
    return json(res, 401, { error: '用户名或密码错误' });
  }
  loginAttempts.delete(ip);
  const sess = createSession(u.id, ip, req.headers['user-agent'] || '', SESSION_TTL_HOURS);
  alert.audit(req, 'login', { user: u, targetType: 'user', targetId: u.id, targetName: u.username, detail: '登录成功' });
  setSessionCookie(res, sess.token, SESSION_TTL_HOURS * 3600);
  json(res, 200, { user: publicUser(u), token: sess.token, expires_at: sess.expires });
});

route('POST', '/api/auth/logout', (req, res) => {
  audit(req, 'logout', { targetType: 'user', targetName: (auditUser(req) || {}).username || '', detail: '退出登录' });
  deleteSession(parseCookies(req)[SESSION_COOKIE]);
  clearSessionCookie(res);
  json(res, 200, { ok: true });
});

route('GET', '/api/auth/me', (req, res) => {
  const u = currentUser(req);
  if (!u) return json(res, 401, { error: 'unauthorized' });
  json(res, 200, { user: publicUser(u) });
});

route('POST', '/api/auth/password', async (req, res) => {
  const u = currentUser(req);
  if (!u) return json(res, 401, { error: 'unauthorized' });
  const b = await readBody(req);
  const oldPwd = String(b.old_password || '');
  const newPwd = String(b.new_password || '');
  if (!verifyPassword(oldPwd, u.password_hash)) return json(res, 400, { error: '当前密码不正确' });
  if (newPwd.length < 6) return json(res, 400, { error: '新密码至少 6 位' });
  setUserPassword(u.id, newPwd);
  audit(req, 'change_password', { user: u, targetType: 'user', targetId: u.id, targetName: u.username, detail: '修改自己的密码' });
  // 修改密码后使其它会话失效
  db.prepare('DELETE FROM sessions WHERE user_id = ? AND token != ?').run(u.id, parseCookies(req)[SESSION_COOKIE] || '');
  json(res, 200, { ok: true });
});

// ---- users (admin only) ----
/** 取当前用户（供审计用） */
function auditUser(req) {
  try { return currentUser(req); } catch { return null; }
}

/** 记录审计日志 */
function audit(req, action, extra = {}) {
  const u = auditUser(req);
  alert.audit(req, action, Object.assign({ user: u }, extra || {}));
}

function requireAdmin(req, res) {
  const u = currentUser(req);
  if (!u || u.role !== 'admin') { json(res, 403, { error: '需要管理员权限' }); return null; }
  return u;
}

route('GET', '/api/users', (req, res) => {
  if (!requireAdmin(req, res)) return;
  json(res, 200, listUsers());
});

route('POST', '/api/users', async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const b = await readBody(req);
  const username = String(b.username || '').trim();
  const password = String(b.password || '');
  if (!username || !password) return json(res, 400, { error: '用户名和密码不能为空' });
  if (password.length < 6) return json(res, 400, { error: '密码至少 6 位' });
  if (getUserByName(username)) return json(res, 409, { error: '用户名已存在' });
  const u = createUser(username, password, b.role === 'viewer' ? 'viewer' : 'admin');
  audit(req, 'user_create', { targetType: 'user', targetId: u.id, targetName: u.username, detail: '角色: ' + u.role });
  json(res, 201, publicUser(u));
});

route('PUT', '/api/users/:id', async (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const u = getUser(p.id);
  if (!u) return json(res, 404, { error: 'not found' });
  const b = await readBody(req);
  if (b.password) {
    if (String(b.password).length < 6) return json(res, 400, { error: '密码至少 6 位' });
    setUserPassword(p.id, String(b.password));
  }
  if (b.role && ['admin', 'viewer'].includes(b.role)) {
    if (u.role === 'admin' && b.role !== 'admin' && countAdmins() <= 1) {
      return json(res, 400, { error: '至少保留一个管理员' });
    }
    db.prepare('UPDATE users SET role = ?, updated_at = ? WHERE id = ?').run(b.role, now(), p.id);
  }
  if (b.enabled !== undefined) {
    const on = b.enabled ? 1 : 0;
    if (!on && u.role === 'admin' && countAdmins() <= 1) {
      return json(res, 400, { error: '至少保留一个启用的管理员' });
    }
    db.prepare('UPDATE users SET enabled = ?, updated_at = ? WHERE id = ?').run(on, now(), p.id);
    if (!on) db.prepare('DELETE FROM sessions WHERE user_id = ?').run(p.id);
  }
  audit(req, 'user_update', { targetType: 'user', targetId: p.id, targetName: (getUser(p.id) || {}).username || '', detail: '修改用户属性' });
  json(res, 200, publicUser(getUser(p.id)));
});

route('DELETE', '/api/users/:id', (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const u = getUser(p.id);
  if (!u) return json(res, 404, { error: 'not found' });
  if (u.role === 'admin' && countAdmins() <= 1) {
    return json(res, 400, { error: '至少保留一个管理员' });
  }
  audit(req, 'user_delete', { targetType: 'user', targetId: p.id, targetName: u.username, detail: '删除用户' });
  deleteUser(p.id);
  json(res, 200, { ok: true });
});

// ---- groups ----
route('GET', '/api/groups', (req, res) => {
  const rows = db.prepare('SELECT * FROM groups ORDER BY name').all();
  const counts = db.prepare('SELECT group_id, COUNT(*) c FROM servers GROUP BY group_id').all();
  const cm = Object.fromEntries(counts.map(r => [r.group_id, r.c]));
  json(res, 200, rows.map(r => ({ ...rowToGroup(r), server_count: cm[r.id] || 0 })));
});

route('POST', '/api/groups', async (req, res) => {
  const b = await readBody(req);
  if (!b.name) return json(res, 400, { error: 'name required' });
  const id = uid();
  db.prepare(`INSERT INTO groups (id,name,description,template,template_id,vars,sync_interval,auto_sync,ip_traffic,created_at,updated_at)
              VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
    .run(id, b.name, b.description || '', b.template || '', b.template_id || null, JSON.stringify(b.vars || {}), b.sync_interval | 0, b.auto_sync ? 1 : 0, b.ip_traffic ? 1 : 0, now(), now());
  audit(req, 'group_create', { targetType: 'group', targetId: id, targetName: b.name, detail: '新建分组' });
  json(res, 201, rowToGroup(db.prepare('SELECT * FROM groups WHERE id = ?').get(id)));
});

route('GET', '/api/groups/:id', (req, res, p) => {
  const g = db.prepare('SELECT * FROM groups WHERE id = ?').get(p.id);
  if (!g) return json(res, 404, { error: 'not found' });
  const servers = db.prepare('SELECT * FROM servers WHERE group_id = ? ORDER BY name').all(p.id).map(rowToServer);
  json(res, 200, { ...rowToGroup(g), servers });
});

route('PUT', '/api/groups/:id', async (req, res, p) => {
  const g = db.prepare('SELECT * FROM groups WHERE id = ?').get(p.id);
  if (!g) return json(res, 404, { error: 'not found' });
  const b = await readBody(req);
  db.prepare(`UPDATE groups SET name=?,description=?,template=?,template_id=?,vars=?,sync_interval=?,auto_sync=?,ip_traffic=?,updated_at=? WHERE id=?`)
    .run(b.name ?? g.name, b.description ?? g.description, b.template ?? g.template,
      (b.template_id !== undefined ? (b.template_id || null) : g.template_id),
      b.vars !== undefined ? JSON.stringify(b.vars) : g.vars,
      b.sync_interval ?? g.sync_interval, (b.auto_sync !== undefined ? (b.auto_sync ? 1 : 0) : g.auto_sync), b.ip_traffic === undefined ? g.ip_traffic : Number(!!b.ip_traffic), now(), p.id);
  audit(req, 'group_update', { targetType: 'group', targetId: p.id, targetName: b.name ?? g.name, detail: '修改分组/模板/自动同步设置' });
  json(res, 200, rowToGroup(db.prepare('SELECT * FROM groups WHERE id = ?').get(p.id)));
});

/**
 * 解析一段 HAProxy 配置文本，返回可视化规则表。
 * 不需要入库，纯函数调用；传入 template 或 content 均可。
 */
route('POST', '/api/rules/parse', async (req, res) => {
  const b = await readBody(req);
  const content = String(b.content != null ? b.content : (b.template != null ? b.template : ''));
  if (!content.trim()) return json(res, 400, { error: 'content required' });
  try {
    const p = rules.parse(content);
    json(res, 200, {
      rules: p.rules,
      defaults: p.defaults,
      summary: {
        frontends: p.frontends.map(f => ({ name: f.name, mode: f.mode, default_backend: f.default_backend })),
        backends: Array.from(p.backends.values()).map(bk => ({ name: bk.name, mode: bk.mode, servers: bk.servers.length })),
        warnings: p.warnings,
        has_resolvers: p.hasResolvers,
      },
    });
  } catch (e) {
    json(res, 400, { error: 'parse failed: ' + e.message });
  }
});

/**
 * 根据规则表生成 HAProxy 配置文本（外科手术式改写，原文其余部分保持不变）。
 */
route('POST', '/api/rules/render', async (req, res) => {
  const b = await readBody(req);
  const content = String(b.content != null ? b.content : (b.template != null ? b.template : ''));
  if (!content.trim()) return json(res, 400, { error: 'content required' });
  if (!Array.isArray(b.rules)) return json(res, 400, { error: 'rules array required' });
  try {
    const out = rules.render(content, b.rules, b.defaults);
    const back = rules.parse(out);
    json(res, 200, { content: out, warnings: back.warnings, rule_count: back.rules.length });
  } catch (e) {
    json(res, 400, { error: 'render failed: ' + e.message });
  }
});

route('DELETE', '/api/groups/:id', (req, res, p) => {
  const g = db.prepare('SELECT name FROM groups WHERE id = ?').get(p.id);
  if (db.prepare('SELECT id FROM servers WHERE group_id=?').all(p.id).some(s=>sync.publishing(s.id)))
    return json(res,409,{error:'正在写入配置，请稍后再删除'});
  audit(req, 'group_delete', { targetType: 'group', targetId: p.id, targetName: (g || {}).name || '', detail: '删除分组' });
  db.prepare('DELETE FROM groups WHERE id = ?').run(p.id);
  json(res, 200, { ok: true });
});


// ---- 分组级批量装机 ----
/**
 * 生成组级安装 Token（管理员）。
 * 返回的同一条命令可以在该分组的任意多台服务器上执行，Agent 会自动注册并以 hostname 建档。
 */
route('POST', '/api/groups/:id/install-token', async (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const b = await readBody(req).catch(() => ({}));
  const panelUrl = String(b.panel_url || process.env.PUBLIC_PANEL_URL || '').trim();
  try {
    const inst = probe.createGroupToken(p.id, panelUrl,
      Math.min(Number(b.ttl_minutes) || probe.GROUP_TOKEN_TTL_MINUTES, 60 * 24 * 60),
      Number(b.max_uses) || 0,
      String(b.label || ''));
    json(res, 200, inst);
  } catch (e) {
    json(res, e.status || 400, { error: String(e.message) });
  }
});

/** 列出分组下的组令牌（管理员，不返回明文） */
route('GET', '/api/groups/:id/install-tokens', (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const g = db.prepare('SELECT id,name FROM groups WHERE id = ?').get(p.id);
  if (!g) return json(res, 404, { error: 'not found' });
  json(res, 200, { group_id: g.id, group_name: g.name, tokens: probe.listGroupTokens(p.id) });
});

/** 吊销组令牌（管理员） */
route('DELETE', '/api/groups/:id/install-tokens/:tid', (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  try {
    json(res, 200, probe.revokeGroupToken(p.id, p.tid));
  } catch (e) {
    json(res, e.status || 400, { error: String(e.message) });
  }
});

// ---- servers ----
/* SSE：浏览器订阅数据变更，rev 一变立刻推送 */
route('GET', '/api/events/stream', (req, res, p, url) => {
  // EventSource 无法发送 Authorization header：
  //   1) 浏览器自动带同源 cookie（SESSION_COOKIE）
  //   2) 兜底支持 ?token=API_TOKEN
  if (!checkAuth(req, url)) return json(res, 401, { error: 'unauthorized' });
  res.writeHead(200, {
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache, no-transform',
    'Connection': 'keep-alive',
    'X-Accel-Buffering': 'no',
  });
  res.write('retry: 5000\n\n');
  res.write('event: hello\ndata: ' + JSON.stringify({ rev: dataRevision }) + '\n\n');
  sseClients.set(req, res);
  const keep = setInterval(() => { try { res.write(': ping\n\n'); } catch { clearInterval(keep); sseClients.delete(req); } }, 25000);
  const drop = () => { clearInterval(keep); sseClients.delete(req); try { res.end(); } catch { /* ignore */ } };
  res.on('close', drop);
  req.on('error', drop);
});

/* 轻量探测：?since=<rev> 只回是否有变化（几十字节） */
route('GET', '/api/events/poll', (req, res, p, url) => {
  if (!checkAuth(req, url)) return json(res, 401, { error: 'unauthorized' });
  const since = Number(url.searchParams.get('since') || 0);
  json(res, 200, { rev: dataRevision, changed: dataRevision !== since, reason: lastChangeReason, at: lastChangeAt });
});
route('GET', '/api/servers', (req, res) => {
  const rows = db.prepare('SELECT * FROM servers ORDER BY group_id, name').all();
  const today = require('./daily').dayOf(now());
  const {entranceSums,backendSums}=require('./ip-traffic');
  const totals = new Map(db.prepare(`SELECT server_id,${entranceSums} FROM split443 WHERE day=? GROUP BY server_id`).all(today).map(x=>[x.server_id,x]));
  const backends = new Map(db.prepare(`SELECT server_id,${backendSums},count(*) routes FROM backend443 WHERE day=? GROUP BY server_id`).all(today).map(x=>[x.server_id,x]));
  // 附加后端健康去抖状态（瞬时异常 vs 确认异常）
  json(res, 200, rows.map(r => ({ ...rowToServer(r), today443: totals.get(r.id) || null, backend443: backends.get(r.id) || null, health: scheduler.getHealth(r.id,r) })));
});

/**
 * 读取远端现有 HAProxy 配置（只读，不写入、不 reload）。
 * 使用表单里尚未保存的 SSH 信息建立临时连接，因此新增服务器时无需先入库。
 */
route('POST', '/api/servers/inspect', async (req, res) => {
  const b = await readBody(req);
  const host = String(b.host || '').trim();
  const username = String(b.username || '').trim();
  const authType = b.auth_type === 'password' ? 'password' : 'key';
  const configPath = String(b.config_path || '/etc/haproxy/haproxy.cfg').trim();

  if (!host) return json(res, 400, { error: '请先填写主机地址' });
  if (!username) return json(res, 400, { error: '请先填写 SSH 用户' });
  if (!ssh.validateRemotePath(configPath)) {
    return json(res, 400, { error: '配置路径无效：必须是绝对路径（如 /etc/haproxy/haproxy.cfg）且不能包含 ..' });
  }
  if (authType === 'password' && !String(b.password || '')) {
    return json(res, 400, { error: '认证方式为密码时必须填写 SSH 密码' });
  }
  if (authType === 'key' && !String(b.key_path || '').trim()) {
    return json(res, 400, { error: '认证方式为密钥时必须填写私钥路径' });
  }

  const tmp = {
    host,
    ssh_port: Number(b.ssh_port) || 22,
    username,
    auth_type: authType,
    key_path: String(b.key_path || '').trim(),
    password_enc: encryptSecret(String(b.password || '')),
    config_path: configPath,
  };

  const read = await ssh.sshReadFileResult(tmp, configPath);
  if (!read.ok) {
    return json(res, 400, { error: read.error || '读取远端配置失败', kind: read.kind || '' });
  }

  const content = read.content;
  const suggestions = inspect.suggestVars(content);
  const summary = inspect.summarize(content);

  // 组模板当前状态（用于提示是否会覆盖）
  let groupInfo = null;
  if (b.group_id) {
    const g = db.prepare('SELECT id,name,template FROM groups WHERE id = ?').get(b.group_id);
    if (g) groupInfo = { id: g.id, name: g.name, hasTemplate: !!String(g.template || '').trim() };
  }

  json(res, 200, {
    content,
    summary,
    suggestions,
    group: groupInfo,
    serverVars: inspect.extractVars(content, suggestions),
  });
});

// All writes in a server edit, including template import, commit together.
function writeServer(fn) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result=fn();
    db.exec('COMMIT');
    return result;
  } catch(e) { db.exec('ROLLBACK'); throw e; }
}

route('POST', '/api/servers', async (req, res) => {
  const b = await readBody(req);
  const mode = b.management_mode === 'ssh' ? 'ssh' : 'probe';
  if (!b.name || !b.group_id) return json(res, 400, { error: 'name, group_id required' });
  if (mode === 'ssh' && (!b.host || !b.username)) {
    return json(res, 400, { error: 'SSH 模式下必须填写主机地址和 SSH 用户' });
  }
  const g = db.prepare('SELECT id,name,template FROM groups WHERE id = ?').get(b.group_id);
  if (!g) return json(res, 400, { error: 'group not found' });
  const dupName = db.prepare('SELECT id FROM servers WHERE group_id = ? AND name = ?').get(b.group_id, String(b.name).trim());
  if (dupName) {
    return json(res, 409, { error: '该分组下已存在同名服务器：' + String(b.name).trim(), code: 'duplicate_name', group_name: g.name });
  }

  // 导入远端配置作为分组模板（可选）
  const wantImport = !!b.import_config && typeof b.template === 'string' && b.template.trim();
  let importResult = null;
  if (wantImport) {
    const exists = !!String(g.template || '').trim();
    if (exists && !b.overwrite_group_template) {
      return json(res, 409, {
        error: '该分组已有模板，请确认是否覆盖',
        code: 'group_template_exists',
        group_name: g.name,
      });
    }
    importResult = { group_id: g.id, group_name: g.name, overwritten: exists };
  }

  const saved = writeServer(()=>{
    if (importResult) db.prepare('UPDATE groups SET template=?,updated_at=? WHERE id=?')
      .run(b.template,now(),importResult.group_id);
    const id = uid();
    db.prepare(`INSERT INTO servers (id,group_id,name,host,ssh_port,username,auth_type,key_path,password_enc,config_path,service_name,reload_cmd,check_cmd,vars,extra_config,enabled,sync_enabled,management_mode,created_at,updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
      .run(id, b.group_id, b.name, b.host || '', b.ssh_port || 22, b.username || '', b.auth_type || 'key',
        b.key_path || '', mode === 'ssh' ? encryptSecret(b.password || '') : '', b.config_path || '/etc/haproxy/haproxy.cfg',
        b.service_name || 'haproxy', b.reload_cmd || '', b.check_cmd || '', JSON.stringify(b.vars || {}),
        b.extra_config || '', b.enabled === false ? 0 : 1, b.sync_enabled === false ? 0 : 1, mode, now(), now());

    const out = rowToServer(db.prepare('SELECT * FROM servers WHERE id = ?').get(id));

    // 探针模式：自动生成一次性安装 Token，前端展示安装命令
    if (mode === 'probe') {
      probe.ensureProbeKey(id);
      const panelUrl = String(b.panel_url || process.env.PUBLIC_PANEL_URL || '').trim();
      const inst = probe.createInstallToken(id, panelUrl);
      out.install = {
        token: inst.token,
        expires_at: inst.expires_at,
        ttl_minutes: inst.ttl_minutes,
        panel_url: panelUrl,
      };
    }

    if (importResult) out.import = importResult;
    return out;
  });
  json(res, 201, saved);
});

route('GET', '/api/servers/:id', (req, res, p) => {
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(p.id);
  if (!s) return json(res, 404, { error: 'not found' });
  json(res, 200, rowToServer(s));
});

route('PUT', '/api/servers/:id', async (req, res, p) => {
  const b = await readBody(req);
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(p.id);
  if (!s) return json(res, 404, { error: 'not found' });
  if (sync.publishing(s.id)) return json(res,409,{error:'正在写入配置，请稍后再编辑'});
  // 导入远端配置作为分组模板（可选）
  let importResult = null;
  if (b.import_config && typeof b.template === 'string' && b.template.trim()) {
    const gid = b.group_id ?? s.group_id;
    const g = db.prepare('SELECT id,name,template FROM groups WHERE id = ?').get(gid);
    if (!g) return json(res, 400, { error: 'group not found' });
    const exists = !!String(g.template || '').trim();
    if (exists && !b.overwrite_group_template) {
      return json(res, 409, {
        error: '该分组已有模板，请确认是否覆盖',
        code: 'group_template_exists',
        group_name: g.name,
      });
    }
    importResult = { group_id: g.id, group_name: g.name, overwritten: exists };
  }

  // 名称校验：同组内不允许重名
  const targetName = String(b.name ?? s.name).trim();
  if (!targetName) return json(res, 400, { error: '名称不能为空' });
  const targetGroup = b.group_id ?? s.group_id;
  if (targetName !== s.name || targetGroup !== s.group_id) {
    const dup = db.prepare('SELECT id FROM servers WHERE group_id = ? AND name = ? AND id <> ?').get(targetGroup, targetName, p.id);
    if (dup) {
      const g = db.prepare('SELECT name FROM groups WHERE id = ?').get(targetGroup);
      return json(res, 409, { error: '该分组下已存在同名服务器：' + targetName, code: 'duplicate_name', group_name: g ? g.name : '' });
    }
  }
  const newMode = b.management_mode === 'ssh' ? 'ssh' : (b.management_mode === 'probe' ? 'probe' : s.management_mode);
  const saved = writeServer(()=>{
    if (importResult) db.prepare('UPDATE groups SET template=?,updated_at=? WHERE id=?')
      .run(b.template,now(),importResult.group_id);
    db.prepare(`UPDATE servers SET group_id=?,name=?,host=?,ssh_port=?,username=?,auth_type=?,key_path=?,password_enc=?,
                config_path=?,service_name=?,reload_cmd=?,check_cmd=?,vars=?,extra_config=?,enabled=?,sync_enabled=?,management_mode=?,updated_at=? WHERE id=?`)
      .run(targetGroup, targetName, b.host ?? s.host, b.ssh_port ?? s.ssh_port,
        b.username ?? s.username, b.auth_type ?? s.auth_type, b.key_path ?? s.key_path,
        b.password !== undefined ? encryptSecret(b.password) : s.password_enc,
        b.config_path ?? s.config_path, b.service_name ?? s.service_name, b.reload_cmd ?? s.reload_cmd,
        b.check_cmd ?? s.check_cmd, b.vars !== undefined ? JSON.stringify(b.vars) : s.vars,
        b.extra_config ?? s.extra_config, b.enabled !== undefined ? (b.enabled ? 1 : 0) : s.enabled,
        b.sync_enabled === undefined ? s.sync_enabled : Number(!!b.sync_enabled), newMode, now(), p.id);
    // 探针模式下不保存 SSH 凭据
    if (newMode === 'probe') {
      db.prepare("UPDATE servers SET password_enc = '' WHERE id = ?").run(p.id);
    }
    // 切换到探针模式时，确保有可用 probe_key
    if (newMode === 'probe' && !s.probe_key) {
      probe.ensureProbeKey(p.id);
    }
    return rowToServer(db.prepare('SELECT * FROM servers WHERE id=?').get(p.id));
  });
  json(res, 200, saved);
});

// ---- 流量统计 ----
/** 单台服务器的流量统计（快照 + 历史） */
route('GET', '/api/servers/:id/stats', (req, res, p, url) => {
  const s = db.prepare('SELECT id,name,group_id FROM servers WHERE id = ?').get(p.id);
  if (!s) return json(res, 404, { error: 'not found' });
  const out = probe.getStats(p.id, url.searchParams.get('limit') || 120);
  json(res, 200, { server_id: s.id, server_name: s.name, group_id: s.group_id, ...out });
});

/** 全局 / 分组 流量汇总 */
route('GET', '/api/stats/traffic', (req, res, p, url) => {
  const gid = String((url.searchParams.get('group_id') || '').trim());
  let rows = db.prepare('SELECT * FROM servers').all();
  if (gid) rows = rows.filter(r => r.group_id === gid);
  const items = rows.map(r => {
    const online = r.management_mode === 'ssh' || probe.isProbeOnline(r);
    const st = parseJson(r.stats_json, null);
    const fresh=online && scheduler.freshStats(r.stats_at);
    return {
      fresh, online, server_id: r.id, server_name: r.name, group_id: r.group_id, stats_at: r.stats_at,
      in_bytes: st ? Number(st.in_bytes || 0) : 0,
      out_bytes: st ? Number(st.out_bytes || 0) : 0,
      backend_in_bytes: st ? Number(st.backend_in_bytes || 0) : 0,
      backend_out_bytes: st ? Number(st.backend_out_bytes || 0) : 0,
      sessions: st ? Number(st.sessions || 0) : 0,
      current_sessions: fresh && st ? Number(st.current_sessions || 0) : 0,
      srv_up: fresh && st ? Number(st.srv_up || 0) : 0,
      srv_down: fresh && st ? Number(st.srv_down || 0) : 0,
      srv_total: fresh && st ? Number(st.srv_total || 0) : 0,
    };
  });
  const sum = items.reduce((a, x) => {
    a.in_bytes += x.in_bytes; a.out_bytes += x.out_bytes;
    a.backend_in_bytes += x.backend_in_bytes; a.backend_out_bytes += x.backend_out_bytes;
    a.sessions += x.sessions; a.current_sessions += x.current_sessions;
    if (x.fresh) { a.srv_up += x.srv_up; a.srv_down += x.srv_down; a.srv_total += x.srv_total; }
    return a;
  }, { in_bytes: 0, out_bytes: 0, backend_in_bytes: 0, backend_out_bytes: 0, sessions: 0, current_sessions: 0, srv_up: 0, srv_down: 0, srv_total: 0 });
  json(res, 200, { group_id: gid || '', total: sum, items });
});
route('DELETE', '/api/servers/:id', (req, res, p) => {
  if (sync.publishing(p.id)) return json(res,409,{error:'正在写入配置，请稍后再删除'});
  const s = db.prepare('SELECT name FROM servers WHERE id = ?').get(p.id);
  audit(req, 'server_delete', { targetType: 'server', targetId: p.id, targetName: (s || {}).name || '', detail: '删除服务器' });
  db.prepare('DELETE FROM servers WHERE id = ?').run(p.id);
  json(res, 200, { ok: true });
});

/** 查看某服务器的探针凭据（管理员） */
route('GET', '/api/servers/:id/probe-key', async (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(p.id);
  if (!s) return json(res, 404, { error: 'not found' });
  const key = probe.ensureProbeKey(p.id);
  json(res, 200, { server_id: s.id, server_name: s.name, probe_key: key });
});

/** 生成一次性安装 Token（管理员） */
route('POST', '/api/servers/:id/install-token', async (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(p.id);
  if (!s) return json(res, 404, { error: 'not found' });
  const b = await readBody(req).catch(() => ({}));
  const panelUrl = String(b.panel_url || process.env.PUBLIC_PANEL_URL || '').trim();
  try {
    const inst = probe.createInstallToken(p.id, panelUrl,
      Math.min(Number(b.ttl_minutes) || probe.INSTALL_TOKEN_TTL_MINUTES, 1440));
    json(res, 200, inst);
  } catch (e) {
    json(res, e.status || 400, { error: String(e.message) });
  }
});

/** 升级该服务器的 agent 到最新版（探针模式） */
route('POST', '/api/servers/:id/upgrade-agent', async (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(p.id);
  if (!s) return json(res, 404, { error: 'not found' });
  if (sync.modeOf(s) !== 'probe') {
    return json(res, 400, { error: '仅探针模式支持远程升级 agent（SSH 模式请用安装命令重装）' });
  }
  try {
    const task = probe.createTask(s.id, 'upgrade', {});
    const done = await probe.waitTask(task.id, Number(process.env.PROBE_UPGRADE_TIMEOUT_MS || 120000));
    if (!done) return json(res, 200, { ok: false, message: '探针未响应（可能离线或版本过旧，请用安装命令重装）' });
    if (done.status !== 'ok') return json(res, 200, { ok: false, message: done.error || '升级失败' });
    const r = done.result || {};
    sync.logSync({
      serverId: s.id, serverName: s.name, groupId: s.group_id,
      action: 'upgrade-agent', status: 'ok',
      message: r.message || 'agent 升级任务完成', changes: {},
    });
    json(res, 200, { ok: true, message: r.message || 'agent 升级任务完成', upgraded: !!r.upgraded, from: r.from || s.agent_version });
  } catch (e) {
    json(res, 200, { ok: false, message: String(e.message || e) });
  }
});

route('POST', '/api/servers/:id/haproxy', async (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const b = await readBody(req).catch(() => ({}));
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(p.id);
  if (!s) return json(res, 404, { error: 'not found' });
  if (b.batch && (!s.enabled || !s.sync_enabled)) return json(res,200,{ok:true,skipped:true,message:'已停用或不参与同步'});
  const action = String(b.action || 'install');
  if (!['install','uninstall','start'].includes(action)) {
    return json(res, 400, { error: 'action 必须是 install、uninstall 或 start' });
  }
  const mode = sync.modeOf(s);
  try {
    if (mode === 'probe') {
      if (!probe.isProbeOnline(s)) {
        return json(res, 200, { ok: false, message: '探针离线，无法执行' });
      }
      const task = probe.createTask(s.id, action === 'start' ? 'start_haproxy' : 'haproxy_manage', {
        action, service_name: s.service_name || '', config_path: s.config_path || '',
      });
      const done = await probe.waitTask(task.id, Number(process.env.PROBE_HA_TIMEOUT_MS || 600000));
      if (!done) return json(res, 200, { ok: false, message: '探针未响应（可能离线）' });
      if (done.status==='skipped') return json(res,200,{ok:true,skipped:true,message:done.error});
      if (done.status !== 'ok') {
        sync.logSync({
          serverId: s.id, serverName: s.name, groupId: s.group_id,
          action: 'haproxy-' + action, status: 'error', message: done.error || '执行失败', changes: {},
        });
        return json(res, 200, { ok: false, message: done.error || '执行失败' });
      }
      const r = done.result || {};
      // 回写安装状态
      if (typeof r.installed === 'boolean') {
        db.prepare('UPDATE servers SET haproxy_installed = ?, haproxy_version = ?, updated_at = ? WHERE id = ?')
          .run(r.installed ? 1 : 0, String(r.version || ''), now(), s.id);
      }
      // agent 侧显式返回 ok:false 时代表操作实际失败（任务本身执行完成了）
      const agentFailed = r.ok === false;
      sync.logSync({
        serverId: s.id, serverName: s.name, groupId: s.group_id,
        action: 'haproxy-' + action, status: agentFailed ? 'error' : 'ok',
        message: (action === 'install' ? '安装 HAProxy: ' : action === 'start' ? '启动 HAProxy: ' : '卸载 HAProxy: ') + (r.message || '完成'), changes: {},
      });
      if (!agentFailed) {
        audit(req, 'server_haproxy_' + action, {
          targetType: 'server', targetName: s.name,
          detail: (action === 'install' ? '安装 haproxy: ' : '卸载 haproxy: ') + s.name,
        });
      }
      return json(res, 200, {
        ok: !agentFailed, action,
        installed: r.installed !== undefined ? r.installed : undefined,
        version: r.version || '',
        service_state: r.service_state || '',
        backup_dir: r.backup_dir || '',
        message: r.message || '完成',
      });
    }
    // SSH 模式：直接远程执行
    if (sync.publishing(s.id)) return json(res,409,{error:'正在写入配置，请稍后再试'});
    const svc = s.service_name || 'haproxy';
    const cmd = action === 'start'
      ? ('haproxy -c -f ' + ssh.shellQuote(s.config_path || '/etc/haproxy/haproxy.cfg') + ' && systemctl enable --now ' + ssh.shellQuote(svc))
      : action === 'install'
      ? ('command -v haproxy >/dev/null 2>&1 || (apt-get update -y >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y haproxy) || yum install -y haproxy || dnf install -y haproxy || apk add --no-cache haproxy')
      : ('systemctl stop ' + svc + ' 2>&1; systemctl disable ' + svc + ' 2>&1; DEBIAN_FRONTEND=noninteractive apt-get remove -y haproxy 2>&1 || yum remove -y haproxy || dnf remove -y haproxy || apk del haproxy');
    const out = await sync.withSshWrite(s,()=>ssh.sshExec(s, cmd + ' 2>&1', { timeout: 600000 }));
    const okFlag = !!out.ok;
    sync.logSync({
      serverId: s.id, serverName: s.name, groupId: s.group_id,
      action: 'haproxy-' + action, status: okFlag ? 'ok' : 'error',
      message: (okFlag ? (action === 'start' ? '启动 HAProxy: ' : '完成: ') : '失败: ') + String(out.stdout || out.stderr || '').slice(0, 300), changes: {},
    });
    audit(req, 'server_haproxy_' + action, { targetType: 'server', targetName: s.name, detail: action + ' haproxy ' + s.name });
    json(res, 200, { ok: okFlag, action, message: String(out.stdout || out.stderr || (okFlag ? '完成' : '失败')).slice(0, 500) });
  } catch (e) {
    json(res, 200, { ok: false, message: String(e.message || e) });
  }
});

route('POST', '/api/servers/:id/reload', async (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const b = await readBody(req).catch(() => ({}));
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(p.id);
  if (!s) return json(res, 404, { error: 'not found' });
  const graceful = b.graceful !== false;
  const mode = sync.modeOf(s);
  try {
    if (mode === 'probe') {
      // 探针模式：下发 reload 任务给 agent 执行
      if (!probe.isProbeOnline(s)) {
        return json(res, 200, { ok: false, message: '探针离线，无法执行重载' });
      }
      const task = probe.createTask(s.id, 'reload', {
        graceful,
        service_name: s.service_name || '',
        reload_cmd: s.reload_cmd || '',
      });
      const done = await probe.waitTask(task.id, Number(process.env.PROBE_RELOAD_TIMEOUT_MS || 60000));
      if (!done) return json(res, 200, { ok: false, message: '探针未响应（可能离线）' });
      if (done.status !== 'ok') {
        sync.logSync({
          serverId: s.id, serverName: s.name, groupId: s.group_id,
          action: 'reload', status: 'error', message: done.error || '重载失败', changes: {},
        });
        return json(res, 200, { ok: false, message: done.error || '重载失败' });
      }
      const r = done.result || {};
      sync.logSync({
        serverId: s.id, serverName: s.name, groupId: s.group_id,
        action: 'reload', status: 'ok',
        message: (graceful ? '平滑重载: ' : '重载: ') + (r.message || '完成'), changes: {},
      });
      audit(req, 'server_reload', { targetType: 'server', targetId: s.id, targetName: s.name, detail: (graceful ? '平滑重载' : '重载') + ' ' + s.name });
      return json(res, 200, { ok: true, message: r.message || '重载完成', graceful, service_state: r.service_state || '' });
    }
    // SSH 模式：直接远程执行 reload
    if (sync.publishing(s.id)) return json(res,409,{error:'正在写入配置，请稍后再试'});
    const svc = s.service_name || 'haproxy';
    const cmd = s.reload_cmd || ('systemctl reload ' + svc);
    const out = await sync.withSshWrite(s,()=>ssh.sshExec(s, cmd + ' 2>&1', { timeout: 60000 }));
    const okFlag = !!out.ok;
    sync.logSync({
      serverId: s.id, serverName: s.name, groupId: s.group_id,
      action: 'reload', status: okFlag ? 'ok' : 'error',
      message: (okFlag ? '重载完成: ' : '重载失败: ') + String(out.stdout || out.stderr || '').slice(0, 300), changes: {},
    });
    audit(req, 'server_reload', { targetType: 'server', targetId: s.id, targetName: s.name, detail: '重载 ' + s.name });
    json(res, 200, { ok: okFlag, message: String(out.stdout || out.stderr || (okFlag ? '重载完成' : '重载失败')).slice(0, 500), graceful });
  } catch (e) {
    json(res, 200, { ok: false, message: String(e.message || e) });
  }
});

route('POST', '/api/servers/:id/test', async (req, res, p) => {
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(p.id);
  if (!s) return json(res, 404, { error: 'not found' });
  // Probe mode goes through the agent task channel; SSH mode logs in directly.
  const mode = sync.modeOf(s);
  if (mode === 'probe') {
    try {
      json(res, 200, await sync.probeTestServer(s, Number(process.env.PROBE_TEST_TIMEOUT_MS || 15000)));
    } catch (e) {
      json(res, 200, { ok: false, ms: 0, version: '', hostname: '', output: String(e.message || e), mode: 'probe' });
    }
    return;
  }
  json(res, 200, await ssh.sshTest(s));
});

// ---- preview / diff / sync ----
route('GET', '/api/servers/:id/preview', (req, res, p) => {
  try { json(res, 200, sync.previewConfig(p.id)); }
  catch (e) { json(res, 400, { error: String(e.message) }); }
});

route('GET', '/api/servers/:id/remote-config', async (req, res, p) => {
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(p.id);
  if (!s) return json(res, 404, { error: 'not found' });
  // 探针模式：通过 agent 回传配置全文；SSH 模式：中心直接读取
  if (sync.modeOf(s) === 'probe') {
    try {
      const rr = await sync.probeReadConfig(s, Number(process.env.PROBE_READ_TIMEOUT_MS || 20000));
      json(res, 200, { content: rr.content, mode: 'probe', syntax_ok: rr.syntax_ok !== false, syntax_output: rr.syntax_output || '' });
    } catch (e) {
      json(res, 200, { content: s.last_config || '', mode: 'probe', stale: true, error: String(e.message) });
    }
    return;
  }
  const c = await ssh.sshReadFile(s, s.config_path);
  json(res, 200, { content: c, mode: 'ssh' });
});

route('GET', '/api/servers/:id/diff', async (req, res, p) => {
  try { json(res, 200, await sync.checkRemote(p.id)); }
  catch (e) { json(res, 500, { error: String(e.message) }); }
});

route('POST', '/api/servers/:id/sync', async (req, res, p) => {
  const b = await readBody(req).catch(() => ({}));
  try { json(res, 200, await sync.syncServer(p.id, { dryRun: b.dryRun, reload: b.reload, skipUnchanged: b.skipUnchanged })); }
  catch (e) { json(res, 500, { error: String(e.message) }); }
});

route('POST', '/api/groups/:id/sync', async (req, res, p) => {
  const b = await readBody(req).catch(() => ({}));
  try { json(res, 200, await sync.syncGroup(p.id, { dryRun: b.dryRun, reload: b.reload, skipUnchanged: b.skipUnchanged })); }
  catch (e) { json(res, 500, { error: String(e.message) }); }
});

route('POST', '/api/groups/:id/reload', async (req, res, p) => {
  const g = db.prepare('SELECT * FROM groups WHERE id = ?').get(p.id);
  if (!g) return json(res, 404, { error: 'not found' });
  const b = await readBody(req).catch(() => ({}));
  const graceful = b.graceful !== false;
  const servers = db.prepare('SELECT * FROM servers WHERE group_id = ? AND enabled = 1 AND sync_enabled = 1 ORDER BY name').all(p.id);
  const results = [];
  for (const selected of servers) {
    const s=db.prepare('SELECT * FROM servers WHERE id=?').get(selected.id);
    if (!s || !s.enabled || !s.sync_enabled || s.group_id!==selected.group_id) {
      results.push({id:selected.id,server:selected.name,ok:true,skipped:true,message:'已停用、已移组或不参与操作'});
      continue;
    }
    try {
      const mode = sync.modeOf(s);
      if (mode === 'probe') {
        if (!probe.isProbeOnline(s)) { results.push({ id: s.id, server: s.name, ok: false, message: '探针离线' }); continue; }
        const task = probe.createTask(s.id, 'reload', { graceful, service_name: s.service_name || '', reload_cmd: s.reload_cmd || '' });
        const done = await probe.waitTask(task.id, Number(process.env.PROBE_RELOAD_TIMEOUT_MS || 60000));
        results.push({
          id: s.id, server: s.name,
          ok: ['ok','skipped'].includes(done?.status), skipped: done?.status==='skipped',
          message: done ? (done.result?.message || done.error || '') : '探针未响应',
        });
      } else {
        const svc = s.service_name || 'haproxy';
        const out = await sync.withSshWrite(s,()=>ssh.sshExec(s, (s.reload_cmd || ('systemctl reload ' + svc)) + ' 2>&1', { timeout: 60000 }));
        results.push({ id: s.id, server: s.name, ok: !!out.ok, message: String(out.stdout || out.stderr || '').slice(0, 200) });
      }
    } catch (e) { results.push({ id: s.id, server: s.name, ok: false, message: String(e.message) }); }
  }
  audit(req, 'group_reload', { targetType: 'group', targetId: g.id, targetName: g.name, detail: '平滑重载本组 ' + results.length + ' 台' });
  json(res, 200, { ok: true, total: results.length, results });
});

route('POST', '/api/sync-all', async (req, res) => {
  const b = await readBody(req).catch(() => ({}));
  try { json(res, 200, await sync.syncAll({ dryRun: b.dryRun, reload: b.reload, skipUnchanged: b.skipUnchanged })); }
  catch (e) { json(res, 500, { error: String(e.message) }); }
});


// ============================================================
// 审计日志
// ============================================================
route('GET', '/api/audit', (req, res, p, url) => {
  const limit = Number(url.searchParams.get('limit') || 200);
  const offset = Number(url.searchParams.get('offset') || 0);
  json(res, 200, listAudit(limit, offset));
});

route('DELETE', '/api/audit', (req, res) => {
  if (!requireAdmin(req, res)) return;
  audit(req, 'audit_clear', { targetType: 'system', detail: '清空审计日志' });
  db.prepare('DELETE FROM audit_log').run();
  json(res, 200, { ok: true });
});

// ============================================================
// 告警
// ============================================================
route('GET', '/api/alerts/settings', (req, res) => {
  json(res, 200, alert.alertSettings());
});

route('PUT', '/api/alerts/settings', async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const b = await readBody(req).catch(() => ({}));
  let next;
  try { next=alert.saveAlertSettings(b); } catch(e) { return json(res,400,{error:e.message}); }
  audit(req, 'alert_settings_update', { targetType: 'system', detail: '更新告警设置' });
  json(res, 200, next);
});

route('GET', '/api/alerts', (req, res, p, url) => {
  const limit = Number(url.searchParams.get('limit') || 100);
  json(res, 200, alert.listAlerts(limit));
});

route('DELETE', '/api/alerts', (req, res) => {
  if (!requireAdmin(req, res)) return;
  audit(req, 'alert_clear', { targetType: 'system', detail: '清空告警记录' });
  alert.clearAlerts();
  json(res, 200, { ok: true });
});

/** 手动触发一次告警测试（验证 webhook 是否通） */
route('POST', '/api/alerts/test', async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const cfg = alert.alertSettings();
  if (!cfg.webhook) return json(res, 400, { error: '尚未配置 webhook 地址' });
  const row = alert.raiseAlert({
    type: 'test', level: 'info',
    message: '这是一条测试告警：HAProxy 面板 webhook 配置验证',
    detail: '收到即表示 webhook 推送正常。',
  });
  json(res, 200, { ok: true, message: '已发送测试告警，请检查接收端', alert: row });
});

// ============================================================
// 配置版本历史
// ============================================================
route('GET', '/api/servers/:id/versions', (req, res, p, url) => {
  const limit = Number(url.searchParams.get('limit') || 30);
  json(res, 200, versions.listVersions(p.id, limit));
});

route('GET', '/api/versions/:vid', (req, res, p) => {
  const v = versions.getVersion(p.vid);
  if (!v) return json(res, 404, { error: 'not found' });
  json(res, 200, v);
});

route('GET', '/api/servers/:id/versions/:vid/diff', (req, res, p) => {
  const v = versions.getVersion(p.vid);
  if (!v || v.server_id!==p.id) return json(res, 404, { error: 'not found' });
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(p.id);
  if (!s || !s.last_config) return json(res,409,{error:'尚未采集配置，无法比较'});
  const current = s.last_config;
  const diff = sync.diffSummary(current, v.content || '');
  json(res, 200, { version: { id: v.id, created_at: v.created_at, source: v.source, message: v.message, size: (v.content || '').length }, diff });
});

/** 回滚到指定版本 */
route('POST', '/api/servers/:id/versions/:vid/rollback', async (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const v = versions.getVersion(p.vid);
  if (!v || v.server_id!==p.id) return json(res, 404, { error: 'not found' });
  const s = db.prepare('SELECT * FROM servers WHERE id = ?').get(p.id);
  if (!s) return json(res, 404, { error: 'server not found' });
  if (!s.enabled || !s.sync_enabled) return json(res,409,{error:'该服务器已关闭配置同步'});
  try {
    const message='回滚到版本 #'+v.id;
    const respondSkipped=r=>{
      audit(req,'config_rollback',{targetType:'server',targetId:s.id,targetName:s.name,detail:r.message});
      return json(res,200,r);
    };
    if (sync.modeOf(s)==='ssh') {
      const r=await sync.rollbackToVersion(s,v.content,{message});
      if (!r.ok) return json(res,r.cancelled?409:500,{error:r.error,rolled_back:r.rolledBack,applied:r.applied});
      if (r.skipped) return respondSkipped(r);
      audit(req,'config_rollback',{targetType:'server',targetId:s.id,targetName:s.name,detail:message});
      return json(res,200,{ok:true,message,mode:'ssh'});
    }
    const before = await sync.probeReadConfig(s,Number(process.env.PROBE_READ_TIMEOUT_MS || 20000),true);
    sync.assertTarget(s);
    if (!before.missing && before.content===v.content) return respondSkipped(sync.skipRollback(s,message));
    versions.saveVersion(s.id,before.content,{source:'before-rollback',message:'回滚前的远端配置'});
    // 探针模式下最安全的做法是走 apply_config 任务：校验候选配置 + 替换 + reload
    const task = probe.createTask(s.id, 'apply_config', {
      content: v.content,
      config_path: s.config_path,
      reload: true,
      reload_cmd: s.reload_cmd || '',
      service_name: s.service_name || 'haproxy',
    });
    const done = await probe.waitTask(task.id, Number(process.env.PROBE_APPLY_TIMEOUT_MS || 10 * 60 * 1000));
    if (!done) return json(res, 500, { error: '探针未响应，回滚超时' });
    if (done.status !== 'ok') {
      return json(res, 500, { error: done.error || '回滚失败' });
    }
    db.prepare('UPDATE servers SET last_config = ?, last_config_at = ?, last_sync_at = ?, last_status = ?, updated_at = ? WHERE id = ?')
      .run(v.content, now(), now(), 'ok', now(), s.id);
    versions.saveVersion(s.id, v.content, { source: 'rollback', message: '回滚到版本 #' + v.id });
    sync.logSync({
      serverId: s.id, serverName: s.name, groupId: s.group_id,
      action: 'rollback', status: 'ok',
      message: '已回滚到配置版本 #' + v.id, changes: {},
    });
    audit(req, 'config_rollback', { targetType: 'server', targetId: s.id, targetName: s.name, detail: '回滚到版本 #' + v.id });
    json(res, 200, { ok: true, message: '已回滚到版本 #' + v.id });
  } catch (e) {
    json(res, 500, { error: String(e.message || e) });
  }
});

route('DELETE', '/api/versions/:vid', (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const v = versions.getVersion(p.vid);
  if (v) audit(req, 'version_delete', { targetType: 'server', targetId: v.server_id, targetName: v.server_name, detail: '删除配置版本 #' + p.vid });
  versions.deleteVersion(p.vid);
  json(res, 200, { ok: true });
});

// ============================================================
// 独立模板
// ============================================================
route('GET', '/api/templates', (req, res) => {
  json(res, 200, versions.listTemplates());
});

route('GET', '/api/templates/:id', (req, res, p) => {
  const t = versions.getTemplate(p.id);
  if (!t) return json(res, 404, { error: 'not found' });
  json(res, 200, t);
});

route('POST', '/api/templates', async (req, res) => {
  if (!requireAdmin(req, res)) return;
  const b = await readBody(req);
  try {
    const t = versions.createTemplate({ name: b.name, description: b.description, content: b.content });
    audit(req, 'template_create', { targetType: 'template', targetId: t.id, targetName: t.name, detail: '新建模板' });
    json(res, 201, t);
  } catch (e) {
    json(res, e.status || 400, { error: String(e.message) });
  }
});

route('PUT', '/api/templates/:id', async (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const b = await readBody(req);
  try {
    const t = versions.updateTemplate(p.id, b);
    audit(req, 'template_update', { targetType: 'template', targetId: t.id, targetName: t.name, detail: '修改模板' });
    json(res, 200, t);
  } catch (e) {
    json(res, e.status || 400, { error: String(e.message) });
  }
});

route('DELETE', '/api/templates/:id', (req, res, p) => {
  if (!requireAdmin(req, res)) return;
  const t = versions.getTemplate(p.id);
  if (t) audit(req, 'template_delete', { targetType: 'template', targetId: p.id, targetName: t.name, detail: '删除模板' });
  versions.deleteTemplate(p.id);
  json(res, 200, { ok: true });
});

// ============================================================
// 批量操作
// ============================================================
route('POST', '/api/servers/batch', async (req, res) => {
  const b = await readBody(req).catch(() => ({}));
  const ids = Array.isArray(b.ids) ? [...new Set(b.ids.map(String).filter(Boolean))] : [];
  const action = String(b.action || '').trim();
  if (!ids.length) return json(res, 400, { error: '请先选择服务器' });
  const servers = ids.map(id => db.prepare('SELECT * FROM servers WHERE id = ?').get(id)).filter(Boolean);
  if (!servers.length) return json(res, 404, { error: '未找到选中的服务器' });

  if (action === 'move') {
    const gid = String(b.group_id || '');
    if (!gid) return json(res, 400, { error: '请选择目标分组' });
    const g = db.prepare('SELECT id,name FROM groups WHERE id = ?').get(gid);
    if (!g) return json(res, 400, { error: '目标分组不存在' });
    const moved = [];
    const failed = [];
    for (const s of servers) {
      try {
        if (sync.publishing(s.id)) throw Error('正在写入配置，请稍后再移动');
        let newName = s.name;
        let i = 2;
        while (db.prepare('SELECT 1 FROM servers WHERE group_id = ? AND name = ? AND id <> ?').get(gid, newName, s.id)) {
          newName = s.name + '-' + i; i++;
        }
        db.prepare('UPDATE servers SET group_id = ?, name = ?, updated_at = ? WHERE id = ?').run(gid, newName, now(), s.id);
        moved.push({ id: s.id, name: newName });
      } catch (e) { failed.push({ id: s.id, error: String(e.message) }); }
    }
    audit(req, 'batch_move', { targetType: 'group', targetId: gid, targetName: g.name, detail: '移动 ' + moved.length + ' 台服务器' });
    return json(res, 200, { ok: true, action, moved, failed });
  }

  if (['enable','disable','delete'].includes(action)) {
    if (action==='delete' && !requireAdmin(req,res)) return;
    const results=servers.map(s=>{
      try {
        if (action!=='enable' && sync.publishing(s.id)) throw Error('正在写入配置，请稍后再试');
        if (action==='delete') db.prepare('DELETE FROM servers WHERE id=?').run(s.id);
        else db.prepare('UPDATE servers SET enabled=?,updated_at=? WHERE id=?').run(Number(action==='enable'),now(),s.id);
        return {id:s.id,server:s.name,ok:true};
      } catch(e) { return {id:s.id,server:s.name,ok:false,error:e.message}; }
    });
    const count=results.filter(x=>x.ok).length;
    audit(req,'batch_'+action,{targetType:'server',targetName:servers.map(s=>s.name).join(','),detail:'完成 '+count+'/'+results.length});
    return json(res,200,{ok:count===results.length,action,total:results.length,count,results});
  }

  if (action === 'sync') {
    const opts = { dryRun: !!b.dryRun, reload: b.reload !== false, skipUnchanged: b.skipUnchanged !== false };
    const results = [];
    for (const s of servers) {
      try { results.push({ id: s.id, server: s.name, ...(await sync.syncServer(s.id, {...opts,expectedGroup:s.group_id})) }); }
      catch (e) { results.push({ id: s.id, server: s.name, ok: false, error: String(e.message) }); }
    }
    audit(req, 'batch_sync', { targetType: 'server', targetName: servers.map(s => s.name).join(','), detail: '批量同步 ' + servers.length + ' 台' });
    return json(res, 200, { ok: true, action, total: results.length, results });
  }

  if (action === 'reload') {
    const results = [];
    for (const selected of servers) {
      const s=db.prepare('SELECT * FROM servers WHERE id=?').get(selected.id);
      if (!s || !s.enabled || !s.sync_enabled || s.group_id!==selected.group_id) {
        results.push({id:selected.id,server:selected.name,ok:true,skipped:true,message:'已停用、已移组或不参与操作'});
        continue;
      }
      try {
        const mode = sync.modeOf(s);
        if (mode === 'probe') {
          if (!probe.isProbeOnline(s)) { results.push({ id: s.id, server: s.name, ok: false, message: '探针离线' }); continue; }
          const task = probe.createTask(s.id, 'reload', { graceful: true, service_name: s.service_name || '', reload_cmd: s.reload_cmd || '' });
          const done = await probe.waitTask(task.id, Number(process.env.PROBE_RELOAD_TIMEOUT_MS || 60000));
          results.push({
            id: s.id, server: s.name,
            ok: ['ok','skipped'].includes(done?.status), skipped: done?.status==='skipped',
            message: done ? (done.result?.message || done.error || '') : '探针未响应',
          });
        } else {
          const svc = s.service_name || 'haproxy';
          const out = await sync.withSshWrite(s,()=>ssh.sshExec(s, (s.reload_cmd || ('systemctl reload ' + svc)) + ' 2>&1', { timeout: 60000 }));
          results.push({ id: s.id, server: s.name, ok: !!out.ok, message: String(out.stdout || out.stderr || '').slice(0, 200) });
        }
      } catch (e) { results.push({ id: s.id, server: s.name, ok: false, message: String(e.message) }); }
    }
    audit(req, 'batch_reload', { targetType: 'server', targetName: servers.map(s => s.name).join(','), detail: '批量平滑重载 ' + servers.length + ' 台' });
    return json(res, 200, { ok: true, action, total: results.length, results });
  }

  if (action === 'upgrade-agent') {
    const results = [];
    for (const selected of servers) {
      const s=db.prepare('SELECT * FROM servers WHERE id=?').get(selected.id);
      if (!s || !s.enabled || s.group_id!==selected.group_id) {
        results.push({id:selected.id,server:selected.name,ok:true,skipped:true,message:'已停用、已移组或不参与操作'});
        continue;
      }
      if (sync.modeOf(s) !== 'probe') { results.push({ id: s.id, server: s.name, ok: false, message: '仅探针模式支持' }); continue; }
      try {
        const task = probe.createTask(s.id, 'upgrade', {});
        const done = await probe.waitTask(task.id, Number(process.env.PROBE_UPGRADE_TIMEOUT_MS || 120000));
        results.push({
          id: s.id, server: s.name,
          ok: ['ok','skipped'].includes(done?.status), skipped: done?.status==='skipped',
          message: done ? (done.result?.message || done.error || '') : '探针未响应',
          upgraded: !!(done && done.result?.upgraded),
        });
      } catch (e) { results.push({ id: s.id, server: s.name, ok: false, message: String(e.message) }); }
    }
    audit(req, 'batch_upgrade', { targetType: 'server', targetName: servers.map(s => s.name).join(','), detail: '批量升级 agent ' + servers.length + ' 台' });
    return json(res, 200, { ok: true, action, total: results.length, results });
  }

  if (action === 'rename') {
    const prefix = String(b.prefix || '').trim();
    if (!prefix) return json(res, 400, { error: '请填写名称前缀' });
    const results = [];
    for (const s of servers) {
      try {
        let newName = prefix + s.name;
        let i = 2;
        while (db.prepare('SELECT 1 FROM servers WHERE group_id = ? AND name = ? AND id <> ?').get(s.group_id, newName, s.id)) {
          newName = prefix + s.name + '-' + i; i++;
        }
        db.prepare('UPDATE servers SET name = ?, updated_at = ? WHERE id = ?').run(newName, now(), s.id);
        results.push({ id: s.id, server: s.name, ok: true, newName });
      } catch (e) { results.push({ id: s.id, server: s.name, ok: false, error: String(e.message) }); }
    }
    audit(req, 'batch_rename', { targetType: 'server', targetName: servers.map(s => s.name).join(','), detail: '批量重命名（前缀 ' + prefix + '）' });
    return json(res, 200, { ok: true, action, results });
  }

  return json(res, 400, { error: '未知批量操作: ' + action });
});

// ============================================================
// 健康去抖状态
// ============================================================
route('GET', '/api/servers/:id/health', (req, res, p) => {
  json(res, 200, scheduler.getHealth(p.id));
});

// ============================================================
// 每日流量（按天汇总，长期保留）
// ============================================================
route('GET', '/api/flow443', (req,res,p,url) => {
  const days=Math.min(365,Math.max(1,Math.floor(Number(url.searchParams.get('days')) || 30)));
  json(res,200,require('./ip-traffic').report(db,days,'',now(),String(url.searchParams.get('group_id')||'')));
});

route('GET', '/api/ip-traffic', (req, res, p, url) => {
  const days = Math.min(365,Math.max(1,Math.floor(Number(url.searchParams.get('days')) || 30)));
  json(res,200,require('./ip-traffic').summary(db,days));
});

route('GET', '/api/daily-stats', (req, res, p, url) => {
  const gid = String(url.searchParams.get('group_id') || '');
  const days = Math.min(365,Math.max(1,Math.floor(Number(url.searchParams.get('days')) || 30)));
  const start = require('./daily').dayOf(new Date(Date.now()-(days-1)*86400000).toISOString());
  const rows=db.prepare(`SELECT day,sum(in_bytes) in_bytes,sum(out_bytes) out_bytes,
    sum(be_in_bytes) be_in_bytes,sum(be_out_bytes) be_out_bytes,sum(sessions) sessions,
    count(*) servers,max(samples) samples,sum(srv_down) srv_down,
    min(scope443) scope443, CASE WHEN max(coverage)=0 THEN 0 WHEN min(coverage)<2 THEN 1 ELSE 2 END coverage
    FROM daily_stats WHERE day>=? AND (?='' OR group_id=?) GROUP BY day, (scope443>0) ORDER BY day DESC,scope443 DESC`).all(start,gid,gid);
  json(res,200,rows);
});

// ---- logs ----
route('GET', '/api/logs', (req, res, p, url) => {
  const limit = Math.min(Number(url.searchParams.get('limit') || 100), 500);
  const serverId = url.searchParams.get('server_id');
  const groupId = url.searchParams.get('group_id');
  let sql = 'SELECT * FROM sync_logs WHERE 1=1';
  const args = [];
  if (serverId) { sql += ' AND server_id = ?'; args.push(serverId); }
  if (groupId) { sql += ' AND group_id = ?'; args.push(groupId); }
  sql += ' ORDER BY id DESC LIMIT ?';
  args.push(limit);
  const rows = db.prepare(sql).all(...args);
  json(res, 200, rows.map(r => ({ ...r, changes: parseJson(r.changes, {}) })));
});

route('DELETE', '/api/logs', (req, res) => {
  db.prepare('DELETE FROM sync_logs').run();
  json(res, 200, { ok: true });
});

// ---- stats ----
route('GET', '/api/stats', (req, res) => {
  const g = db.prepare('SELECT COUNT(*) c FROM groups').get().c;
  const s = db.prepare('SELECT COUNT(*) c FROM servers').get().c;
  const e = db.prepare('SELECT COUNT(*) c FROM servers WHERE enabled = 1').get().c;
  const recent = db.prepare('SELECT * FROM sync_logs ORDER BY id DESC LIMIT 10').all();
  let disk=null;
  try { disk=scheduler.diskUsage(); } catch (e) { console.error('[disk]',e.message); }
  json(res, 200, { groups: g, servers: s, enabled_servers: e, recent_logs: recent, disk });
});

// ---------------- server ----------------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;

  if (req.method === 'OPTIONS') {
    res.writeHead(204, { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type,Authorization' });
    res.end();
    return;
  }

  if (pathname.startsWith('/api/')) {
    // 登录相关接口无需鉴权
    const publicPaths = ['/api/auth/login', '/api/auth/logout', '/api/auth/me',
      '/api/probe/register', '/api/probe/poll'];
    const isPublic = publicPaths.includes(pathname)
      || /^\/api\/probe\/task\/[^/]+\/complete$/.test(pathname);
    if (!isPublic && !checkAuth(req, url)) {
      return json(res, 401, { error: 'unauthorized' });
    }
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const m = r.re.exec(pathname);
      if (!m) continue;
      const params = {};
      r.keys.forEach((k, i) => params[k] = decodeURIComponent(m[i + 1]));
      try {
        await r.handler(req, res, params, url);
      } catch (e) {
        if (!res.headersSent) json(res, 500, { error: String(e.message || e) });
      }
      if (req.method === 'POST' || req.method === 'PUT' || req.method === 'DELETE') {
        if (r.pattern !== '/api/probe/poll' && r.pattern !== '/api/servers/inspect') notifyChange();
      }
      return;
    }
    return json(res, 404, { error: 'no route' });
  }

  serveStatic(req, res, pathname);

// keep-alive 超时：Node 默认 5s，而 agent 轮询间隔正好 5s，容易在服务端关闭空闲连接的瞬间复用已失效的 socket，
// 导致 agent 侧 socket hang up（面板上表现为该机状态/流量为空）。放宽到 120s。
server.keepAliveTimeout = 120000;
server.headersTimeout = 130000;
});

// ---------------- bootstrap ----------------
function bootstrap() {
  const count = db.prepare('SELECT COUNT(*) c FROM users').get().c;
  if (count === 0) {
    const envUser = process.env.ADMIN_USER || 'admin';
    const envPass = process.env.ADMIN_PASSWORD || '';
    if (!envPass) {
      console.error('WARNING: no user exists and ADMIN_PASSWORD is not set — panel login is disabled.');
      console.error('         Set ADMIN_PASSWORD in the environment file, then restart.');
    } else {
      createUser(envUser, envPass, 'admin');
      console.log(`Created initial admin user: ${envUser}`);
    }
  }
  purgeSessions();
  setInterval(purgeSessions, 3600 * 1000).unref();
  // 定期清理超时的探针任务：agent 掉线后其遗留的 pending/running 任务
  // 不会被任何 agent 轮询触发清理，这里由面板侧兜底。
  try { probe.cleanupStaleTasks(); } catch (e) { /* 忽略 */ }
  setInterval(() => {
    try { probe.cleanupStaleTasks(); } catch (e) { /* 忽略 */ }
  }, 60 * 1000).unref();
  // 调度器：分组自动同步 / 后端健康去抖 / 告警巡检
  try { scheduler.start(); } catch (e) { console.error('[scheduler] 启动失败:', e.message); }
}

bootstrap();

server.listen(PORT, HOST, () => {
  console.log(`HAProxy Panel listening on http://${HOST}:${PORT}`);
  console.log(`Data dir: ${require('./db').DATA_DIR}`);
  if (API_TOKEN) console.log('API_TOKEN enabled (bearer / ?token=)');
});

module.exports = { server };

