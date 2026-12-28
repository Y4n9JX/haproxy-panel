const { DatabaseSync } = require('node:sqlite');
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');

const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, '..', 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new DatabaseSync(path.join(DATA_DIR, 'haproxy-panel.db'));
db.exec('PRAGMA journal_mode = WAL');
db.exec('PRAGMA foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS groups (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE,
  description   TEXT DEFAULT '',
  template      TEXT DEFAULT '',
  vars          TEXT DEFAULT '{}',
  sync_interval INTEGER DEFAULT 0,
  auto_sync     INTEGER DEFAULT 0,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS servers (
  id            TEXT PRIMARY KEY,
  group_id      TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  host          TEXT NOT NULL,
  ssh_port      INTEGER DEFAULT 22,
  username      TEXT NOT NULL,
  auth_type     TEXT NOT NULL DEFAULT 'key',
  key_path      TEXT DEFAULT '',
  password_enc  TEXT DEFAULT '',
  config_path   TEXT DEFAULT '/etc/haproxy/haproxy.cfg',
  service_name  TEXT DEFAULT 'haproxy',
  reload_cmd    TEXT DEFAULT '',
  check_cmd     TEXT DEFAULT '',
  vars          TEXT DEFAULT '{}',
  extra_config  TEXT DEFAULT '',
  enabled       INTEGER DEFAULT 1,
  last_sync_at  TEXT,
  last_status   TEXT,
  probe_key     TEXT DEFAULT '',
  last_seen     TEXT,
  last_config   TEXT DEFAULT '',
  last_config_at TEXT,
  agent_status  TEXT,
  agent_info    TEXT DEFAULT '',
  agent_version TEXT DEFAULT '',
  management_mode TEXT DEFAULT 'probe',
  machine_id   TEXT DEFAULT '',
  auto_managed INTEGER DEFAULT 0,
  stats_json   TEXT DEFAULT '',
  stats_at     TEXT,
  haproxy_installed INTEGER DEFAULT 0,
  haproxy_version TEXT DEFAULT '',
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  UNIQUE(group_id, name)
);

CREATE TABLE IF NOT EXISTS sync_logs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id   TEXT,
  server_name TEXT,
  group_id    TEXT,
  group_name  TEXT,
  action      TEXT NOT NULL,
  status      TEXT NOT NULL,
  message     TEXT DEFAULT '',
  changes     TEXT DEFAULT '',
  created_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id            TEXT PRIMARY KEY,
  username      TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role          TEXT NOT NULL DEFAULT 'admin',
  enabled       INTEGER DEFAULT 1,
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL,
  last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
  token      TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  ip         TEXT DEFAULT '',
  user_agent TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS probe_tasks (
  id          TEXT PRIMARY KEY,
  server_id   TEXT NOT NULL,
  server_name TEXT,
  group_id    TEXT,
  kind        TEXT NOT NULL,
  payload     TEXT DEFAULT '{}',
  status      TEXT NOT NULL DEFAULT 'pending',
  result      TEXT DEFAULT '',
  error       TEXT DEFAULT '',
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS probe_installs (
  id          TEXT PRIMARY KEY,
  server_id   TEXT NOT NULL,
  token_hash  TEXT NOT NULL DEFAULT '',
  panel_url   TEXT NOT NULL DEFAULT '',
  created_at  TEXT NOT NULL,
  expires_at  TEXT,
  used_at     TEXT
);

CREATE TABLE IF NOT EXISTS group_installs (
  id          TEXT PRIMARY KEY,
  group_id    TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  token_hash  TEXT NOT NULL DEFAULT '',
  panel_url   TEXT NOT NULL DEFAULT '',
  label       TEXT NOT NULL DEFAULT '',
  max_uses    INTEGER DEFAULT 0,
  used_count  INTEGER DEFAULT 0,
  created_at  TEXT NOT NULL,
  expires_at  TEXT,
  revoked_at  TEXT
);

CREATE TABLE IF NOT EXISTS server_stats (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id     TEXT NOT NULL,
  group_id      TEXT,
  ts            TEXT NOT NULL,
  in_bytes      INTEGER DEFAULT 0,
  out_bytes     INTEGER DEFAULT 0,
  be_in_bytes   INTEGER DEFAULT 0,
  be_out_bytes  INTEGER DEFAULT 0,
  sessions      INTEGER DEFAULT 0,
  current_sess  INTEGER DEFAULT 0,
  srv_up        INTEGER DEFAULT 0,
  srv_down      INTEGER DEFAULT 0,
  srv_total     INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_servers_group ON servers(group_id);
CREATE INDEX IF NOT EXISTS idx_server_stats_server ON server_stats(server_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_group_installs_group ON group_installs(group_id);
CREATE INDEX IF NOT EXISTS idx_tasks_server ON probe_tasks(server_id, status);
CREATE INDEX IF NOT EXISTS idx_logs_created ON sync_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

-- ---------- 审计日志 ----------
CREATE TABLE IF NOT EXISTS audit_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id     TEXT,
  username    TEXT DEFAULT '',
  action      TEXT NOT NULL,
  target_type TEXT DEFAULT '',
  target_id   TEXT DEFAULT '',
  target_name TEXT DEFAULT '',
  detail      TEXT DEFAULT '',
  ip          TEXT DEFAULT '',
  created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at DESC);

-- ---------- 配置版本历史 ----------
CREATE TABLE IF NOT EXISTS config_versions (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id   TEXT NOT NULL,
  server_name TEXT DEFAULT '',
  group_id    TEXT DEFAULT '',
  content     TEXT NOT NULL DEFAULT '',
  source      TEXT NOT NULL DEFAULT 'sync',
  message     TEXT DEFAULT '',
  created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cfver_server ON config_versions(server_id, id DESC);

-- ---------- 独立配置模板（可被多个分组引用） ----------
CREATE TABLE IF NOT EXISTS templates (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  description TEXT DEFAULT '',
  content     TEXT DEFAULT '',
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

-- ---------- 全局设置（告警等） ----------
CREATE TABLE IF NOT EXISTS settings (
  key        TEXT PRIMARY KEY,
  value      TEXT DEFAULT '',
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS alert_events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  type        TEXT NOT NULL,
  level       TEXT NOT NULL DEFAULT 'warning',
  server_id   TEXT DEFAULT '',
  server_name TEXT DEFAULT '',
  group_id    TEXT DEFAULT '',
  message     TEXT NOT NULL DEFAULT '',
  detail      TEXT DEFAULT '',
  created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_created ON alert_events(created_at DESC);

-- ---------- 后端健康去抖状态 ----------
CREATE TABLE IF NOT EXISTS health_state (
  server_id       TEXT PRIMARY KEY,
  down_streak     INTEGER DEFAULT 0,
  up_streak       INTEGER DEFAULT 0,
  debounced_down  INTEGER DEFAULT 0,
  debounced_up    INTEGER DEFAULT 0,
  last_down_count INTEGER DEFAULT 0,
  updated_at      TEXT
);

-- ---------- 按天汇总的流量统计 ----------
CREATE TABLE IF NOT EXISTS daily_stats (
  server_id    TEXT NOT NULL,
  day          TEXT NOT NULL,
  group_id     TEXT DEFAULT '',
  in_bytes     INTEGER DEFAULT 0,
  out_bytes    INTEGER DEFAULT 0,
  be_in_bytes  INTEGER DEFAULT 0,
  be_out_bytes INTEGER DEFAULT 0,
  sessions     INTEGER DEFAULT 0,
  srv_up       INTEGER DEFAULT 0,
  srv_down     INTEGER DEFAULT 0,
  srv_total    INTEGER DEFAULT 0,
  samples      INTEGER DEFAULT 0,
  updated_at   TEXT,
  PRIMARY KEY (server_id, day)
);
CREATE INDEX IF NOT EXISTS idx_daily_group ON daily_stats(group_id, day DESC);
`);

// ---------- migrations (老库平滑升级) ----------
function ensureColumn(table, col, decl) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all().map(c => c.name);
  if (!cols.includes(col)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${decl}`);
  }
}
// Retain the legacy column for older clients and rollback. Rendering is automatic.
ensureColumn('groups','ip_traffic','INTEGER NOT NULL DEFAULT 1');
db.exec(`CREATE TABLE IF NOT EXISTS ip_traffic_daily (
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  day TEXT NOT NULL, ip TEXT NOT NULL, family INTEGER NOT NULL,
  in_bytes INTEGER NOT NULL, out_bytes INTEGER NOT NULL, updated_at TEXT NOT NULL,
  PRIMARY KEY(server_id,day,ip)
);
CREATE INDEX IF NOT EXISTS idx_ip_day ON ip_traffic_daily(day);`);
ensureColumn('daily_stats','coverage','INTEGER NOT NULL DEFAULT -1');
require('./daily').migrate(db);
db.exec(`CREATE TABLE IF NOT EXISTS split443 (
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  day TEXT NOT NULL, v4 INTEGER NOT NULL, v6 INTEGER NOT NULL,
  partial INTEGER NOT NULL, PRIMARY KEY(server_id,day)
);
CREATE TABLE IF NOT EXISTS backend443 (
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  day TEXT NOT NULL, name TEXT NOT NULL, bytes INTEGER NOT NULL,
  PRIMARY KEY(server_id,day,name)
);
CREATE INDEX IF NOT EXISTS idx_split443_day ON split443(day);
CREATE INDEX IF NOT EXISTS idx_backend443_day ON backend443(day);`);
db.exec(`CREATE TABLE IF NOT EXISTS traffic_cursor (
  server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
  seq INTEGER NOT NULL, reason TEXT NOT NULL, sampled_at TEXT NOT NULL,
  received_at TEXT NOT NULL, audit TEXT
);`);
for (const table of ['split443','backend443']) {
  if (db.prepare('PRAGMA table_info('+table+')').all().some(c=>c.name==='group_id')) continue;
  const backend=table==='backend443';
  const fields=backend?'name TEXT NOT NULL,bytes INTEGER NOT NULL':'v4 INTEGER NOT NULL,v6 INTEGER NOT NULL,partial INTEGER NOT NULL';
  const columns=backend?'name,bytes':'v4,v6,partial';
  db.exec('BEGIN IMMEDIATE');
  try {
    db.exec(`ALTER TABLE ${table} RENAME TO ${table}_legacy;
      CREATE TABLE ${table} (server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
        group_id TEXT NOT NULL,day TEXT NOT NULL,${fields},PRIMARY KEY(server_id,group_id,day${backend?',name':''}));
      INSERT INTO ${table} SELECT server_id,servers.group_id,day,${columns.replace('name','d.name')}
        FROM ${table}_legacy d JOIN servers ON servers.id=d.server_id;
      DROP TABLE ${table}_legacy;
      CREATE INDEX idx_${table}_day ON ${table}(day);
      COMMIT;`);
  } catch(e) { db.exec('ROLLBACK'); throw e; }
}
// Legacy IP rows have both directions but no group. Only restore an exact
// server/day match with a single group, never duplicate bytes across groups.
if (!db.prepare('PRAGMA table_info(split443)').all().some(c=>c.name==='v4_down')) {
  db.exec('BEGIN IMMEDIATE');
  try {
    db.exec(`ALTER TABLE split443 ADD COLUMN v4_down INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE split443 ADD COLUMN v6_down INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE split443 ADD COLUMN down_partial INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE backend443 ADD COLUMN upload INTEGER;
      ALTER TABLE backend443 ADD COLUMN download INTEGER;
      UPDATE split443 SET down_partial=1;
      WITH history AS (
        SELECT server_id,day,
          sum(CASE WHEN family=4 THEN in_bytes ELSE 0 END) u4,
          sum(CASE WHEN family=6 THEN in_bytes ELSE 0 END) u6,
          sum(CASE WHEN family=4 THEN out_bytes ELSE 0 END) d4,
          sum(CASE WHEN family=6 THEN out_bytes ELSE 0 END) d6
        FROM ip_traffic_daily GROUP BY server_id,day
      )
      UPDATE split443 AS s SET v4_down=h.d4,v6_down=h.d6,down_partial=0
        FROM history h WHERE s.server_id=h.server_id AND s.day=h.day AND s.v4=h.u4 AND s.v6=h.u6
        AND NOT EXISTS (SELECT 1 FROM split443 x WHERE x.server_id=s.server_id
          AND x.day=s.day AND x.group_id<>s.group_id);
      COMMIT;`);
  } catch(e) { db.exec('ROLLBACK'); throw e; }
}
for (const table of ['split443','backend443']) ensureColumn(table,'estimated','INTEGER NOT NULL DEFAULT 0');
for(const name of ['unknown_up','unknown_down','ip_gap']) ensureColumn('split443',name,'INTEGER NOT NULL DEFAULT 0');
// Keep traffic and names, never connection credentials, after cascading deletions.
db.exec(`CREATE TABLE IF NOT EXISTS retired_servers(id TEXT PRIMARY KEY,name TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS retired_groups(id TEXT PRIMARY KEY,name TEXT NOT NULL);
  CREATE TRIGGER IF NOT EXISTS remember_group BEFORE DELETE ON groups BEGIN
    INSERT OR REPLACE INTO retired_groups VALUES(OLD.id,OLD.name);
  END;
  CREATE TRIGGER IF NOT EXISTS remember_server BEFORE DELETE ON servers BEGIN
    INSERT OR REPLACE INTO retired_servers VALUES(OLD.id,OLD.name);
  END;`);
for(const table of ['ip_traffic_daily','split443','backend443']){
  db.exec(`CREATE TABLE IF NOT EXISTS retired_${table} AS SELECT * FROM ${table} WHERE 0;
    CREATE INDEX IF NOT EXISTS idx_retired_${table}_day ON retired_${table}(day);
    CREATE VIEW IF NOT EXISTS history_${table} AS SELECT * FROM ${table} UNION ALL SELECT * FROM retired_${table};
    CREATE TRIGGER IF NOT EXISTS archive_${table} BEFORE DELETE ON servers BEGIN
      INSERT INTO retired_${table} SELECT * FROM ${table} WHERE server_id=OLD.id;
    END;`);
}
ensureColumn('daily_stats','scope443','INTEGER NOT NULL DEFAULT 0');
db.exec('CREATE TABLE IF NOT EXISTS daily_pre443 AS SELECT * FROM daily_stats WHERE 0');
ensureColumn('servers', 'probe_key', "TEXT DEFAULT ''");
ensureColumn('servers', 'last_seen', 'TEXT');
ensureColumn('servers', 'agent_status', 'TEXT');
ensureColumn('servers', 'agent_info', "TEXT DEFAULT ''");
ensureColumn('servers', 'agent_version', "TEXT DEFAULT ''");
ensureColumn('servers', 'management_mode', "TEXT DEFAULT 'probe'");
ensureColumn('servers', 'last_config', "TEXT DEFAULT ''");
ensureColumn('servers', 'last_config_at', 'TEXT');
ensureColumn('servers', 'machine_id', "TEXT DEFAULT ''");
ensureColumn('servers', 'auto_managed', 'INTEGER DEFAULT 0');
ensureColumn('servers', 'stats_json', "TEXT DEFAULT ''");
ensureColumn('servers', 'stats_at', 'TEXT');
ensureColumn('servers', 'ip_baseline', 'TEXT');
ensureColumn('servers', 'sync_enabled', 'INTEGER NOT NULL DEFAULT 1');
ensureColumn('probe_tasks', 'deadline_at', 'TEXT');
// Includes reassignment by group enrollment and tasks surviving panel restarts.
db.exec(`CREATE TRIGGER IF NOT EXISTS guard_assignment BEFORE UPDATE OF group_id,enabled,sync_enabled ON servers
  WHEN OLD.group_id<>NEW.group_id OR (OLD.enabled AND NOT NEW.enabled) OR (OLD.sync_enabled AND NOT NEW.sync_enabled)
  BEGIN
    SELECT RAISE(ABORT,'任务执行中，请完成后再移动或停用服务器')
      WHERE EXISTS(SELECT 1 FROM probe_tasks WHERE server_id=OLD.id AND status='running'
        AND kind IN ('apply_config','ensure_haproxy','reload','haproxy_manage'));
    UPDATE probe_tasks SET status='skipped',error='服务器分组或启用状态已变更',updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
      WHERE server_id=OLD.id AND status='pending' AND
        (kind IN ('apply_config','ensure_haproxy','reload','haproxy_manage') OR (kind='upgrade' AND NOT NEW.enabled));
  END;`);
ensureColumn('servers', 'haproxy_installed', 'INTEGER DEFAULT 0');
ensureColumn('servers', 'haproxy_version', "TEXT DEFAULT ''");
ensureColumn('groups', 'template_id', "TEXT DEFAULT ''");
db.exec(`CREATE INDEX IF NOT EXISTS idx_stats_sequence ON server_stats(server_id,id DESC);
CREATE TABLE IF NOT EXISTS panel_migrations (name TEXT PRIMARY KEY);`);
if (!db.prepare("SELECT 1 FROM panel_migrations WHERE name='initial_history'").get()) {
  db.exec(`BEGIN IMMEDIATE;
    INSERT INTO config_versions(server_id,server_name,group_id,content,source,message,created_at)
    SELECT s.id,s.name,coalesce(s.group_id,''),s.last_config,'snapshot','历史补录 · 面板最后一次采集的配置',
           coalesce(nullif(s.last_config_at,''),s.updated_at)
    FROM servers s WHERE length(trim(s.last_config))>0
      AND NOT EXISTS (SELECT 1 FROM config_versions v WHERE v.server_id=s.id);
    INSERT INTO panel_migrations VALUES('initial_history');
    COMMIT;`);
}

// 索引必须在补列之后创建，否则老库会因缺列而启动失败
db.exec('CREATE INDEX IF NOT EXISTS idx_probe_key ON servers(probe_key)');
db.exec('CREATE INDEX IF NOT EXISTS idx_servers_mode ON servers(management_mode)');
db.exec('CREATE INDEX IF NOT EXISTS idx_servers_machine ON servers(machine_id)');

// probe_installs 结构升级：老库是 (probe_key) 形态，新库是 (token_hash/expires_at) 形态。
// 该表只存一次性安装 Token，属于可丢弃的临时数据，直接重建。
(function migrateProbeInstalls() {
  const cols = db.prepare('PRAGMA table_info(probe_installs)').all().map(c => c.name);
  const needRebuild = cols.includes('probe_key') || !cols.includes('token_hash') || !cols.includes('expires_at');
  if (!needRebuild) return;
  db.exec('DROP TABLE IF EXISTS probe_installs');
  db.exec(`CREATE TABLE IF NOT EXISTS probe_installs (
    id          TEXT PRIMARY KEY,
    server_id   TEXT NOT NULL,
    token_hash  TEXT NOT NULL DEFAULT '',
    panel_url   TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    expires_at  TEXT,
    used_at     TEXT
  )`);
  db.exec('CREATE INDEX IF NOT EXISTS idx_probe_installs_server ON probe_installs(server_id)');
})();
// 已经录入过 SSH 凭据的老服务器保持 SSH 模式，其余走探针模式
try {
  db.exec("UPDATE servers SET management_mode = 'ssh' WHERE (password_enc IS NOT NULL AND password_enc <> '') AND (probe_key IS NULL OR probe_key = '')");
} catch { /* 忽略 */ }

// ---------- secrets ----------
const KEY_FILE = path.join(DATA_DIR, '.master.key');
function masterKey() {
  if (!fs.existsSync(KEY_FILE)) {
    fs.writeFileSync(KEY_FILE, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
  }
  return Buffer.from(fs.readFileSync(KEY_FILE, 'utf8').trim(), 'hex');
}
function encryptSecret(plain) {
  if (!plain) return '';
  const key = masterKey();
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([c.update(String(plain), 'utf8'), c.final()]);
  return [iv.toString('base64'), c.getAuthTag().toString('base64'), enc.toString('base64')].join('.');
}
function decryptSecret(stored) {
  if (!stored) return '';
  try {
    const [iv, tag, data] = stored.split('.');
    const d = crypto.createDecipheriv('aes-256-gcm', masterKey(), Buffer.from(iv, 'base64'));
    d.setAuthTag(Buffer.from(tag, 'base64'));
    return Buffer.concat([d.update(Buffer.from(data, 'base64')), d.final()]).toString('utf8');
  } catch {
    return '';
  }
}

// ---------- password hashing (scrypt) ----------
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };
function hashPassword(plain) {
  const salt = crypto.randomBytes(16);
  const key = crypto.scryptSync(String(plain), salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return ['scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString('base64'), key.toString('base64')].join('$');
}
function verifyPassword(plain, stored) {
  try {
    const [alg, N, r, p, saltB64, keyB64] = String(stored).split('$');
    if (alg !== 'scrypt') return false;
    const salt = Buffer.from(saltB64, 'base64');
    const expected = Buffer.from(keyB64, 'base64');
    const actual = crypto.scryptSync(String(plain), salt, expected.length, { N: Number(N), r: Number(r), p: Number(p) });
    return crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

// ---------- users ----------
function createUser(username, password, role = 'admin') {
  const id = crypto.randomUUID();
  db.prepare(`INSERT INTO users (id,username,password_hash,role,enabled,created_at,updated_at)
              VALUES (?,?,?,?,1,?,?)`)
    .run(id, username, hashPassword(password), role, now(), now());
  return getUser(id);
}
function getUser(id) {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
}
function getUserByName(username) {
  return db.prepare('SELECT * FROM users WHERE username = ?').get(username);
}
function listUsers() {
  return db.prepare('SELECT * FROM users ORDER BY created_at').all()
    .map(u => ({ id: u.id, username: u.username, role: u.role, enabled: !!u.enabled,
      created_at: u.created_at, updated_at: u.updated_at, last_login_at: u.last_login_at }));
}
function setUserPassword(id, password) {
  db.prepare('UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?').run(hashPassword(password), now(), id);
}
function deleteUser(id) {
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(id);
  db.prepare('DELETE FROM users WHERE id = ?').run(id);
}
function countAdmins() {
  return db.prepare("SELECT COUNT(*) c FROM users WHERE role = 'admin' AND enabled = 1").get().c;
}

// ---------- sessions ----------
function createSession(userId, ip = '', ua = '', ttlHours = 12) {
  const token = crypto.randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + ttlHours * 3600 * 1000).toISOString();
  db.prepare('INSERT INTO sessions (token,user_id,created_at,expires_at,ip,user_agent) VALUES (?,?,?,?,?,?)')
    .run(token, userId, now(), expires, ip, String(ua || '').slice(0, 300));
  db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(now(), userId);
  return { token, expires };
}
function getSessionUser(token) {
  if (!token) return null;
  const s = db.prepare('SELECT * FROM sessions WHERE token = ?').get(token);
  if (!s) return null;
  if (new Date(s.expires_at).getTime() < Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    return null;
  }
  const u = getUser(s.user_id);
  if (!u || !u.enabled) return null;
  return u;
}
function deleteSession(token) {
  if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
}
function purgeSessions() {
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(now());
}

// ---------- helpers ----------
const uid = () => crypto.randomUUID();
const now = () => new Date().toISOString();
const parseJson = (s, fb) => { try { return JSON.parse(s || ''); } catch { return fb; } };

function rowToGroup(r) {
  return { ...r, ip_traffic: true, vars: parseJson(r.vars, {}), sync_interval: r.sync_interval | 0, auto_sync: !!r.auto_sync };
}
/**
 * 探针在线判定（与 src/probe.js 保持一致的规则）。
 * agent 每 5 秒轮询一次，超过容忍窗口没有心跳即视为离线。
 * 注意：这里不 require probe.js，避免 db <-> probe 循环依赖。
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

function rowToServer(r) {
  // probe_key 是探针凭据，任何情况下都不外泄
  const { password_enc, probe_key, last_config, ip_baseline, ...rest } = r;
  return {
    ...rest,
    management_mode: r.management_mode === 'ssh' ? 'ssh' : 'probe',
    vars: parseJson(r.vars, {}),
    enabled: !!r.enabled,
    sync_enabled: !!r.sync_enabled,
    has_password: !!password_enc,
    probe_installed: !!probe_key,
    agent_info: parseJson(r.agent_info, {}),
    // last_config 全文默认不外泄，仅暴露元信息；正文请用 /remote-config 取
    has_last_config: !!String(last_config || '').trim(),
    last_config_at: r.last_config_at || null,
    last_seen: r.last_seen || null,
    // 在线状态按心跳新鲜度判定，避免离线机器仍显示"在线"
    online: isProbeOnline(r),
    offline_after_ms: OFFLINE_AFTER_MS,
    // 流量统计（最近一次探针上报）
    stats: parseJson(r.stats_json, null),
    stats_at: r.stats_at || null,
  };
}
function publicUser(u) {
  return { id: u.id, username: u.username, role: u.role };
}


// ---------- settings（键值配置） ----------
function getSetting(key, fallback = '') {
  const r = db.prepare('SELECT value FROM settings WHERE key = ?').get(String(key));
  return r ? String(r.value ?? '') : fallback;
}
function setSetting(key, value) {
  db.prepare(`INSERT INTO settings (key,value,updated_at) VALUES (?,?,?)
              ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`)
    .run(String(key), value == null ? '' : String(value), now());
}
function listSettings() {
  const out = {};
  for (const r of db.prepare('SELECT key,value FROM settings').all()) out[r.key] = String(r.value ?? '');
  return out;
}

// ---------- 审计日志 ----------
function logAudit({ userId, username, action, targetType, targetId, targetName, detail, ip }) {
  db.prepare(`INSERT INTO audit_log (user_id,username,action,target_type,target_id,target_name,detail,ip,created_at)
              VALUES (?,?,?,?,?,?,?,?,?)`)
    .run(userId || null, username || '', action || '', targetType || '', targetId || '',
      targetName || '', detail == null ? '' : (typeof detail === 'string' ? detail : JSON.stringify(detail)),
      ip || '', now());
}
function listAudit(limit = 200, offset = 0) {
  const lim = Math.min(Number(limit) || 200, 1000);
  const off = Math.max(Number(offset) || 0, 0);
  const rows = db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT ? OFFSET ?').all(lim, off);
  const total = db.prepare('SELECT COUNT(*) c FROM audit_log').get().c;
  return { total, items: rows };
}

module.exports = {
  db, uid, now, rowToGroup, rowToServer, isProbeOnline, OFFLINE_AFTER_MS, encryptSecret, decryptSecret, parseJson, DATA_DIR,
  hashPassword, verifyPassword, createUser, getUser, getUserByName, listUsers,
  setUserPassword, deleteUser, countAdmins, createSession, getSessionUser, deleteSession,
  purgeSessions, publicUser,
  getSetting, setSetting, listSettings, logAudit, listAudit,
};
