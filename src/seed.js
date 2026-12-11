/**
 * 初始化面板数据（可选脚本，幂等）。
 *
 * 用法：
 *   ADMIN_PASSWORD='<强密码>' node src/seed.js
 *
 * 可选：预置被管服务器（JSON 数组，通过 SEED_SERVERS 传入）
 *   SEED_SERVERS='[{"name":"node-1","host":"1.2.3.4","username":"root","password":"..."}]' \
 *   node src/seed.js
 *
 * 说明：
 *   - 幂等：已存在则跳过；
 *   - 密码经 AES-256-GCM 加密入库；
 *   - 不硬编码任何具体主机信息。
 */
const { db, uid, now, encryptSecret, createUser, getUserByName } = require('./db');

const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const PANEL_ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';

function ensureAdmin() {
  if (getUserByName(ADMIN_USER)) return;
  if (!PANEL_ADMIN_PASSWORD) {
    console.error('[seed] ADMIN_PASSWORD 未设置，跳过管理员创建');
    return;
  }
  createUser(ADMIN_USER, PANEL_ADMIN_PASSWORD, 'admin');
  console.log('[seed] 已创建管理员: ' + ADMIN_USER);
}

function ensureGroup(name, description, vars) {
  let g = db.prepare('SELECT * FROM groups WHERE name = ?').get(name);
  if (g) return g;
  const id = uid();
  db.prepare(`INSERT INTO groups (id,name,description,template,vars,sync_interval,auto_sync,created_at,updated_at)
              VALUES (?,?,?,?,?,0,0,?,?)`)
    .run(id, name, description, '', JSON.stringify(vars || {}), now(), now());
  console.log('[seed] 创建分组: ' + name);
  return db.prepare('SELECT * FROM groups WHERE id = ?').get(id);
}

function ensureServer(groupId, s) {
  const ex = db.prepare('SELECT * FROM servers WHERE group_id = ? AND name = ?').get(groupId, s.name);
  if (ex) return ex;
  const id = uid();
  db.prepare(`INSERT INTO servers (id,group_id,name,host,ssh_port,username,auth_type,key_path,password_enc,
                config_path,service_name,reload_cmd,check_cmd,vars,extra_config,enabled,created_at,updated_at)
              VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?)`)
    .run(id, groupId, s.name, s.host, s.ssh_port || 22, s.username, s.auth_type || 'password',
      s.key_path || '', encryptSecret(s.password || ''),
      s.config_path || '/etc/haproxy/haproxy.cfg', s.service_name || 'haproxy',
      s.reload_cmd || '', s.check_cmd || '', JSON.stringify(s.vars || {}), s.extra_config || '',
      now(), now());
  console.log('[seed] 添加服务器: ' + s.name);
  return db.prepare('SELECT * FROM servers WHERE id = ?').get(id);
}

ensureAdmin();

// 预置分组：SEED_GROUP_NAME
const groupName = process.env.SEED_GROUP_NAME || '';
const group = groupName
  ? ensureGroup(groupName, process.env.SEED_GROUP_DESC || '', {})
  : null;

// 预置服务器：SEED_SERVERS（JSON 数组）
let servers = [];
if (process.env.SEED_SERVERS) {
  try {
    servers = JSON.parse(process.env.SEED_SERVERS);
  } catch (e) {
    console.error('[seed] SEED_SERVERS 不是合法 JSON，已忽略');
  }
}
if (group && Array.isArray(servers)) {
  for (const s of servers) {
    ensureServer(group.id, s);
  }
}

console.log('[seed] 完成');
