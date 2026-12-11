const { render } = require('./template');
const { db, now, uid, parseJson } = require('./db');
const ssh = require('./ssh');
const probe = require('./probe');

/** 服务器管理模式：ssh（中心主动连）/ probe（agent 主动连） */
function modeOf(server) {
  return server && server.management_mode === 'ssh' ? 'ssh' : 'probe';
}

/** 合并变量：组变量 <- 服务器变量（服务器优先） */
function mergeVars(group, server) {
  return Object.assign(
    {},
    parseJson(group?.vars, {}),
    parseJson(server?.vars, {})
  );
}

/** 构建渲染上下文 */
function buildContext(group, server) {
  const vars = mergeVars(group, server);
  const ctx = Object.assign({}, vars);
  ctx.server = {
    name: server.name,
    host: server.host,
    ssh_port: server.ssh_port,
    username: server.username,
    config_path: server.config_path,
    service_name: server.service_name,
    id: server.id,
    group: group?.name || '',
  };
  ctx.group = group ? { name: group.name, id: group.id, description: group.description || '' } : { name: '', id: '', description: '' };
  ctx.vars = vars;
  ctx.now = now();
  return { ctx, vars };
}

/** 渲染某服务器的配置 */
function renderConfig(group, server) {
  const template = group?.template || '';
  const { ctx, vars } = buildContext(group, server);
  const body = render(template, ctx);
  const extra = server.extra_config || '';
  return {
    content: extra ? `${body}\n${extra}\n` : (body.endsWith('\n') ? body : body + '\n'),
    vars,
  };
}

/** 规范化后比较两份配置 */
function normalize(s) {
  return (s || '').replace(/\r\n/g, '\n').replace(/[ \t]+$/gm, '').replace(/\n{3,}/g, '\n\n').trim();
}

function diffSummary(oldText, newText) {
  const a = normalize(oldText).split('\n');
  const b = normalize(newText).split('\n');
  const setA = new Set(a);
  const setB = new Set(b);
  const added = b.filter(l => l.trim() && !setA.has(l));
  const removed = a.filter(l => l.trim() && !setB.has(l));
  return { added, removed, changed: added.length > 0 || removed.length > 0 };
}

function logSync({ serverId, serverName, groupId, groupName, action, status, message, changes }) {
  db.prepare(`
    INSERT INTO sync_logs (server_id, server_name, group_id, group_name, action, status, message, changes, created_at)
    VALUES (?,?,?,?,?,?,?,?,?)
  `).run(serverId || null, serverName || null, groupId || null, groupName || null, action, status, message || '', JSON.stringify(changes || {}), now());
}

/** 预览：渲染配置但不连接服务器 */
function previewConfig(serverId) {
  const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
  if (!server) throw new Error('server not found');
  const group = db.prepare('SELECT * FROM groups WHERE id = ?').get(server.group_id);
  const rendered = renderConfig(group, server);
  return {
    server: { id: server.id, name: server.name, host: server.host, config_path: server.config_path },
    group: group ? { id: group.id, name: group.name } : null,
    content: rendered.content,
    vars: rendered.vars,
  };
}

/**
 * 通过探针读取 agent 上报的当前配置（agent 回传 haproxy.cfg 全文）。
 */
async function probeReadConfig(server, timeoutMs) {
  const task = probe.createTask(server.id, 'read_config', { config_path: server.config_path });
  const done = await probe.waitTask(task.id, timeoutMs);
  if (!done || done.status !== 'ok') {
    throw new Error(done && done.error ? done.error : '探针未响应读取配置请求（可能离线）');
  }
  return done.result || {};
}

/**
 * 探针通道的差异检查：拉取当前配置 + 语法校验。
 */
async function probeCheckRemote(serverId) {
  const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
  if (!server) throw new Error('server not found');
  const group = db.prepare('SELECT * FROM groups WHERE id = ?').get(server.group_id);
  const rendered = renderConfig(group, server);
  const local = rendered.content;

  const rr = await probeReadConfig(server);
  const remote = typeof rr.content === 'string' ? rr.content : (server.last_config || '');
  const diff = diffSummary(remote || '', local);
  return {
    remoteContent: remote,
    localContent: local,
    identical: normalize(remote || '') === normalize(local),
    diff,
    syntaxOk: rr.syntax_ok !== false,
    syntaxOutput: rr.syntax_output || '',
    mode: 'probe',
  };
}

/**
 * 探针通道的同步：渲染 -> 交由 agent 备份/写入/校验/reload。
 * agent 负责失败回滚，中心只负责记录日志。
 */
async function probeSyncServer(server, group, opts = {}) {
  const rendered = renderConfig(group, server);
  const local = rendered.content;
  const dryRun = !!opts.dryRun;

  const rr = await probeReadConfig(server);
  const remote = typeof rr.content === 'string' ? rr.content : (server.last_config || '');
  const diff = diffSummary(remote || '', local);

  if (dryRun) {
    logSync({
      serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
      action: 'dry-run', status: 'ok',
      message: `预览：新增 ${diff.added.length} 行 / 删除 ${diff.removed.length} 行`,
      changes: diff,
    });
    return { ok: true, dryRun: true, diff, localContent: local, remoteContent: remote, mode: 'probe' };
  }

  if (opts.skipUnchanged && normalize(remote || '') === normalize(local)) {
    logSync({
      serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
      action: 'sync', status: 'skipped', message: '配置无变化，跳过', changes: diff,
    });
    return { ok: true, skipped: true, diff, mode: 'probe' };
  }

  const task = probe.createTask(server.id, 'apply_config', {
    content: local,
    config_path: server.config_path,
    reload: opts.reload !== false,
    reload_cmd: server.reload_cmd || '',
    service_name: server.service_name || 'haproxy',
  });
  const done = await probe.waitTask(task.id);
  if (!done) throw new Error('探针任务超时未回传');
  if (done.status !== 'ok') {
    const msg = done.error || '探针执行失败';
    logSync({
      serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
      action: 'sync', status: 'error', message: msg, changes: diff,
    });
    return { ok: false, error: msg, diff, rolledBack: !!done.result?.rolled_back, mode: 'probe' };
  }

  const res = done.result || {};
  db.prepare('UPDATE servers SET last_sync_at = ?, last_status = ?, last_config = ?, last_config_at = ?, updated_at = ? WHERE id = ?')
    .run(now(), 'ok', res.content || local, now(), now(), server.id);

  const reloadMsg = res.reload_message || '无需重载';
  logSync({
    serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
    action: 'sync', status: 'ok',
    message: `已同步（新增 ${diff.added.length}/删除 ${diff.removed.length} 行）${reloadMsg}`,
    changes: diff,
  });
  return {
    ok: true, diff,
    backupPath: res.backup_path || '',
    reloadMsg,
    localContent: local,
    remoteContent: remote,
    syntaxOutput: res.syntax_output || '',
    mode: 'probe',
  };
}

/** 检查远端当前配置（拉取 + 语法校验） */
async function checkRemote(serverId) {
  const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
  if (!server) throw new Error('server not found');
  if (modeOf(server) === 'probe') return probeCheckRemote(serverId);
  const group = db.prepare('SELECT * FROM groups WHERE id = ?').get(server.group_id);
  const rendered = renderConfig(group, server);
  const remote = await ssh.sshReadFile(server, server.config_path);
  const local = rendered.content;
  const check = await ssh.sshCheckConfig(server, server.config_path);
  const diff = diffSummary(remote || '', local);
  return {
    remoteContent: remote,
    localContent: local,
    identical: normalize(remote || '') === normalize(local),
    diff,
    syntaxOk: check.ok,
    syntaxOutput: check.output,
  };
}

/** 同步：渲染 -> 备份 -> 下发 -> 校验 -> reload */
async function syncServer(serverId, opts = {}) {
  const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
  if (!server) throw new Error('server not found');
  const group = db.prepare('SELECT * FROM groups WHERE id = ?').get(server.group_id);
  if (modeOf(server) === 'probe') return probeSyncServer(server, group, opts);
  const rendered = renderConfig(group, server);
  const local = rendered.content;
  const dryRun = !!opts.dryRun;

  const remote = await ssh.sshReadFile(server, server.config_path);
  const diff = diffSummary(remote || '', local);

  if (dryRun) {
    logSync({
      serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
      action: 'dry-run', status: 'ok',
      message: `预览：新增 ${diff.added.length} 行 / 删除 ${diff.removed.length} 行`,
      changes: diff,
    });
    return { ok: true, dryRun: true, diff, localContent: local, remoteContent: remote };
  }

  if (opts.skipUnchanged && normalize(remote || '') === normalize(local)) {
    logSync({
      serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
      action: 'sync', status: 'skipped', message: '配置无变化，跳过', changes: diff,
    });
    return { ok: true, skipped: true, diff };
  }

  // 1. 备份
  const backupPath = `${server.config_path}.bak.${Date.now()}`;
  let backupOk = false;
  if (remote !== null) {
    const b = await ssh.sshExec(server, `cp ${JSON.stringify(server.config_path)} ${JSON.stringify(backupPath)}`);
    backupOk = b.ok;
  }

  // 2. 写入
  const w = await ssh.sshWriteFile(server, server.config_path, local);
  if (!w.ok) {
    logSync({
      serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
      action: 'sync', status: 'error', message: `写入失败: ${w.stderr.trim()}`, changes: diff,
    });
    return { ok: false, error: `写入失败: ${w.stderr.trim()}`, diff };
  }

  // 3. 语法校验（失败则回滚）
  const check = await ssh.sshCheckConfig(server, server.config_path);
  if (!check.ok) {
    if (backupOk) {
      await ssh.sshExec(server, `cp ${JSON.stringify(backupPath)} ${JSON.stringify(server.config_path)}`);
    }
    logSync({
      serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
      action: 'sync', status: 'error', message: `语法校验失败，已回滚: ${check.output}`, changes: diff,
    });
    return { ok: false, error: `语法校验失败，已回滚:\n${check.output}`, diff, rolledBack: true };
  }

  // 4. reload
  let reloadMsg = '无需重载';
  if (opts.reload !== false) {
    const cmd = server.reload_cmd || `systemctl reload ${server.service_name}`;
    const r = await ssh.sshExec(server, cmd);
    reloadMsg = r.ok ? `${cmd} 成功` : `${cmd} 失败: ${r.stderr.trim() || r.stdout.trim()}`;
  }

  db.prepare('UPDATE servers SET last_sync_at = ?, last_status = ?, updated_at = ? WHERE id = ?')
    .run(now(), 'ok', now(), server.id);

  logSync({
    serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
    action: 'sync', status: 'ok',
    message: `已同步（新增 ${diff.added.length}/删除 ${diff.removed.length} 行）${reloadMsg}`,
    changes: diff,
  });

  return { ok: true, diff, backupPath, reloadMsg, localContent: local };
}

/** 批量同步一组内的所有服务器 */
async function syncGroup(groupId, opts = {}) {
  const servers = db.prepare('SELECT * FROM servers WHERE group_id = ? AND enabled = 1').all(groupId);
  const results = [];
  for (const s of servers) {
    try {
      const r = await syncServer(s.id, opts);
      results.push({ server: s.name, ...r });
    } catch (e) {
      results.push({ server: s.name, ok: false, error: String(e.message) });
    }
  }
  const group = db.prepare('SELECT * FROM groups WHERE id = ?').get(groupId);
  logSync({
    groupId, groupName: group?.name, action: 'sync-group',
    status: results.every(r => r.ok) ? 'ok' : 'partial',
    message: `批量同步 ${results.length} 台：成功 ${results.filter(r => r.ok).length}，失败 ${results.filter(r => !r.ok).length}`,
  });
  return { group: group?.name, total: results.length, results };
}

/** 批量同步所有启用的服务器 */
async function syncAll(opts = {}) {
  const servers = db.prepare('SELECT * FROM servers WHERE enabled = 1').all();
  const results = [];
  for (const s of servers) {
    try {
      const r = await syncServer(s.id, opts);
      results.push({ server: s.name, ...r });
    } catch (e) {
      results.push({ server: s.name, ok: false, error: String(e.message) });
    }
  }
  logSync({
    action: 'sync-all', status: results.every(r => r.ok) ? 'ok' : 'partial',
    message: `全量同步 ${results.length} 台：成功 ${results.filter(r => r.ok).length}，失败 ${results.filter(r => !r.ok).length}`,
  });
  return { total: results.length, results };
}

module.exports = {
  renderConfig, buildContext, mergeVars, previewConfig,
  checkRemote, syncServer, syncGroup, syncAll, diffSummary, normalize, logSync,
  modeOf, probeCheckRemote, probeSyncServer, probeReadConfig,
};
