const { render } = require('./template');
const { db, now, uid, parseJson } = require('./db');
const versions = require('./versions');
const ssh = require('./ssh');
const probe = require('./probe');
const alert = require('./alert');
const sshPublishing=new Set();
function publishing(id){return sshPublishing.has(id);}
function assertTarget(server) {
  const current=db.prepare('SELECT group_id,enabled,sync_enabled,management_mode FROM servers WHERE id=?').get(server.id);
  if (!current || !current.enabled || !current.sync_enabled || current.group_id!==server.group_id ||
      current.management_mode!==server.management_mode) {
    throw Object.assign(Error('服务器已移组、停用或变更管理模式，已取消旧任务'),{cancelled:true});
  }
}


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
  // 分组可引用独立模板（templates 表），优先于内嵌的 template 文本
  const template = versions.resolveGroupTemplate(group);
  const { ctx, vars } = buildContext(group, server);
  const body = render(template, ctx);
  const extra = server.extra_config || '';
  const content = extra ? `${body}\n${extra}\n` : (body.endsWith('\n') ? body : body+'\n');
  return { content: group?.ip_traffic ? require('./ip-traffic').instrument(content) : content, vars };
}

/** 规范化后比较两份配置 */
function normalize(s) {
  return (s || '').replace(/\r\n/g, '\n').replace(/[ \t]+$/gm, '').replace(/\n{3,}/g, '\n\n').trim();
}

/**
 * 真实行级 diff（LCS），顺序敏感。
 * 返回结构向后兼容旧字段 added/removed/changed，并新增计数与 hunk 明细。
 */
function diffSummary(oldText, newText) {
  const a = normalize(oldText).split('\n');
  const b = normalize(newText).split('\n');
  const n = a.length, m = b.length;

  // LCS 表（配置通常几百行，O(n*m) 完全够用）
  const dp = [];
  for (let i = 0; i <= n; i++) dp.push(new Int32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const added = [];
  const removed = [];
  const hunks = [];
  let i = 0, j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && a[i] === b[j]) { i++; j++; continue; }
    // 收集一段连续变更
    const hunk = { start: i + 1, removed: [], added: [] };
    while (i < n || j < m) {
      if (i < n && j < m && a[i] === b[j]) break;
      if (j < m && (i >= n || dp[i][j + 1] >= dp[i + 1][j])) {
        hunk.added.push({ line: j + 1, text: b[j] });
        if (b[j].trim()) added.push(b[j]);
        j++;
      } else if (i < n) {
        hunk.removed.push({ line: i + 1, text: a[i] });
        if (a[i].trim()) removed.push(a[i]);
        i++;
      } else break;
    }
    hunks.push(hunk);
  }

  const changed = added.length > 0 || removed.length > 0;
  return {
    added,
    removed,
    changed,
    added_count: added.length,
    removed_count: removed.length,
    hunks,
    lines_added: hunks.reduce((s2, h) => s2 + h.added.length, 0),
    lines_removed: hunks.reduce((s2, h) => s2 + h.removed.length, 0),
  };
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
async function probeReadConfig(server, timeoutMs, allowNew=false) {
  if (!probe.isProbeOnline(server)) throw new Error('探针离线，无法读取配置');
  const task = probe.createTask(server.id, 'read_config', { config_path: server.config_path });
  const done = await probe.waitTask(task.id, timeoutMs);
  if (!done || done.status !== 'ok') {
    throw new Error(done && done.error ? done.error : '探针未响应读取配置请求（可能离线）');
  }
  const rr=done.result || {};
  if (rr.read_ok===false || rr.read_error || typeof rr.content!=='string' || (!rr.content && rr.read_ok!==true)) {
    if (allowNew && rr.read_ok===false && /ENOENT/.test(rr.read_error || '')) return {content:'',missing:true};
    throw new Error(rr.read_error || '远端未返回有效配置');
  }
  return rr;
}

/**
 * 降级：用 agent 最近一次心跳上报的 agent_info + stats 拼出状态。
 * 用于旧版 agent（不认识 probe_status 任务）时的只读展示。
 */
function probeFallbackStatus(server, ms) {
  const row = db.prepare('SELECT agent_info, agent_status, agent_version, stats_json, stats_at, last_seen FROM servers WHERE id = ?').get(server.id);
  if (!row) return null;
  const info = parseJson(row.agent_info, {}) || {};
  const st = parseJson(row.stats_json, null);
  const online = row.agent_status === 'online';
  const lines = [];
  lines.push('模式: 探针（agent 主动回传）');
  lines.push('主机名: ' + (info.hostname || ''));
  lines.push('平台: ' + (info.platform || ''));
  lines.push('HAProxy 版本: ' + (info.haproxy_version || ''));
  lines.push('配置路径: ' + (info.config_path || server.config_path));
  lines.push('服务名: ' + (info.service_name || server.service_name));
  lines.push('Agent 版本: ' + (row.agent_version || '未知'));
  lines.push('最近心跳: ' + (row.last_seen || '—'));
  lines.push('统计采集时间: ' + (row.stats_at || '—'));
  if (st && st.ok) {
    lines.push('后端健康: UP ' + (st.srv_up || 0) + ' / DOWN ' + (st.srv_down || 0) + ' / 共 ' + (st.srv_total || 0));
    lines.push('入口流量: ' + (st.in_bytes || 0) + ' in / ' + (st.out_bytes || 0) + ' out');
    lines.push('转发到后端: ' + (st.backend_in_bytes || 0) + ' in / ' + (st.backend_out_bytes || 0) + ' out');
  }
  if (!online) {
    return { ok: false, ms, mode: 'probe', version: info.haproxy_version || '', hostname: info.hostname || '', stats: st || null, output: lines.join('\n') + '\n\n[提示] 该机器的 agent 版本较旧，不支持实时探测。请重新执行安装命令以升级 agent。' };
  }
  return { ok: true, ms, mode: 'probe', version: info.haproxy_version || '', hostname: info.hostname || '', stats: st || null, output: lines.join('\n') + '\n\n[提示] 数据来自最近一次心跳（非实时）。重新执行安装命令可升级 agent 获得实时探测。' };
}

/**
 * 探针通道的连接测试：下发 probe_status 任务，让 agent 回传主机名/版本/后端健康。
 * 返回结构与 SSH 分支的 sshTest 保持一致，前端无需分叉处理。
 */
async function probeTestServer(server, timeoutMs) {
  const t0 = Date.now();
  const timeout = Number(timeoutMs || process.env.PROBE_TEST_TIMEOUT_MS || 15000);
  let task;
  try {
    task = probe.createTask(server.id, 'probe_status', { config_path: server.config_path });
  } catch (e) {
    return { ok: false, ms: Date.now() - t0, version: '', hostname: '', output: '无法下发探针任务: ' + String(e.message || e), mode: 'probe' };
  }
  const done = await probe.waitTask(task.id, timeout);
  const ms = Date.now() - t0;
  if (!done) {
    return { ok: false, ms, version: '', hostname: '', output: '探针无响应（离线或未安装最新 agent）', mode: 'probe' };
  }
  if (done.status !== 'ok') {
    // 任务失败但 agent 没给 error 文本时，从 result 里找线索（例如 stats.error / syntax_output），
    // 否则用户只会看到一句没有信息量的"探针任务未成功完成"。
    const res = done.result || {};
    const hints = [];
    if (res.stats && res.stats.error) hints.push('统计: ' + res.stats.error);
    if (res.syntax_output) hints.push('语法校验: ' + String(res.syntax_output).trim().slice(0, 500));
    if (res.message) hints.push(String(res.message));
    const err = done.error || (hints.length ? hints.join('\n') : '探针任务未成功完成');
    // Old agents (<=1.5.0) do not know the probe_status task yet: fall back to the last heartbeat data.
    if (/unknown task type|未知任务类型/i.test(err)) {
      const fb = probeFallbackStatus(server, ms);
      if (fb) return fb;
    }
    // 任务超时（agent 还在跑但太慢）：明确告诉用户是超时而不是任务本身报错
    const timedOut = done.status === 'timeout' || (!done.error && ms >= timeout - 1500);
    const output = timedOut
      ? '探针响应超时（等待 ' + timeout + ' ms 未回传结果）。'
        + (hints.length ? '\n' + hints.join('\n') : '')
        + '\n常见原因：目标机 haproxy 服务异常（如反复崩溃重启）导致 agent 本地校验/采集阻塞；'
        + '或网络抖动。可先在目标机执行 systemctl status haproxy 查看服务状态。'
      : err;
    return { ok: false, ms, version: '', hostname: '', output, mode: 'probe', timed_out: !!timedOut };
  }
  const r = done.result || {};
  // 面板端归一化：把未配置健康检查（no check）的后端计为在线，兼容旧版 agent
  const st = probe.normalizeStats(r.stats || {});
  const lines = [];
  lines.push('模式: 探针（agent 主动回传）');
  lines.push('主机名: ' + (r.hostname || ''));
  lines.push('平台: ' + (r.platform || ''));
  lines.push('HAProxy 版本: ' + (r.haproxy_version || ''));
  lines.push('配置路径: ' + (r.config_path || ''));
  lines.push('服务名: ' + (r.service_name || ''));
  lines.push('配置语法: ' + (r.syntax_ok ? '通过' : '失败'));
  if (r.syntax_output) lines.push('语法输出: ' + String(r.syntax_output).trim());
  if (st && st.ok) {
    lines.push('后端健康: UP ' + (st.srv_up || 0) + ' / DOWN ' + (st.srv_down || 0) + ' / 共 ' + (st.srv_total || 0));
    lines.push('入口流量: ' + (st.in_bytes || 0) + ' in / ' + (st.out_bytes || 0) + ' out');
    lines.push('转发到后端: ' + (st.backend_in_bytes || 0) + ' in / ' + (st.backend_out_bytes || 0) + ' out');
    lines.push('会话数: ' + (st.sessions || 0) + '（当前 ' + (st.current_sessions || 0) + '）');
  } else if (st && st.error) {
    lines.push('统计不可用: ' + st.error);
  }
  return {
    ok: true, ms, mode: 'probe',
    version: r.haproxy_version || '',
    hostname: r.hostname || '',
    syntax_ok: r.syntax_ok !== false,
    stats: st && st.ok ? st : null,
    output: lines.join('\n'),
  };
}

async function ensureEnvironment(server,group,check) {
  const log={serverId:server.id,serverName:server.name,groupId:server.group_id,
    groupName:group?.name,action:'ensure-haproxy',changes:{}};
  try {
    const message=await check();
    logSync({...log,status:'ok',message});
    return message;
  } catch (e) {
    if(e.cancelled) throw e;
    logSync({...log,status:'error',message:e.message});
    e.syncLogged=true;
    throw e;
  }
}

async function probeEnsureHaproxy(server,group) {
  return ensureEnvironment(server,group,async()=>{
    if (!probe.isProbeOnline(server)) throw Error('探针离线，已停止同步');
    const t=probe.createTask(server.id,'ensure_haproxy',{});
    const d=await probe.waitTask(t.id,Number(process.env.PROBE_ENSURE_TIMEOUT_MS || 30000));
    if (d?.status==='skipped') throw Object.assign(Error(d.error || '任务已取消'),{cancelled:true});
    if (d?.status!=='ok' || d.result?.installed!==true || d.result.ok===false) {
      throw Error(d?.error || d?.result?.message || '未确认 HAProxy 安装成功，已停止同步');
    }
    return d.result.message || 'HAProxy 已安装';
  });
}

/**
 * 探针通道的差异检查：拉取当前配置 + 语法校验。
 */
async function probeCheckRemote(serverId, opts = {}) {
  const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
  if (!server) throw new Error('server not found');
  const group = db.prepare('SELECT * FROM groups WHERE id = ?').get(server.group_id);
  const rendered = renderConfig(group, server);
  const local = rendered.content;

  const rr = await probeReadConfig(server, Number(process.env.PROBE_READ_TIMEOUT_MS || 20000));
  const remote = rr.content;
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
 * 探针通道的同步：渲染 -> 交由 agent 校验/备份/替换/reload。
 * agent 负责失败回滚，中心只负责记录日志。
 */
async function probeSyncServer(server, group, opts = {}) {
  const rendered = renderConfig(group, server);
  const local = rendered.content;
  const dryRun = !!opts.dryRun;
  const rr = await probeReadConfig(server, Number(process.env.PROBE_READ_TIMEOUT_MS || 20000), !dryRun);
  const remote = rr.content;
  const diff = diffSummary(remote || '', local);

  if (dryRun) {
    logSync({
      serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
      action: 'dry-run', status: 'ok',
      message: `预览：新增 ${diff.added.length} 行 / 删除 ${diff.removed.length} 行`,
      changes: diff,
    });
    return { ok: true, dryRun: true, identical: normalize(remote)===normalize(local), diff, localContent: local, remoteContent: remote, mode: 'probe' };
  }

  if (opts.skipUnchanged !== false && remote !== null && normalize(remote || '') === normalize(local)) {
    logSync({
      serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
      action: 'sync', status: 'skipped', message: '配置无变化，跳过', changes: diff,
    });
    return { ok: true, skipped: true, diff, mode: 'probe' };
  }

  // 同步前确保目标机已安装 haproxy（没有则由 agent 安装发行版最新版）。
  // 与 SSH 模式保持一致：默认开启，ensureHaproxy===false 时跳过。
  let ensureMsg = '';
  if (!dryRun && opts.ensureHaproxy !== false) {
    assertTarget(server);
    ensureMsg = await probeEnsureHaproxy(server, group);
  }

  assertTarget(server);
  versions.saveVersion(server.id,remote,{source:'before-sync',message:'同步前的远端配置'});
  const task = probe.createTask(server.id, 'apply_config', {
    content: local,
    config_path: server.config_path,
    reload: opts.reload !== false,
    reload_cmd: server.reload_cmd || '',
    service_name: server.service_name || 'haproxy',
  });
  const done = await probe.waitTask(task.id, Number(process.env.PROBE_APPLY_TIMEOUT_MS || 10 * 60 * 1000));
  if (!done) throw new Error('探针任务超时未回传');
  if (done.status==='skipped') return {ok:true,skipped:true,message:done.error || '任务已取消'};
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
  // 同步成功后保存一版配置历史，便于回滚
  try {
    versions.saveVersion(server.id, res.content || local, {
      source: 'sync',
      message: '同步到 ' + (server.name || '') + '（新增 ' + diff.added.length + '/删除 ' + diff.removed.length + ' 行）',
    });
  } catch (e) { console.error('[sync] 保存配置版本失败:', e.message); }

  const reloadMsg = res.reload_message || '无需重载';
  logSync({
    serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
    action: 'sync', status: 'ok',
    message: `已同步（新增 ${diff.added.length}/删除 ${diff.removed.length} 行）${reloadMsg}${ensureMsg ? ' | ' + ensureMsg : ''}`,
    changes: diff,
  });
  return {
    ok: true, diff,
    backupPath: res.backup_path || '',
    reloadMsg,
    ensureMsg,
    localContent: local,
    remoteContent: remote,
    syntaxOutput: res.syntax_output || '',
    mode: 'probe',
  };
}

/** 检查远端当前配置（拉取 + 语法校验） */
async function checkRemote(serverId, opts = {}) {
  const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
  if (!server) throw new Error('server not found');
  if (modeOf(server) === 'probe') return probeCheckRemote(serverId, opts);
  const group = db.prepare('SELECT * FROM groups WHERE id = ?').get(server.group_id);
  const rendered = renderConfig(group, server);
  const read = await ssh.sshReadFileResult(server, server.config_path);
  if (!read.ok) throw new Error(read.error || '读取配置失败');
  const remote = read.content;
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

/** 同步：渲染 -> 校验候选文件 -> 备份 -> 替换 -> reload */
async function syncServer(serverId, opts = {}) {
  const server = db.prepare('SELECT * FROM servers WHERE id = ?').get(serverId);
  if (!server) throw new Error('server not found');
  if ((!opts.dryRun && (!server.enabled || !server.sync_enabled)) ||
      (opts.expectedGroup && opts.expectedGroup!==server.group_id)) {
    return {ok:true,skipped:true,message:'已停用、已移组或已关闭配置同步'};
  }
  if (publishing(serverId)) throw Error('正在写入配置，请勿重复提交');
  const guard={held:false};
  function fail(message,logged=false) {
    if (opts.dryRun) return;
    db.prepare("UPDATE servers SET last_status='error',updated_at=? WHERE id=? AND group_id=?")
      .run(now(),serverId,server.group_id);
    if (!logged) logSync({serverId,serverName:server.name,groupId:server.group_id,action:'sync',status:'error',message});
    try { alert.syncFailure(server,message,opts.automatic); }
    catch(e) { console.error('[alert] 同步告警失败',e.message); }
  }
  try {
    const result = await syncTarget(server,opts,guard);
    if (!result.ok) fail(result.error,true);
    return result;
  } catch (e) {
    if (e.cancelled) return {ok:true,skipped:true,message:e.message};
    fail(e.message,e.syncLogged);
    throw e;
  } finally {
    if(guard.held) sshPublishing.delete(serverId);
  }
}

async function syncTarget(server,opts,guard) {
  const group = db.prepare('SELECT * FROM groups WHERE id = ?').get(server.group_id);
  if (modeOf(server) === 'probe') return probeSyncServer(server, group, opts);
  const rendered = renderConfig(group, server);
  const local = rendered.content;
  const dryRun = !!opts.dryRun;

  const read = await ssh.sshReadFileResult(server, server.config_path);
  if (!read.ok && (dryRun || read.kind!=='not_found')) throw new Error(read.error || '读取配置失败');
  const remote = read.ok ? read.content : null;
  const diff = diffSummary(remote || '', local);

  if (dryRun) {
    logSync({
      serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
      action: 'dry-run', status: 'ok',
      message: `预览：新增 ${diff.added.length} 行 / 删除 ${diff.removed.length} 行`,
      changes: diff,
    });
    return { ok: true, dryRun: true, identical: normalize(remote)===normalize(local), diff, localContent: local, remoteContent: remote };
  }

  if (opts.skipUnchanged !== false && remote !== null && normalize(remote || '') === normalize(local)) {
    logSync({
      serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
      action: 'sync', status: 'skipped', message: '配置无变化，跳过', changes: diff,
    });
    return { ok: true, skipped: true, diff };
  }

  // 同步前确保目标机已安装 haproxy（没有则安装发行版最新版）
  let ensureMsg = '';
  if (!dryRun && opts.ensureHaproxy !== false) {
    assertTarget(server);
    ensureMsg=await ensureEnvironment(server,group,async()=>{
      const chk=await ssh.sshExec(server,'if command -v haproxy >/dev/null; then echo YES; else echo NO; fi');
      if (!chk.ok || !['YES','NO'].includes(chk.stdout.trim())) throw Error('HAProxy 环境检查失败');
      if (chk.stdout.trim()==='YES') return 'HAProxy 已安装';
      assertTarget(server);
      const install=await ssh.sshExec(server,
        '( (apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y haproxy) || yum install -y haproxy || dnf install -y haproxy || apk add --no-cache haproxy ) && command -v haproxy',
        {timeout:600000});
      if (!install.ok) throw Error('HAProxy 安装失败，已停止同步');
      return '已自动安装 HAProxy';
    });
  }

  const file=ssh.shellQuote(server.config_path);
  const candidate=server.config_path+'.candidate.'+uid();
  const temp=ssh.shellQuote(candidate);
  const backupPath=server.config_path+'.bak.'+uid();
  const backup=ssh.shellQuote(backupPath);
  const current=await ssh.sshReadFileResult(server,server.config_path);
  if (!current.ok && current.kind!=='not_found') throw Error('无法确认当前配置，已停止同步');
  const backupOk=current.ok;
  const prepare=backupOk ? `cp -p ${file} ${backup} && chown --reference=${file} ${temp} && chmod --reference=${file} ${temp}` : `test ! -e ${file}`;
  try {
    const w=await ssh.sshWriteFile(server,candidate,local);
    if (!w.ok) throw Error('写入候选配置失败');
    const check=await ssh.sshCheckConfig(server,candidate);
    if (!check.ok) throw Error('候选配置校验失败，正式配置未变。'+check.output);
    assertTarget(server);
    if(publishing(server.id)) throw Error('正在写入配置，请勿重复提交');
    sshPublishing.add(server.id);
    guard.held=true;
    if (backupOk) versions.saveVersion(server.id,current.content,{source:'before-sync',message:'同步前的远端配置'});
    const commit=await ssh.sshExec(server,`test ! -L ${file} && ${prepare} && mv -f ${temp} ${file}`);
    if (!commit.ok) throw Error('备份或原子替换失败，请检查路径及文件权限');
  } catch(e) {
    if(e.cancelled) throw e;
    logSync({serverId:server.id,serverName:server.name,groupId:server.group_id,groupName:group?.name,
      action:'sync',status:'error',message:e.message,changes:diff});
    e.syncLogged=true;
    throw e;
  } finally { await ssh.sshExec(server,`rm -f ${temp}`).catch(()=>{}); }
  async function rollback() {
    const restore=backupOk ? `cp -p ${backup} ${temp} && mv -f ${temp} ${file}` : `rm -f ${file}`;
    try { return (await ssh.sshExec(server,restore)).ok; } catch { return false; }
  }

  let reloadMsg = '无需重载';
  if (opts.reload !== false) {
    const cmd = server.reload_cmd || `systemctl reload ${server.service_name}`;
    const r = await ssh.sshExec(server, cmd).catch(e=>({ok:false,stderr:e.message}));
    if (!r.ok) {
      const rolledBack=await rollback();
      const error=`重载失败，${rolledBack?'配置已回滚':'请检查配置回滚结果'}，${r.stderr || r.stdout || ''}`;
      logSync({serverId:server.id,serverName:server.name,groupId:server.group_id,groupName:group?.name,
        action:'sync',status:'error',message:error,changes:diff});
      return {ok:false,error,diff,rolledBack};
    }
    reloadMsg = `${cmd} 成功`;
  }

  db.prepare('UPDATE servers SET last_sync_at = ?, last_status = ?, last_config = ?, last_config_at = ?, updated_at = ? WHERE id = ?')
    .run(now(), 'ok', local, now(), now(), server.id);
  try {
    versions.saveVersion(server.id, local, {
      source: 'sync',
      message: 'SSH 模式同步到 ' + (server.name || ''),
    });
  } catch (e) { console.error('[sync] 保存配置版本失败:', e.message); }

  logSync({
    serverId: server.id, serverName: server.name, groupId: server.group_id, groupName: group?.name,
    action: 'sync', status: 'ok',
    message: `已同步（新增 ${diff.added.length}/删除 ${diff.removed.length} 行）${reloadMsg}${ensureMsg ? ' | ' + ensureMsg : ''}`,
    changes: diff,
  });

  return { ok: true, diff, backupPath, reloadMsg, localContent: local, ensureMsg };
}

/** 批量同步一组内的所有服务器 */
async function syncGroup(groupId, opts = {}) {
  const servers = db.prepare('SELECT * FROM servers WHERE group_id = ? AND enabled = 1 AND sync_enabled = 1').all(groupId);
  const results = [];
  for (const s of servers) {
    try {
      const r = await syncServer(s.id, {...opts,expectedGroup:s.group_id});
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
  const servers = db.prepare('SELECT * FROM servers WHERE enabled = 1 AND sync_enabled = 1').all();
  const results = [];
  for (const s of servers) {
    try {
      const r = await syncServer(s.id, {...opts,expectedGroup:s.group_id});
      results.push({ server: s.name, ...r });
    } catch (e) {
      results.push({ server: s.name, ok: false, error: String(e.message) });
    }
  }
  logSync({
    action: opts.dryRun ? 'preview-all' : 'sync-all', status: results.every(r => r.ok) ? 'ok' : 'partial',
    message: `${opts.dryRun ? '全量预览' : '全量同步'} ${results.length} 台：成功 ${results.filter(r => r.ok).length}，失败 ${results.filter(r => !r.ok).length}`,
  });
  return { total: results.length, results };
}

module.exports = {
  assertTarget, publishing, renderConfig, buildContext, mergeVars, previewConfig,
  checkRemote, syncServer, syncGroup, syncAll, diffSummary, normalize, logSync,
  modeOf, probeCheckRemote, probeSyncServer, probeReadConfig, probeTestServer,
};
