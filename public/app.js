/* ============ API ============ */
const TOKEN = localStorage.getItem('haproxy_token') || '';
/** Agent 安装脚本地址（GitHub raw） */
const AGENT_RAW_URL = 'https://raw.githubusercontent.com/Y4n9JX/haproxy-panel/main/agent/install.sh';
async function api(path, opts = {}) {
  const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  if (TOKEN) headers['Authorization'] = 'Bearer ' + TOKEN;
  const res = await fetch(path, Object.assign({}, opts, { headers, credentials: 'same-origin' }));
  const text = await res.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { error: text }; }
  if (!res.ok) {
    const err = new Error(data.error || ('HTTP ' + res.status));
    err.status = res.status;
    // 保留后端返回的结构化错误字段（如 409 的 code / group_name）
    for (const k of ['code', 'group_name', 'details']) {
      if (data[k] !== undefined) err[k] = data[k];
    }
    throw err;
  }
  return data;
}
const apiGet = p => api(p);
const apiPost = (p, b) => api(p, { method: 'POST', body: JSON.stringify(b || {}) });
const apiPut = (p, b) => api(p, { method: 'PUT', body: JSON.stringify(b || {}) });
const apiDel = p => api(p, { method: 'DELETE' });

/* ============ 客户端参数化（与服务端 src/inspect.js 的 parameterize 语义一致） ============ */
window.__hapParameterize = function (content, selected) {
  const enabled = new Set((selected || []).map(x => (x && x.group) ? x.group : x));
  if (!enabled.size) return content;

  const lines = String(content || '').replace(/\r\n/g, '\n').split('\n');
  const out = lines.map(raw => {
    const code = raw.replace(/(^|\s)#.*$/, '').trim();
    if (!code) return raw;
    const kw = (code.match(/^([a-zA-Z][\w-]*)/) || [])[1] || '';
    const lower = kw.toLowerCase();
    const indent = (raw.match(/^\s*/) || [''])[0];

    if (lower === 'server') {
      const m = code.match(/^server\s+(\S+)\s+(\S+)(.*)$/);
      if (!m) return raw;
      const [, sname, addr, tail] = m;
      const a = addr.replace(/^\[|\]$/g, '');
      const idx = a.lastIndexOf(':');
      const host = idx > 0 ? a.slice(0, idx) : a;
      const port = idx > 0 ? a.slice(idx + 1) : '';
      let newAddr = addr;
      if (enabled.has('backend_host') && host) newAddr = newAddr.replace(host, '{{backend_host}}');
      if (enabled.has('backend_port') && port) newAddr = newAddr.replace(port, '{{backend_port}}');
      const newName = enabled.has('server_name') ? '{{server_name}}' : sname;
      return indent + 'server ' + newName + ' ' + newAddr + tail;
    }

    if (lower === 'bind') {
      const m = code.match(/^bind\s+(\S+)(.*)$/);
      if (!m) return raw;
      const [, addr, tail] = m;
      const bm = addr.match(/^(\S*?):(\d+)$/);
      if (!bm) return raw;
      const host = bm[1], port = bm[2];
      let newAddr = addr;
      if (enabled.has('bind_port')) newAddr = newAddr.replace(port, '{{bind_port}}');
      if (enabled.has('bind_host') && host) newAddr = newAddr.replace(host, '{{bind_host}}');
      let newTail = tail;
      if (enabled.has('crt_path')) {
        newTail = newTail.replace(/(\bcrt(-list)?\s+)(\S+)/i, (all, pre, kind, path) => pre + '{{crt_path}}');
      }
      return indent + 'bind ' + newAddr + newTail;
    }

    if ((lower === 'crt' || lower === 'crt-list') && enabled.has('crt_path')) {
      const m = code.match(/^crt(-list)?\s+(\S+)(.*)$/);
      if (!m) return raw;
      return indent + m[1] + ' {{crt_path}}' + m[3];
    }

    return raw;
  });
  return out.join('\n');
};

/* ============ state ============ */
const state = { groups: [], servers: [], logs: [], stats: {}, view: (localStorage.getItem('hp.view') || 'overview'), user: null,
  templates: [], audit: [], alerts: [], alertSettings: null, flow443: null, trafficGroup: '', trafficDays: [7,30,90,365].includes(Number(localStorage.getItem('hp.days'))) ? Number(localStorage.getItem('hp.days')) : 30, selected: new Set() };

/* ============ 数据变更推送（SSE 优先，轮询兜底） ============ */

window.manualRefresh = async function () {
  const btn = document.querySelector('#btn-refresh');
  if (btn) { btn.disabled = true; btn.textContent = '刷新中…'; }
  try {
    await loadAll();
    render();
    toast('已刷新', 'ok');
  } catch (e) {
    toast('刷新失败：' + e.message, 'err');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '刷新'; }
  }
};

let dataRev = 0;
let sseTimer = null;
let sseEs = null;

let refreshing=false, refreshPending=false, fullRefresh=false;
let lastRefresh=0,lastDiskRefresh=0;

async function refreshLive(samplesOnly=false) {
  if (!samplesOnly) fullRefresh=true;
  refreshPending=true;
  if (refreshing || document.hidden) return;
  refreshing=true;
  try {
    while (refreshPending && !document.hidden) {
      refreshPending=false;
      const view=state.view;
      if (fullRefresh) {
        fullRefresh=false;
        await loadAll();
      } else {
        state.servers=await apiGet('/api/servers');
        if (view==='overview' && Date.now()-lastDiskRefresh>60000) {
          state.stats=await apiGet('/api/stats');
          lastDiskRefresh=Date.now();
        }
        if (view==='traffic') await loadDailyStatsQuiet(state.trafficDays);
        if (state.view!==view) continue;
      }
      const root=$('#view-root');
      const open=[...root.querySelectorAll('details')].map(d=>d.open);
      const scroll=[...root.querySelectorAll('.table-wrap,[style*="overflow"]')].map(d=>d.scrollLeft);
      render();
      root.querySelectorAll('details').forEach((d,i)=>{ if(open[i]!==undefined) d.open=open[i]; });
      root.querySelectorAll('.table-wrap,[style*="overflow"]').forEach((d,i)=>{ if(scroll[i]) d.scrollLeft=scroll[i]; });
      lastRefresh=Date.now();
    }
  } catch { refreshPending=fullRefresh=true; }
  finally { refreshing=false; }
}

function startDataPush() {
  // 心跳全部停止时也需要重新计算离线状态，并覆盖断线重连期间错过的事件。
  sseTimer=setInterval(()=>{
    if (!document.hidden && (refreshPending || Date.now()-lastRefresh>=25000)) refreshLive();
  }, 30000);
  document.addEventListener('visibilitychange',()=>{ if (!document.hidden) refreshLive(); });
  try {
    const es = sseEs = new EventSource('/api/events/stream');
    es.addEventListener('hello', ev=>{
      dataRev=JSON.parse(ev.data).rev;
      refreshLive();
    });
    es.addEventListener('change', ev=>{
      const d=JSON.parse(ev.data);
      if (d.rev<=dataRev) return;
      dataRev=d.rev;
      if (d.reason!=='probe_sample') refreshLive();
      else if (['servers','overview','traffic'].includes(state.view)) refreshLive(true);
    });
  } catch { /* 不支持 EventSource 时保留定时刷新 */ }
}

function stopDataPush() {
  if (sseEs) { sseEs.close(); sseEs=null; }
  clearInterval(sseTimer);
}

/* ============ utils ============ */
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function toast(msg, type = '') {
  const el = document.createElement('div');
  el.className = 'toast ' + type;
  el.textContent = msg;
  $('#toast-root').appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 300); }, type === 'err' ? 6000 : 3200);
}
function fmtTime(t) {
  if (!t) return '—';
  const d = new Date(t);
  return isNaN(d) ? t : d.toLocaleString('zh-CN', { hour12: false });
}
function serverAddr(s) {
  const host = String(s.host || '').trim();
  const ssh = s.management_mode === 'ssh';
  let info = {};
  try {
    info = (typeof s.agent_info === 'string' ? JSON.parse(s.agent_info) : s.agent_info) || {};
  } catch { /* older agents */ }
  let primary = host;
  if (ssh) primary = (s.username || '') + '@' + (host.includes(':') ? '[' + host + ']' : host) + ':' + (s.ssh_port || 22);
  else if (host.includes(':')) {
    try { primary = new URL('http://[' + host + ']/').hostname.slice(1,-1); } catch { /* keep host */ }
  }
  const addresses = Array.isArray(info.host_ipv6) ? info.host_ipv6 : [];
  const extra = addresses.filter(ip => ip !== primary && ip !== host);
  const lines = [];
  if (primary) lines.push('<span class="mono server-host">' + esc(primary) + '</span>');
  for (const ip of extra) {
    lines.push('<div class="mono server-ipv6" title="IPv6">' + esc(ip) + '</div>');
  }
  if (!lines.length) lines.push('<span class="mono">—</span>');
  if (!ssh && info.hostname) lines.push('<div class="hint" title="主机名">' + esc(info.hostname) + '</div>');
  return lines.join('');
}

/** Agent 在线状态标签 */
function agentTag(s) {
  // 后端已按心跳新鲜度算出 online；这里只做兼容兜底（旧接口无该字段时才看 agent_status）
  const online = liveHealth(s);
  const seen = s.last_seen ? fmtTime(s.last_seen) : '从未上线';
  if (online) return '<span class="tag ok">在线</span> <span class="hint" style="margin-left:4px">最后在线 ' + seen + '</span>';
  if (s.agent_status === 'online') return '<span class="tag err">离线</span> <span class="hint" style="margin-left:4px">最后在线 ' + seen + '</span>';
  if (s.agent_status === 'offline') return '<span class="tag err">离线</span> <span class="hint" style="margin-left:4px">最后在线 ' + seen + '</span>';
  if (s.has_last_config) return '<span class="tag warn">已读取配置</span> <span class="hint" style="margin-left:4px">Agent 未在线 · ' + seen + '</span>';
  return '<span class="tag">未安装</span>';
}

/** 字节数格式化 */
function fmtBytes(n) {
  n = Number(n) || 0;
  if (n < 0) n = 0;
  if (n < 1024) return n + ' B';
  const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (v >= 100 ? v.toFixed(0) : v.toFixed(2)) + ' ' + units[i];
}
/** 计数格式化（会话数、连接数等） */
function fmtCount(n) {
  return (Number(n) || 0).toLocaleString('zh-CN');
}
/** 后端健康标签 */
function healthTag(st) {
  if (!st) return '<span class="tag">无数据</span>';
  const up = Number(st.srv_up || 0), down = Number(st.srv_down || 0), total = Number(st.srv_total || 0);
  const abn = abnormalList(st);
  const warn = warningList(st);
  const beAbn = (Array.isArray(st.backends) ? st.backends : []).filter(b => b.backend_abnormal).map(b => b.name);
  const tip = abn.length ? '异常后端：\n' + abn.map(a => a.name + ' (' + (a.reasons || []).join(',') + ')').join('\n')
    : (beAbn.length ? '后端整体被停用：\n' + beAbn.join('\n') : '');
  const wtip = warn.length ? '告警（仍在服务，健康检查抖动）：\n' + warn.map(a => a.name + ' (' + (a.reasons || []).join(',') + ')').join('\n') : '';
  if (!total) return '<span class="tag">无数据</span>';
  if (down > 0 || abn.length || beAbn.length) {
    return '<span class="tag err" title="' + esc(tip || (down + ' 个后端 DOWN')) + '">异常 ' + up + '/' + total + (abn.length ? ' ⚠' + abn.length : '') + '</span>';
  }
  if (warn.length) {
    return '<span class="tag warn" title="' + esc(wtip) + '">检查告警 ' + warn.length + '</span>';
  }
  return checkedTag(up,total,uncheckedCount(st));
}

/** 从统计快照中提取所有异常后端（跨 backend 汇总） */
function abnormalList(st) {
  if (!st) return [];
  const out = [];
  const bes = Array.isArray(st.backends) ? st.backends : [];
  for (const b of bes) {
    const abs = Array.isArray(b.abnormal) ? b.abnormal : [];
    for (const a of abs) out.push({ backend: b.name, name: a.name, status: a.status, reasons: a.reasons || [] });
    if (!abs.length) {
      const sv = (b.servers || []);
      for (const s of sv) {
        if (s.abnormal) out.push({ backend: b.name, name: s.name, status: s.status, reasons: s.reasons || [] });
      }
    }
  }
  return out;
}

/** 提取所有「告警」级别后端（仍在服务，健康检查抖动） */
function warningList(st) {
  if (!st) return [];
  const out = [];
  const bes = Array.isArray(st.backends) ? st.backends : [];
  for (const b of bes) {
    const wns = Array.isArray(b.warning) ? b.warning : [];
    for (const a of wns) out.push({ backend: b.name, name: a.name, status: a.status, reasons: a.reasons || [] });
    if (!wns.length) {
      const sv = (b.servers || []);
      for (const s of sv) {
        if (s.warning) out.push({ backend: b.name, name: s.name, status: s.status, reasons: s.reasons || [] });
      }
    }
  }
  return out;
}
function statusTag(s) {
  if (s === 'ok') return '<span class="tag ok">成功</span>';
  if (s === 'error') return '<span class="tag err">失败</span>';
  if (s === 'skipped') return '<span class="tag">已跳过</span>';
  if (s === 'partial') return '<span class="tag warn">部分成功</span>';
  return '<span class="tag">' + esc(s || '—') + '</span>';
}

/* ============ modal ============ */
function openModal(title, bodyHtml, footHtml) {
  const root = $('#modal-root');
  root.innerHTML = `<div class="modal-bg"><div class="modal">
    <div class="modal-head"><h3>${esc(title)}</h3><button class="x" data-close>×</button></div>
    <div class="modal-body">${bodyHtml}</div>
    ${footHtml ? `<div class="modal-foot">${footHtml}</div>` : ''}
  </div></div>`;
  root.querySelectorAll('[data-close]').forEach(b => b.onclick = closeModal);
  root.querySelector('.modal-bg').onclick = e => { if (e.target.classList.contains('modal-bg')) closeModal(); };
  return root.querySelector('.modal');
}
function closeModal() { $('#modal-root').innerHTML = ''; }
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });

/* ============ views ============ */
async function loadAll() {
  const [g, s, l, st] = await Promise.all([
    apiGet('/api/groups'), apiGet('/api/servers'), apiGet('/api/logs?limit=100'), apiGet('/api/stats')
  ]);
  state.groups = g; state.servers = s; state.logs = l; state.stats = st;
  // 附加数据（失败不影响主流程）
  await Promise.all([
    refreshTemplates(),
    refreshAlerts(),
    refreshAudit(),
    state.view === 'traffic' ? loadDailyStatsQuiet(state.trafficDays) : Promise.resolve(),
  ]);
}

function render() {
  const root = $('#view-root');
  const v = state.view;
  if (v === 'overview') root.innerHTML = viewOverview();
  else if (v === 'groups') root.innerHTML = viewGroups();
  else if (v === 'servers') {
    const ids=visibleIds();
    const visible=new Set(ids);
    for (const id of state.selected) if (!visible.has(id)) state.selected.delete(id);
    root.innerHTML = viewServers();
    const all=root.querySelector('thead input[type=checkbox]');
    if (all) {
      all.disabled=!ids.length;
      all.checked=ids.length>0 && ids.length===state.selected.size;
      all.indeterminate=state.selected.size>0 && !all.checked;
    }
  }
  else if (v === 'logs') root.innerHTML = viewLogs();
  else if (v === 'templates') root.innerHTML = viewTemplates();
  else if (v === 'traffic') root.innerHTML = viewTraffic();
  else if (v === 'alerts') root.innerHTML = viewAlerts();
  else if (v === 'audit') root.innerHTML = viewAudit();
  bindView();
  const modal = $('#modal-root .traffic-modal');
  if (modal) {
    const s = state.servers.find(x=>x.id===modal.dataset.server);
    if (s) refreshQuality(modal,s);
    else closeModal();
  }
}

function viewOverview() {
  const st = state.stats;
  const total = state.servers.length;
  const enabled = state.servers.filter(s => s.enabled).length;
  const lastSync = state.logs.find(l => l.action === 'sync' || l.action === 'sync-all');
  return `
  <div class="cards">
    <div class="card"><div class="lbl">分组</div><div class="num">${st.groups || 0}</div></div>
    <div class="card"><div class="lbl">服务器</div><div class="num">${total}</div></div>
    <div class="card"><div class="lbl">已启用</div><div class="num">${enabled}</div></div>
    <div class="card"><div class="lbl">面板数据分区</div>
      <div class="num" style="color:${st.disk?.percent>=90?'#ef5959':st.disk?.percent>=85?'#e6a23c':'inherit'}">${st.disk?st.disk.percent+'%':'—'}</div>
      <div class="hint">${st.disk?'可用 '+fmtBytes(st.disk.available)+' · 90% 告警':'未获取磁盘用量'}</div></div>
    <div class="card"><div class="lbl">最近同步</div><div class="num" style="font-size:15px;padding-top:8px">${lastSync ? fmtTime(lastSync.created_at) : '—'}</div></div>
  </div>
  <div class="panel"><h3>按分组概览</h3>
  ${state.groups.length ? state.groups.map(g => {
    const ss = state.servers.filter(s => s.group_id === g.id);
    return `<div style="display:flex;align-items:center;gap:12px;padding:10px 0;border-bottom:1px solid var(--line)">
      <div style="flex:1"><b>${esc(g.name)}</b> <span class="mono" style="color:var(--fg3)">${esc(g.description || '')}</span></div>
      <span class="tag">${ss.length} 台</span>
      <button class="btn sm" onclick="openGroup('${g.id}')">管理</button>
      <button class="btn sm" onclick="syncGroup('${g.id}')">同步</button>
    </div>`;
  }).join('') : '<div class="empty">还没有分组，先创建一个</div>'}
  </div>`;
}

/** 分组自动同步状态标签 */
function autoSyncTag(g) {
  if (!g.auto_sync) return '<span class="tag">手动</span>';
  return '<span class="tag ok">自动 · ' + (g.sync_interval || 15) + ' 分钟</span>';
}

function viewGroups() {
  return `
  <div class="row" style="margin-bottom:14px">
    <button class="btn primary" onclick="editGroup()">新建分组</button>
  </div>
  ${state.groups.length ? `<table>
    <thead><tr><th>名称</th><th>描述</th><th>服务器</th><th>配置模板</th><th>自动同步</th><th>操作</th></tr></thead>
    <tbody>${state.groups.map(g => `<tr>
      <td><b>${esc(g.name)}</b></td>
      <td style="color:var(--fg2)">${esc(g.description || '—')}</td>
      <td><span class="tag">${g.server_count}</span></td>
      <td class="mono" style="color:var(--fg3)">${g.template_id ? '模板: ' + esc((state.templates||[]).find(t=>t.id===g.template_id)?.name || g.template_id) : (g.template ? esc(g.template.split('\n')[0].slice(0, 60)) + (g.template.length > 60 ? '…' : '') : '—')}</td>
      <td>${autoSyncTag(g)}</td>      <td class="row">
        <button class="btn sm" onclick="openGroup('${g.id}')">打开</button>
        <button class="btn sm" onclick="editGroup('${g.id}')">编辑</button>
        <button class="btn sm" onclick="groupInstallCmd('${g.id}')">组探针装机</button>
        <button class="btn sm" onclick="syncGroup('${g.id}')">同步</button>
        <button class="btn sm danger" onclick="delGroup('${g.id}')">删除</button>
      </td></tr>`).join('')}</tbody></table>`
    : '<div class="empty">还没有分组</div>'}`;
}

/* 服务器列表按分组折叠状态（localStorage 持久化） */
const SRV_GROUPS_KEY = 'hp.srv.groups';
function loadGroupOpen() {
  try { return JSON.parse(localStorage.getItem(SRV_GROUPS_KEY) || '{}') || {}; }
  catch (e) { return {}; }
}
function saveGroupOpen(o) {
  try { localStorage.setItem(SRV_GROUPS_KEY, JSON.stringify(o)); } catch (e) {}
}
function isGroupOpen(id) {
  const o = loadGroupOpen();
  return o[id] !== false;
}
window.toggleGroup = function (id) {
  const o = loadGroupOpen();
  o[id] = !(o[id] !== false);
  saveGroupOpen(o);
  render();
};
function visibleIds() {
  const groups=new Set(state.groups.map(g=>g.id));
  const opened=loadGroupOpen();
  return state.servers.filter(s=>opened[groups.has(s.group_id)?s.group_id:'__orphan__']!==false).map(s=>s.id);
}
window.toggleAllGroups = function (collapse) {
  const o = {};
  state.groups.forEach(g => { o[g.id] = !collapse; });
  o.__orphan__ = !collapse;
  saveGroupOpen(o);
  render();
};
window.setGroupOpen = function (id, open) {
  const o = loadGroupOpen();
  o[id] = !!open;
  saveGroupOpen(o);
  render();
};

function flowCell(s,backend=false) {
  const d=s.today443, b=s.backend443;
  const muted=t=>'<span class="hint">'+t+'</span>';
  if (!s.online && !d && !b) return muted('离线 · 暂无数据');
  if (!s.stats?.backend_status) return muted('暂无 443 采样');
  if (backend) return b?`<b>${fmtBytes(b.bytes)}</b> ${freshSample(s)?'':muted('上次采样')}
    ${flowDirections(b)}${flowHistory(b)}
    <button class="btn sm" onclick="showTraffic('${s.id}')">查看各后端</button>`:muted('等待后端采样');
  if (!d) return muted(s.stats?.destinations?.status==='ok'?'等待第二次采样':'尚未采集 IPv4 / IPv6');
  const stale=!freshSample(s)||s.stats?.destinations?.status!=='ok';
  const total=entranceFlow([d]);
  const line=f=>`<div class="hint">IPv${f}　${flowValue(entranceFlow([d],'v'+f).bytes)}</div>`;
  return `<div><b>${flowValue(total.bytes)}</b> ${muted(stale?'上次采样':d.partial?'部分采样':'')}</div>
    ${line(4)}${line(6)}${flowHistory(total)}`;
}

/** 单台服务器行 */
function serverRowHtml(s) {
  const checked = state.selected && state.selected.has(s.id) ? ' checked' : '';
  return `<tr>
      <td style="width:34px"><input type="checkbox" class="sel-box" ${checked} onchange="toggleSel('${s.id}')"></td>
      <td><b class="link" title="点击重命名" onclick="renameServer('${s.id}')">${esc(s.name)}</b>${s.sync_enabled===false? ' <span class="tag warn">不参与同步</span>':''}${s.enabled ? '' : ' <span class="tag">已禁用</span>'}</td>
      <td>${serverAddr(s)}</td>
      <td>${s.management_mode === 'ssh'
          ? (s.auth_type === 'password' ? '密码' : '<span class="mono">SSH 密钥</span>')
          : agentTag(s)}</td>
      <td style="white-space:nowrap">${flowCell(s)}</td>
      <td style="white-space:nowrap">${flowCell(s,true)}</td>
      <td>${(window.healthTagDebounced ? healthTagDebounced(s) : healthTag(s.stats))}<div><button class="btn sm" onclick="showTraffic('${s.id}','quality')">详情</button></div></td>
      <td class="mono" style="color:var(--fg2)">${esc(s.config_path)}</td>
      <td>${s.last_status ? statusTag(s.last_status) : '<span class="tag">未同步</span>'}</td>
      <td style="color:var(--fg2)">${fmtTime(s.last_sync_at)}</td>
      <td class="row">
        ${s.management_mode === 'ssh' ? '' : `<button class="btn sm" onclick="showInstall('${s.id}')">安装命令</button>`}
        ${s.management_mode === 'ssh' ? '' : `<button class="btn sm" onclick="upgradeAgent('${s.id}')" title="检查并升级该机 agent 到最新版">升级</button>`}
        <button class="btn sm" onclick="testServer('${s.id}')">测试</button>
        <button class="btn sm" onclick="previewServer('${s.id}')">预览</button>
        <button class="btn sm" onclick="diffServer('${s.id}')">差异</button>
        <button class="btn sm" onclick="showVersions('${s.id}')" title="查看/回滚历史配置版本">版本</button>
        <button class="btn sm" onclick="startHaproxy('${s.id}')" title="校验配置后启动 HAProxy，并设为开机自启">启动</button>
        <button class="btn sm" onclick="reloadServer('${s.id}')" title="平滑重载 haproxy，不断开现有连接">重载</button>
        <button class="btn sm" onclick="haproxyMenu('${s.id}')" title="安装或卸载本机的 haproxy">HAProxy</button>
        <button class="btn sm primary" ${s.sync_enabled===false?'disabled':''} onclick="syncServer('${s.id}')">同步</button>
        <button class="btn sm" onclick="editServer('${s.id}')">编辑</button>
        <button class="btn sm danger" onclick="delServer('${s.id}')">删除</button>
      </td></tr>`;
}

/** 分组汇总统计 */
function freshSample(s) {
  const age=Date.now()-Date.parse(s.stats_at);
  return liveHealth(s) && !s.health?.stale && age>=-5000 && age<=60000;
}
function liveHealth(s) {
  if (!s) return false;
  if (s.management_mode==='ssh') return true;
  return (s.online ?? (s.agent_status==='online')) && (!s.last_seen || Date.now()-Date.parse(s.last_seen)<=Number(s.offline_after_ms || 180000));
}
function groupSummary(ss) {
  let inB = 0, outB = 0, bIn = 0, bOut = 0, online = 0, up = 0, down = 0, total = 0, unchecked = 0;
  ss.forEach(s => {
    const st = s.stats || {};
    inB += Number(st.in_bytes || 0); outB += Number(st.out_bytes || 0);
    bIn += Number(st.backend_in_bytes || 0); bOut += Number(st.backend_out_bytes || 0);
    if (!liveHealth(s)) return;
    online++;
    if (!freshSample(s)) return;
    unchecked += uncheckedCount(st);
    up += Number(st.srv_up || 0); down += Number(st.srv_down || 0); total += Number(st.srv_total || 0);
  });
  return { inB, outB, bIn, bOut, online, up, down, total, unchecked, count: ss.length };
}

function viewServers() {
  if (!state.servers.length) {
    return `
  <div class="row" style="margin-bottom:14px">
    <button class="btn primary" onclick="editServer()">添加服务器</button>
  </div>
  <div class="empty">还没有服务器</div>`;
  }
  // 按分组归类（无分组的放最后）
  const groups = state.groups.map(g => ({ g, ss: state.servers.filter(s => s.group_id === g.id) }))
    .filter(x => x.ss.length);
  const orphan = state.servers.filter(s => !state.groups.some(g => g.id === s.group_id));
  if (orphan.length) groups.push({ g: { id: '__orphan__', name: '未分组' }, ss: orphan });

  const head = `<table>
    <thead><tr><th style="width:34px"><input type="checkbox" aria-label="全选当前可见服务器" onchange="toggleSelAll()"></th><th>名称</th><th>地址</th><th>认证</th><th title="香港时间当日用户上传和下载">今日 443 双向</th><th title="香港时间当日转发和回传">今日 SNI 后端</th><th>后端健康</th><th>配置路径</th><th>状态</th><th>最近同步</th><th>操作</th></tr></thead>`;

  const bodies = groups.map(({ g, ss }) => {
    const open = isGroupOpen(g.id);
    const sum = groupSummary(ss);
    const measured=ss.map(s=>s.today443).filter(Boolean);
    const amount=k=>flowValue(entranceFlow(measured,k).bytes);
    const unclassified=entranceFlow(measured).unclassified;
    const backendTotals=ss.map(s=>s.backend443).filter(Boolean);
    const health = sum.total
      ? (sum.down > 0
          ? `<span class="tag err">异常 ${sum.up}/${sum.total}</span>`
          : checkedTag(sum.up,sum.total,sum.unchecked))
      : '<span class="tag">无数据</span>';
    return `
    <tbody class="${open ? 'grp-open' : 'grp-closed'}">
      <tr class="grp-head" data-grp="${esc(g.id)}" onclick="toggleGroup('${esc(g.id)}')">
        <td colspan="11">
          <div class="grp-head-inner">
            <span class="grp-caret">${open ? '▾' : '▸'}</span>
            <b>${esc(g.name)}</b>
            <span class="tag">${sum.count} 台</span>
            <span class="tag ${sum.online === sum.count ? 'ok' : (sum.online ? 'warn' : 'err')}">在线 ${sum.online}/${sum.count}</span>
            <span class="hint">今日 443 双向　IPv4 ${amount('v4')} · IPv6 ${amount('v6')}${unclassified?' · 未分 IP '+fmtBytes(unclassified):''}　后端 ${backendTotals.length?fmtBytes(backendTotals.reduce((n,d)=>n+d.bytes,0)):'—'} · 已采集 ${measured.length}/${ss.length}</span>
            ${health}
            <span class="grp-ops" onclick="event.stopPropagation()">
              ${g.id === '__orphan__' ? '' : `<button class="btn sm" onclick="openGroup('${esc(g.id)}')">管理</button>
              <button class="btn sm" onclick="groupInstallCmd('${esc(g.id)}')">组装机</button>`}
              ${g.id === '__orphan__' ? '' : `<button class="btn sm primary" onclick="syncGroup('${esc(g.id)}')">同步本组</button>
              ${g.id === '__orphan__' ? '' : `<button class="btn sm" onclick="reloadGroup('${esc(g.id)}')" title="对本组所有服务器执行平滑重载">重载本组</button>`}`}
            </span>
          </div>
        </td>
      </tr>
      ${ss.map(serverRowHtml).join('')}
    </tbody>`;
  }).join('');

  return `
  <div class="row" style="margin-bottom:14px">
    <button class="btn primary" onclick="editServer()">添加服务器</button>
    <button class="btn" onclick="toggleAllGroups(false)">全部展开</button>
    <button class="btn" onclick="toggleSelAll()">全选/取消当前可见</button>
    <button class="btn" onclick="toggleAllGroups(true)">全部收起</button>
    <span class="hint">共 ${state.servers.length} 台服务器 / ${groups.length} 个分组，点击分组行可展开收起</span>
  </div>
  ${batchBarHtml()}
  ${head}${bodies}</table>`;
}

function viewLogs() {
  return `
  <div class="row" style="margin-bottom:14px">
    <button class="btn danger" onclick="clearLogs()">清空日志</button>
  </div>
  ${state.logs.length ? `<table>
    <thead><tr><th>时间</th><th>对象</th><th>动作</th><th>状态</th><th>信息</th></tr></thead>
    <tbody>${state.logs.map(l => `<tr>
      <td style="white-space:nowrap;color:var(--fg2)">${fmtTime(l.created_at)}</td>
      <td>${esc(l.server_name || l.group_name || '—')}</td>
      <td class="mono">${esc(l.action)}</td>
      <td>${statusTag(l.status)}</td>
      <td style="color:var(--fg2)">${esc(l.message || '')}</td>
    </tr>`).join('')}</tbody></table>`
    : '<div class="empty">暂无日志</div>'}`;
}

function bindView() {}

/* ============================================================================
 * HAProxy 转发规则 —— 可视化编辑器
 * 表格中每一行对应一条转发规则：域名 -> 后端 IP/域名 : 端口
 * ========================================================================== */

const EMPTY_TLS_TEMPLATE = `global
    stats socket /run/haproxy/admin.sock mode 660 level admin

defaults
    mode tcp
    timeout connect 5s
    timeout client 1h
    timeout server 1h

frontend fe_tls_443
    bind *:443
    tcp-request inspect-delay 5s
    tcp-request content accept if { req.ssl_hello_type 1 }
`;

function configEditorHtml(id = 'g-template') {
  return `
    <div class="field">
      <label>${id === 'g-template' ? '分组内嵌模板' : 'HAProxy 配置模板'}</label>
      <div class="viz-tabs">
        <button type="button" class="vtab active" id="g-codebtn">代码编辑</button>
        <button type="button" class="vtab" id="g-vizbtn">可视化编辑</button>
      </div>
      <div id="g-code">
        <textarea id="${id}" class="mono" spellcheck="false" rows="16" placeholder="粘贴 HAProxy 配置，或切换到可视化编辑创建 443 入口"></textarea>
        <div class="hint">支持 {{ var }}、{{#if x}}…{{/if}}、{{#each list}}…{{/each}}。可用变量：server.name / server.host / group.name / 分组变量。</div>
      </div>
      <div id="g-viz" style="display:none">
        <div class="viz-toolbar">
          <button type="button" class="btn sm" id="g-viz-add">＋ 新增规则</button>
          <button type="button" class="btn sm" id="g-viz-defadd">＋ 新增默认回源</button>
          <span class="hint" id="g-viz-count"></span>
        </div>
        <div class="viz-section-title">默认回源（default_backend · 未匹配到域名时的兜底）</div>
        <div id="g-viz-def"></div>
        <div class="viz-section-title">转发规则（域名 → 回源）</div>
        <div id="g-viz-body"></div>
        <div id="g-viz-warn"></div>
        <div class="hint">切回代码编辑可核对生成的规则。未修改规则时保留原文。</div>
      </div>
    </div>
  `;
}

function mountConfigEditor(m, initial) {
  const textarea = m.querySelector('#g-code textarea');
  textarea.value = initial || '';
  const VIZ = { rules: [], defaults: [], summary: null, mode: 'code', snapshot: '' };

  function vizFeOptions(selected) {
    const fes = (VIZ.summary && VIZ.summary.frontends) || [];
    if (!fes.length) {
      const v = selected || '';
      return `<option value="${esc(v)}">${esc(v || '-')}</option>`;
    }
    const list = fes.map(f => ({ name: f.name, mode: f.mode }));
    if (selected && !list.some(f => f.name === selected)) list.unshift({ name: selected, mode: '' });
    return list.map(f =>
      `<option value="${esc(f.name)}" ${f.name === selected ? 'selected' : ''}>${esc(f.name)}${f.mode ? ' (' + esc(f.mode) + ')' : ''}</option>`
    ).join('');
  }

  /** 一行规则的 HTML */
  function vizRowHtml(r, idx) {
    return `<tr data-idx="${idx}" class="${r.enabled === false ? 'viz-off' : ''}">
      <td class="vc"><input type="checkbox" data-k="enabled" ${r.enabled === false ? '' : 'checked'}></td>
      <td class="vd"><input type="text" data-k="domain" value="${esc(r.domain || '')}" placeholder="example.com"></td>
      <td class="vc"><select data-k="mode">
          <option value="tcp" ${r.mode === 'http' ? '' : 'selected'}>TCP/SNI</option>
          <option value="http" ${r.mode === 'http' ? 'selected' : ''}>HTTP/Host</option>
        </select></td>
      <td class="vc"><select data-k="frontend">${vizFeOptions(r.frontend)}</select></td>
      <td class="vd"><input type="text" data-k="host" value="${esc(r.host || '')}" placeholder="1.2.3.4 或 后端域名"></td>
      <td class="vc vp"><input type="text" data-k="port" value="${esc(r.port || '')}" placeholder="443"></td>
      <td class="vc">
        <button type="button" class="icon" data-act="up" title="上移">&uarr;</button>
        <button type="button" class="icon" data-act="down" title="下移">&darr;</button>
        <button type="button" class="icon danger" data-act="del" title="删除">&times;</button>
      </td>
    </tr>`;
  }

  /** 默认回源区块（default_backend）—— 未匹配 SNI/Host 时的兜底回源 */
  function vizDefaultHtml(d, idx) {
    const servers = Array.isArray(d.servers) ? d.servers : [];
    const rows = servers.map((sv, i) => `
      <tr data-didx="${idx}" data-sidx="${i}" class="${d.enabled === false ? 'viz-off' : ''}">
        <td class="vd"><input type="text" data-k="sname" data-didx="${idx}" data-sidx="${i}" value="${esc(sv.name || '')}" placeholder="real_tencent"></td>
        <td class="vd"><input type="text" data-k="shost" data-didx="${idx}" data-sidx="${i}" value="${esc(sv.host || '')}" placeholder="qq.com 或 1.2.3.4"></td>
        <td class="vc vp"><input type="text" data-k="sport" data-didx="${idx}" data-sidx="${i}" value="${esc(sv.port || '')}" placeholder="443"></td>
        <td class="vd"><input type="text" data-k="sopts" data-didx="${idx}" data-sidx="${i}" value="${esc(sv.options || '')}" placeholder="check inter 5s fall 3 rise 2"></td>
        <td class="vc">
          <button type="button" class="icon danger" data-dact="del-server" title="删除该回源">&times;</button>
        </td>
      </tr>`).join('');
    const head = '<thead><tr><th class="c-host">server 名</th><th class="c-host">回源地址</th><th class="c-port">端口</th><th class="c-dom">server 参数</th><th class="c-act"></th></tr></thead>';
    return `
      <div class="viz-default" data-did="${esc(d.id || '')}" data-didx="${idx}">
        <div class="viz-default-head">
          <label class="vz-chk"><input type="checkbox" data-k="denabled" data-didx="${idx}" ${d.enabled === false ? '' : 'checked'}> 启用默认回源</label>
          <span class="hint">未匹配到域名时的兜底目标</span>
          <span class="hint">backend</span>
          <input type="text" class="vz-be" data-k="dbackend" data-didx="${idx}" value="${esc(d.backend || '')}" placeholder="be_tls_443_fallback">
          <button type="button" class="btn sm" data-dact="add-server">＋ 加回源</button>
          <button type="button" class="icon danger" data-dact="del-default" title="删除默认回源">&times;</button>
        </div>
        <table class="viz-table viz-def-table">${head}<tbody>${rows || '<tr><td colspan="5" class="empty">没有回源，点「＋ 加回源」添加</td></tr>'}</tbody></table>
      </div>`;
  }

  function vizRenderDefaults(m) {
    const box = m.querySelector('#g-viz-def');
    if (!box) return;
    if (!VIZ.defaults || !VIZ.defaults.length) {
      box.innerHTML = '<div class="empty">当前配置里没有 default_backend 兜底回源。<br>可在代码模式里加一行 <code>default_backend be_xxx</code>，或点上面的「＋ 新增默认回源」。</div>';
      return;
    }
    box.innerHTML = VIZ.defaults.map((d, i) => vizDefaultHtml(d, i)).join('');
  }

  function vizRenderTable(m) {
    const box = m.querySelector('#g-viz-body');
    if (!box) return;
    if (!VIZ.rules.length) {
      box.innerHTML = '<div class="empty">当前配置里没有识别到转发规则。<br>点「新增规则」手动添加；或在代码模式里写好 acl / use_backend 后切回来。</div>';
    } else {
      const head = '<thead><tr><th class="c-en">启用</th><th class="c-dom">域名</th><th class="c-mode">匹配</th><th class="c-fe">前端</th><th class="c-host">后端地址</th><th class="c-port">端口</th><th class="c-act"></th></tr></thead>';
      box.innerHTML = '<table class="viz-table">' + head + '<tbody>' + VIZ.rules.map(vizRowHtml).join('') + '</tbody></table>';
    }
    vizRenderDefaults(m);
    const w = m.querySelector('#g-viz-warn');
    if (w) {
      const warn = (VIZ.summary && VIZ.summary.warnings) || [];
      w.innerHTML = warn.length
        ? '<div class="warn-box">解析提示：<br>' + warn.map(x => '• ' + esc(x)).join('<br>') + '</div>'
        : '';
    }
  }

  /** 新增一个默认回源 */
  function vizAddDefault(m) {
    const fe = (VIZ.summary && VIZ.summary.frontends && VIZ.summary.frontends[0]) || {};
    VIZ.defaults.push({
      id: 'newdef-' + Date.now(),
      frontend: fe.name || 'fe_tls_443',
      backend: 'be_default',
      mode: fe.mode === 'http' ? 'http' : 'tcp',
      enabled: true,
      servers: [{ name: 'srv_default', host: '', port: '', options: '' }],
    });
    vizRenderDefaults(m);
  }

  /** 单元格改动 -> 写回规则对象 */
  function vizSyncRow(tr) {
    const r = VIZ.rules[+tr.dataset.idx];
    if (!r) return;
    tr.querySelectorAll('[data-k]').forEach(el => {
      const k = el.dataset.k;
      if (k === 'enabled') { r.enabled = el.checked; tr.classList.toggle('viz-off', !el.checked); return; }
      if (k === 'domain') { r.domain = el.value.trim(); return; }
      if (k === 'mode') { r.mode = el.value; return; }
      if (k === 'frontend') { r.frontend = el.value; return; }
      if (k === 'host') {
        let v = el.value.trim();
        const i = v.lastIndexOf(':');
        if (i > 0 && (v.indexOf(':') === i || v[i-1] === ']') && /^\d+$/.test(v.slice(i + 1))) {
          const port = tr.querySelector('[data-k="port"]');
          if (!port.value) port.value = v.slice(i + 1);
          v = v.slice(0, i);
        }
        r.host = v;
        return;
      }
      if (k === 'port') { r.port = el.value.trim(); return; }
    });
  }

  /** 解析当前代码文本 -> 规则表 */
  async function vizParse(m) {
    if (!textarea.value.trim()) {
      if (!confirm('模板为空。要创建一个 TCP 443 入口用于编辑 SNI 转发规则吗？')) return false;
      textarea.value = EMPTY_TLS_TEMPLATE;
    }
    const content = textarea.value;
    try {
      const res = await apiPost('/api/rules/parse', { content });
      VIZ.rules = res.rules || [];
      VIZ.defaults = res.defaults || [];
      VIZ.summary = res.summary || null;
      VIZ.snapshot = JSON.stringify([VIZ.rules, VIZ.defaults]);
      vizRenderTable(m);
      return true;
    } catch (e) {
      toast('解析失败：' + e.message, 'err');
      return false;
    }
  }

  /** 规则表 -> 配置文本 */
  async function vizRender(m) {
    if (VIZ.snapshot === JSON.stringify([VIZ.rules, VIZ.defaults])) return true;
    if (VIZ.rules.some(r => !r.domain || !r.host)) {
      toast('请填写转发规则的域名和后端地址', 'err');
      return false;
    }
    if (VIZ.defaults.some(d => (d.servers || []).some(s => !s.name || !s.host))) {
      toast('请填写默认回源的服务器名称和地址', 'err');
      return false;
    }
    const content = textarea.value;
    try {
      const res = await apiPost('/api/rules/render', { content, rules: VIZ.rules, defaults: VIZ.defaults });
      if (!m.isConnected || typeof res.content !== 'string' || !res.content.trim()) throw new Error('未生成有效配置');
      textarea.value = res.content;
      VIZ.snapshot = JSON.stringify([VIZ.rules, VIZ.defaults]);
      const w = m.querySelector('#g-viz-warn');
      if (w && res.warnings && res.warnings.length) {
        w.innerHTML = '<div class="warn-box">生成后提示：<br>' + res.warnings.map(x => '• ' + esc(x)).join('<br>') + '</div>';
      }
      return true;
    } catch (e) {
      toast('生成失败：' + e.message, 'err');
      return false;
    }
  }

  /** 新增一条空规则 */
  function vizAddRule(m) {
    const fe = (VIZ.summary && VIZ.summary.frontends && VIZ.summary.frontends[0]) || {};
    VIZ.rules.push({
      id: 'new-' + Date.now() + '-' + VIZ.rules.length,
      frontend: fe.name || 'fe_tls_443',
      mode: fe.mode === 'http' ? 'http' : 'tcp',
      domain: '', host: '', port: '', backend: '', enabled: true,
    });
    vizRenderTable(m);
    const rows = m.querySelectorAll('#g-viz-body tr');
    const last = rows[rows.length - 1];
    if (last) {
      last.scrollIntoView({ block: 'nearest' });
      const i = last.querySelector('[data-k="domain"]');
      if (i) i.focus();
    }
  }
  const codeBtn = m.querySelector('#g-codebtn');
  const vizBtn = m.querySelector('#g-vizbtn');
  const codeBox = m.querySelector('#g-code');
  const vizBox = m.querySelector('#g-viz');

  let busy = false;
  async function runLocked(action) {
    if (busy) return null;
    busy = true;
    const save = m.querySelector('#t-save, #g-save');
    codeBtn.disabled = vizBtn.disabled = save.disabled = true;
    codeBox.inert = vizBox.inert = true;
    try { return await action(); }
    finally {
      busy = false;
      codeBtn.disabled = vizBtn.disabled = save.disabled = false;
      codeBox.inert = vizBox.inert = false;
    }
  }
  const setMode = async (mode) => runLocked(async () => {
    if (mode === VIZ.mode) return;
    if (mode === 'viz') {
      const ok = await vizParse(m);
      if (!ok) return;
      const hasFrontend = !!VIZ.summary?.frontends?.length;
      defAddBtn.disabled = m.querySelector('#g-viz-add').disabled = !hasFrontend;
      if (!hasFrontend) m.querySelector('#g-viz-warn').textContent = '请先在代码编辑中添加 frontend 入口。';
      updateCount();
      codeBox.style.display = 'none'; vizBox.style.display = '';
      vizBtn.classList.add('active'); codeBtn.classList.remove('active');
      VIZ.mode = 'viz';
    } else {
      if (VIZ.mode === 'viz') {
        const ok = await vizRender(m);
        if (!ok) return;
      }
      vizBox.style.display = 'none'; codeBox.style.display = '';
      codeBtn.classList.add('active'); vizBtn.classList.remove('active');
      VIZ.mode = 'code';
    }
    m.style.maxWidth = mode === 'viz' ? '1180px' : '';
  });
  codeBtn.onclick = () => setMode('code');
  vizBtn.onclick = () => setMode('viz');

  // 默认回源区块交互
  const defBox = m.querySelector('#g-viz-def');
  const defAddBtn = m.querySelector('#g-viz-defadd');
  if (defAddBtn) defAddBtn.onclick = () => vizAddDefault(m);
  if (defBox) {
    const onEdit = e => {
      const el = e.target;
      if (!el.dataset || !el.dataset.k) return;
      const idx = el.dataset.didx;
      const d = VIZ.defaults[+idx];
      if (!d) return;
      const k = el.dataset.k;
      if (k === 'denabled') { d.enabled = el.checked; }
      else if (k === 'dbackend') { d.backend = el.value.trim(); }
      else {
        const sv = (d.servers || [])[+el.dataset.sidx];
        if (!sv) return;
        if (k === 'sname') sv.name = el.value.trim();
        else if (k === 'sport') sv.port = el.value.trim();
        else if (k === 'sopts') sv.options = el.value.trim();
        else if (k === 'shost') {
          let v = el.value.trim();
          const i = v.lastIndexOf(':');
          if (i > 0 && (v.indexOf(':') === i || v[i-1] === ']') && /^\d+$/.test(v.slice(i + 1))) {
            if (!sv.port) {
              sv.port = v.slice(i + 1);
              el.closest('tr').querySelector('[data-k="sport"]').value = sv.port;
            }
            v = v.slice(0, i);
          }
          sv.host = v;
        }
      }
      updateCount();
    };
    defBox.addEventListener('input', onEdit);
    defBox.addEventListener('change', onEdit);
    defBox.addEventListener('click', e => {
      const btn = e.target.closest('[data-dact]');
      if (!btn) return;
      const act = btn.dataset.dact;
      const wrap = btn.closest('.viz-default');
      if (!wrap) return;
      const dd = VIZ.defaults[+wrap.dataset.didx];
      if (!dd) return;
      if (act === 'add-server') {
        dd.servers = dd.servers || [];
        dd.servers.push({ name: 'srv_' + (dd.servers.length + 1), host: '', port: '', options: '' });
        vizRenderDefaults(m);
        updateCount();
        return;
      }
      if (act === 'del-server') {
        const tr = btn.closest('tr[data-sidx]');
        if (!tr) return;
        dd.servers.splice(+tr.dataset.sidx, 1);
        vizRenderDefaults(m);
        updateCount();
        return;
      }
      if (act === 'del-default') {
        const i = VIZ.defaults.findIndex(x => x.id === wrap.dataset.did);
        if (i >= 0) { VIZ.defaults.splice(i, 1); vizRenderDefaults(m); updateCount(); }
        return;
      }
    });
  }

  // 可视化表格交互
  const body = m.querySelector('#g-viz-body');
  body.addEventListener('input', e => {
    const tr = e.target.closest('tr');
    if (!tr) return;
    vizSyncRow(tr);
    updateCount();
  });
  body.addEventListener('change', e => {
    const tr = e.target.closest('tr');
    if (!tr) return;
    vizSyncRow(tr);
    updateCount();
  });
  body.addEventListener('click', e => {
    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    const tr = btn.closest('tr');
    if (!tr) return;
    const idx = +tr.dataset.idx;
    const act = btn.dataset.act;
    if (act === 'del') {
      VIZ.rules.splice(idx, 1);
    } else if (act === 'up' && idx > 0) {
      const t = VIZ.rules[idx - 1]; VIZ.rules[idx - 1] = VIZ.rules[idx]; VIZ.rules[idx] = t;
    } else if (act === 'down' && idx < VIZ.rules.length - 1) {
      const t = VIZ.rules[idx + 1]; VIZ.rules[idx + 1] = VIZ.rules[idx]; VIZ.rules[idx] = t;
    }
    vizRenderTable(m);
    updateCount();
  });

  function updateCount() {
    const c = m.querySelector('#g-viz-count');
    if (c) {
      const on = VIZ.rules.filter(r => r.enabled !== false).length;
      c.textContent = VIZ.rules.length ? ('共 ' + VIZ.rules.length + ' 条规则，启用 ' + on + ' 条') : '';
    }
  }

  m.querySelector('#g-viz-add').onclick = () => { vizAddRule(m); updateCount(); };

  return {
    read: () => runLocked(async () => {
      if (VIZ.mode === 'viz' && !(await vizRender(m))) return null;
      return m.isConnected ? textarea.value : null;
    }),
  };
}

/* ============ actions ============ */
/** 复制组探针安装命令到剪贴板 */
window.copyGroupProbeCmd = async function (groupId) {
  const g = state.groups.find(x => x.id === groupId);
  if (!g) return;
  try {
    const r = await apiPost('/api/groups/' + groupId + '/install-token', {});
    const panelUrl = r.panel_url || location.origin;
    const cmd = `curl -fsSL ${AGENT_RAW_URL} | bash -s -- --panel ${panelUrl} --group-token ${r.token}`;
    const ta = document.getElementById('g-probe-cmd');
    if (ta) ta.value = cmd;
    try { await navigator.clipboard.writeText(cmd); toast('已复制到剪贴板', 'ok'); }
    catch (e) { toast('已生成命令，请手动复制', 'ok'); }
  } catch (e) { toast(e.message || '生成失败', 'err'); }
};

window.openGroup = function (id) {
  const g = state.groups.find(x => x.id === id);
  if (!g) return;
  const ss = state.servers.filter(s => s.group_id === id);
  openModal('分组：' + g.name, `
    <div class="grid2">
      <div class="field"><label>描述</label><div>${esc(g.description || '—')}</div></div>
      <div class="field"><label>服务器数</label><div>${ss.length}</div></div>
    </div>
    <div class="field"><label>组变量 (JSON)</label><pre class="config">${esc(JSON.stringify(g.vars, null, 2))}</pre></div>
    <div class="field"><label>配置模板</label><pre class="config">${esc(g.template || '')}</pre></div>
    <div class="field">
      <label>组探针安装命令（一条命令，组内多台服务器通用）</label>
      <textarea class="mono" id="g-probe-cmd" rows="3" readonly>点击下方按钮生成…</textarea>
      <div class="row" style="margin-top:8px">
        <button class="btn sm" onclick="groupInstallCmd('${g.id}')">生成组探针装机命令</button>
        <button class="btn sm" onclick="copyGroupProbeCmd('${g.id}')">复制</button>
      </div>
      <div class="hint">在组内<b>任意多台服务器</b>上执行同一条命令，Agent 会自动注册建档（以 hostname 命名），
      并自动读取本机现有 haproxy.cfg 回传面板。无需再逐台「添加服务器」。</div>
    </div>
  `, `<button class="btn" data-close>关闭</button><button class="btn primary" onclick="editGroup('${g.id}')">编辑配置模板</button>`);
};

window.editGroup = function (id) {
  const g = id ? state.groups.find(x => x.id === id) : null;
  const m = openModal(g ? '编辑分组' : '新建分组', `
    <div class="field"><label>名称 *</label><input id="g-name" value="${esc(g?.name || '')}" placeholder="例如：生产环境-华东"></div>
    <div class="field"><label>描述</label><input id="g-desc" value="${esc(g?.description || '')}"></div>
    <div class="field"><label>引用独立模板（可选）</label>
      <select id="g-template-id">
        <option value="">不使用（使用下方内嵌模板）</option>
        ${(state.templates || []).map(t => `<option value="${t.id}" ${g?.template_id === t.id ? 'selected' : ''}>${esc(t.name)}</option>`).join('')}
      </select>
      <div class="hint">引用独立模板时，分组优先使用该模板。下方内嵌模板单独保存。</div>
    </div>
    <div class="grid2">
      <div class="field"><label>自动同步</label>
        <select id="g-auto-sync"><option value="0" ${!g?.auto_sync ? 'selected' : ''}>关闭</option><option value="1" ${g?.auto_sync ? 'selected' : ''}>开启</option></select>
      </div>
      <div class="field"><label>自动同步间隔（分钟）</label>
        <input id="g-sync-interval" type="number" min="1" value="${g?.sync_interval || 15}" ${g?.auto_sync ? '' : 'disabled'}>
        <div class="hint">开启后由面板调度器按间隔自动同步本组（各组错峰执行）。</div>
      </div>
    </div>
    <div class="hint">面板自动为 443 入口配置 IPv4 / IPv6 上传和下载统计，已有规则会复用。同步前可预览差异。</div>
    <div class="field"><label>组变量 (JSON)</label><textarea id="g-vars" rows="4" placeholder='{"env":"prod","domain":"example.com"}'>${esc(JSON.stringify(g?.vars || {}, null, 2))}</textarea></div>
    ${configEditorHtml()}
  `, `<button class="btn" data-close>取消</button><button class="btn primary" id="g-save">保存</button>`);

  const editor = mountConfigEditor(m, g ? g.template : DEFAULT_TEMPLATE);

  // 自动同步开关与间隔输入联动
  const autoSel = m.querySelector('#g-auto-sync');
  const intInput = m.querySelector('#g-sync-interval');
  if (autoSel && intInput) {
    const syncFn = () => { intInput.disabled = autoSel.value !== '1'; };
    autoSel.onchange = syncFn; syncFn();
  }

  m.querySelector('#g-save').onclick = async () => {
    const name = m.querySelector('#g-name').value.trim();
    if (!name) return toast('名称不能为空', 'err');
    let vars = {};
    const vt = m.querySelector('#g-vars').value.trim();
    if (vt) { try { vars = JSON.parse(vt); } catch { return toast('组变量 JSON 格式错误', 'err'); } }
    const template = await editor.read();
    if (template === null) return;
    const payload = {
      name,
      description: m.querySelector('#g-desc').value,
      vars,
      template,
      template_id: m.querySelector('#g-template-id') ? (m.querySelector('#g-template-id').value || null) : null,
      auto_sync: m.querySelector('#g-auto-sync') ? m.querySelector('#g-auto-sync').value === '1' : false,
      sync_interval: m.querySelector('#g-sync-interval') ? Number(m.querySelector('#g-sync-interval').value || 15) : 15,
    };
    try {
      if (g) await apiPut('/api/groups/' + g.id, payload); else await apiPost('/api/groups', payload);
      closeModal(); toast(g ? '分组已更新' : '分组已创建', 'ok'); await loadAll(); render();
    } catch (e) { toast(e.message, 'err'); }
  };
};

window.delGroup = async function (id) {
  const g = state.groups.find(x => x.id === id);
  if (!confirm(`删除分组「${g?.name}」？其下 ${g?.server_count || 0} 台服务器也会被删除。`)) return;
  try { await apiDel('/api/groups/' + id); toast('分组已删除', 'ok'); await loadAll(); render(); }
  catch (e) { toast(e.message, 'err'); }
};

window.editServer = function (id) {
  const s = id ? state.servers.find(x => x.id === id) : null;
  const opts = state.groups.map(g => `<option value="${g.id}" ${s?.group_id === g.id ? 'selected' : ''}>${esc(g.name)}</option>`).join('');
  const mode = s ? (s.management_mode === 'ssh' ? 'ssh' : 'probe') : 'probe';
  const m = openModal(s ? '编辑服务器' : '添加服务器', `
    <div class="grid2">
      <div class="field"><label>管理模式 *</label><select id="s-mode">
        <option value="probe" ${mode === 'probe' ? 'selected' : ''}>探针模式（推荐：目标机装 Agent，Agent 主动连面板）</option>
        <option value="ssh" ${mode === 'ssh' ? 'selected' : ''}>SSH 模式（面板主动 SSH 到目标机）</option>
      </select>
        <div class="hint">探针模式下<b>无需在目标机开放 SSH 给面板</b>，由 Agent 主动回连，并自动读取现有 haproxy.cfg。</div>
      </div>
      <div class="field"><label>分组 *</label><select id="s-group">${opts || '<option value="">请先创建分组</option>'}</select></div>
      <div class="field"><label>名称 *</label><input id="s-name" value="${esc(s?.name || '')}" placeholder="lb-hk-01"></div>
    </div>
    <label><input type="checkbox" id="s-sync" ${s?.sync_enabled===false?'':'checked'}> 参与配置同步和分组重载</label>
    <div class="hint">关闭后保留监控，禁止同步和版本回滚。单独重载仍可手动执行。</div>
    <div id="s-ssh-block" class="grid2" ${mode === 'ssh' ? '' : 'style="display:none"'}>
      <div class="field"><label>主机 *</label><input id="s-host" value="${esc(s?.host || '')}" placeholder="10.0.0.11 或 hk1.example.com"></div>
      <div class="field"><label>SSH 端口</label><input id="s-port" type="number" value="${s?.ssh_port || 22}"></div>
      <div class="field"><label>SSH 用户 *</label><input id="s-user" value="${esc(s?.username || '')}" placeholder="root"></div>
      <div class="field"><label>认证方式</label><select id="s-auth">
        <option value="key" ${s?.auth_type !== 'password' ? 'selected' : ''}>SSH 私钥</option>
        <option value="password" ${s?.auth_type === 'password' ? 'selected' : ''}>密码</option>
      </select></div>
      <div class="field"><label>私钥路径（认证方式为密钥时填）</label><input id="s-key" class="mono" value="${esc(s?.key_path || '')}" placeholder="C:/Users/Gao/.ssh/id_ed25519"></div>
      <div class="field"><label>密码（认证方式为密码时填）</label><input id="s-pass" type="password" value=""></div>
    </div>
    <div class="grid2">
      <div class="field"><label>HAProxy 配置路径</label><input id="s-cfg" class="mono" value="${esc(s?.config_path || '/etc/haproxy/haproxy.cfg')}"></div>
      <div class="field"><label>服务名</label><input id="s-svc" value="${esc(s?.service_name || 'haproxy')}"></div>
    </div>

    <div class="panel" id="s-read-panel">
      <h3>读取远端现有配置</h3>
      <div class="hint" style="margin-bottom:10px">
        填写上面的主机 / SSH 用户 / 认证信息后点「读取远端配置」。这是<b>只读</b>操作：只读取远端 haproxy.cfg 并解析，不会写入文件，也不会 reload 服务。
      </div>
      <div class="hint" style="margin-bottom:10px" id="s-probe-tip">
        <b>探针模式说明：</b>添加服务器后<b>不会立即读取</b>配置。需要在目标机安装 Agent，Agent 注册成功后会自动读取该机现有的 haproxy.cfg 并入库。
      </div>
      <div class="row">
        <button class="btn primary" id="s-read">读取远端配置</button>
        <span id="s-read-state" class="hint"></span>
      </div>
      <div id="s-read-box" style="margin-top:12px"></div>
    </div>

    <div class="field"><label>重载命令（留空则用 systemctl reload &lt;服务名&gt;）</label><input id="s-reload" class="mono" value="${esc(s?.reload_cmd || '')}" placeholder="systemctl reload haproxy"></div>
    <div class="field"><label>服务器变量 (JSON，覆盖组变量)</label><textarea id="s-vars" rows="3" placeholder='{"upstream_port":8080}'>${esc(JSON.stringify(s?.vars || {}, null, 2))}</textarea></div>
    <div class="field"><label>追加到配置末尾的片段（可选）</label><textarea id="s-extra" rows="4" placeholder="listen stats&#10;    bind :8404">${esc(s?.extra_config || '')}</textarea></div>
  `, `<button class="btn" data-close>取消</button><button class="btn primary" id="s-save">保存</button>`);

  // ---- 管理模式联动 ----
  function applyMode() {
    const md = m.querySelector('#s-mode').value;
    const sshBlock = m.querySelector('#s-ssh-block');
    const readPanel = m.querySelector('#s-read-panel');
    const probeTip = m.querySelector('#s-probe-tip');
    const isSsh = md === 'ssh';
    if (sshBlock) sshBlock.style.display = isSsh ? '' : 'none';
    if (readPanel) readPanel.style.display = isSsh ? '' : 'none';
    if (probeTip) probeTip.style.display = isSsh ? 'none' : '';
  }
  m.querySelector('#s-mode').onchange = applyMode;
  applyMode();

  // ---- 读取远端配置 ----
  const readState = m.querySelector('#s-read-state');
  const readBox = m.querySelector('#s-read-box');
  let imported = null; // { template, content, suggestions, selected:Set }

  function currentSshPayload() {
    return {
      host: m.querySelector('#s-host').value.trim(),
      ssh_port: Number(m.querySelector('#s-port').value) || 22,
      username: m.querySelector('#s-user').value.trim(),
      auth_type: m.querySelector('#s-auth').value,
      key_path: m.querySelector('#s-key').value.trim(),
      password: m.querySelector('#s-pass').value,
      config_path: m.querySelector('#s-cfg').value.trim(),
      group_id: m.querySelector('#s-group').value,
    };
  }

  function renderSuggestions(r) {
    const groups = r.suggestions || [];
    if (!groups.length) {
      return '<div class="hint">未发现可参数化的字面量（没有 server / bind / crt 行）。可以把配置原样作为模板导入。</div>';
    }
    return groups.map(g => {
      const vals = (g.values || []).join(', ');
      const more = g.count > (g.values || []).length ? ` (+ ${g.count - g.values.length} 项)` : '';
      return `<label class="row" style="gap:8px;margin:4px 0;align-items:flex-start">
        <input type="checkbox" class="sug" value="${g.group}" checked>
        <span><b class="mono">{{${g.name}}}</b> <span class="tag">${g.count} 处</span>
        <div class="hint mono">${esc(vals)}${esc(more)}</div>
        <div class="hint">${esc((g.reasons || []).join('；'))}</div></span>
      </label>`;
    }).join('');
  }

  function recomputeTemplate() {
    if (!imported) return;
    const picked = Array.from(m.querySelectorAll('.sug:checked')).map(x => x.value);
    imported.selected = new Set(picked);
    imported.template = imported.parameterize(imported.content, picked);
    const tv = m.querySelector('#s-import-template');
    if (tv) tv.value = imported.template;
    // 同步服务器变量里的默认值
    const varsBox = m.querySelector('#s-vars');
    if (varsBox && imported.serverVars && Object.keys(imported.serverVars).length) {
      try {
        const cur = varsBox.value.trim() ? JSON.parse(varsBox.value) : {};
        for (const [k, v] of Object.entries(imported.serverVars)) {
          if (cur[k] === undefined) cur[k] = v;
        }
        varsBox.value = JSON.stringify(cur, null, 2);
      } catch (e) { /* 忽略 JSON 错误，交给保存时校验 */ }
    }
  }

  m.querySelector('#s-read').onclick = async () => {
    const payload = currentSshPayload();
    if (!payload.host) return toast('请先填写主机地址', 'err');
    if (!payload.username) return toast('请先填写 SSH 用户', 'err');
    if (payload.auth_type === 'password' && !payload.password) return toast('请填写 SSH 密码', 'err');
    if (payload.auth_type === 'key' && !payload.key_path) return toast('请填写私钥路径', 'err');
    readState.textContent = '正在通过 SSH 读取远端配置…';
    readBox.innerHTML = '';
    m.querySelector('#s-read').disabled = true;
    try {
      const r = await apiPost('/api/servers/inspect', payload);
      readState.textContent = '';
      const g = r.summary || {};
      const groupWarn = r.group && r.group.hasTemplate
        ? `<div class="login-err" style="margin-bottom:10px">分组「${esc(r.group.name)}」已有模板，导入时会覆盖它（保存时会二次确认）。</div>`
        : '';
      readBox.innerHTML = `
        ${groupWarn}
        <div class="row" style="margin-bottom:8px">
          <span class="tag ok">读取成功</span>
          <span class="tag">${g.lines || 0} 行</span>
          <span class="tag">frontend: ${(g.frontends || []).length}</span>
          <span class="tag">backend: ${(g.backends || []).length}</span>
          <span class="tag">listen: ${(g.listens || []).length}</span>
          <span class="tag">bind: ${g.binds || 0}</span>
          <span class="tag">server: ${g.backendServers || 0}</span>
        </div>
        <div class="field"><label>可参数化的字面量（勾选后替换成 {{变量}}）</label>${renderSuggestions(r)}</div>
        <div class="field"><label>远端配置原文（只读预览）</label>
          <textarea id="s-raw" class="mono" rows="12" readonly>${esc(r.content)}</textarea></div>
        <div class="field"><label>参数化后的模板预览（将保存为分组模板）</label>
          <textarea id="s-import-template" class="mono" rows="12"></textarea></div>
        <div class="field"><label>导入方式</label>
          <label class="row" style="gap:8px;margin:4px 0"><input type="radio" name="s-import" value="group" checked>
            <span>导入为该分组的模板（<b>会同步到同组其它服务器</b>）</span></label>
          <label class="row" style="gap:8px;margin:4px 0"><input type="radio" name="s-import" value="none">
            <span>不导入模板（只保存这台服务器，远端配置保持不动）</span></label>
        </div>`;

      imported = {
        content: r.content,
        suggestions: r.suggestions || [],
        serverVars: r.serverVars || {},
        parameterize: window.__hapParameterize,
        template: r.content,
        selected: new Set((r.suggestions || []).map(x => x.group)),
      };
      // 首次生成模板
      const picked = imported.suggestions.map(x => x.group);
      imported.template = window.__hapParameterize(r.content, picked);
      m.querySelector('#s-import-template').value = imported.template;
      // 自动填充服务器变量默认值
      const varsBox = m.querySelector('#s-vars');
      if (varsBox && Object.keys(imported.serverVars).length) {
        try {
          const cur = varsBox.value.trim() ? JSON.parse(varsBox.value) : {};
          for (const [k, v] of Object.entries(imported.serverVars)) if (cur[k] === undefined) cur[k] = v;
          varsBox.value = JSON.stringify(cur, null, 2);
        } catch (e) { /* ignore */ }
      }
      m.querySelectorAll('.sug').forEach(cb => cb.onchange = recomputeTemplate);
      toast('远端配置读取成功', 'ok');
    } catch (e) {
      readState.textContent = '';
      readBox.innerHTML = `<div class="login-err">${esc(e.message || '读取失败')}</div>`;
      toast(e.message || '读取失败', 'err');
    } finally {
      m.querySelector('#s-read').disabled = false;
    }
  };

  m.querySelector('#s-save').onclick = async () => {
    const name = m.querySelector('#s-name').value.trim();
    const host = m.querySelector('#s-host').value.trim();
    const username = m.querySelector('#s-user').value.trim();
    const group_id = m.querySelector('#s-group').value;
    const mode = m.querySelector('#s-mode').value;
    if (!name || !group_id) return toast('分组 / 名称 为必填', 'err');
    if (mode === 'ssh' && (!host || !username)) return toast('SSH 模式下主机 / SSH 用户 为必填', 'err');
    let vars = {};
    const vt = m.querySelector('#s-vars').value.trim();
    if (vt) { try { vars = JSON.parse(vt); } catch { return toast('服务器变量 JSON 格式错误', 'err'); } }
    const payload = {
      group_id, name, host, username,
      management_mode: mode,
      sync_enabled: m.querySelector('#s-sync').checked,
      ssh_port: Number(m.querySelector('#s-port').value) || 22,
      auth_type: m.querySelector('#s-auth').value,
      key_path: m.querySelector('#s-key').value.trim(),
      password: m.querySelector('#s-pass').value || undefined,
      config_path: m.querySelector('#s-cfg').value.trim(),
      service_name: m.querySelector('#s-svc').value.trim(),
      reload_cmd: m.querySelector('#s-reload').value.trim(),
      vars,
      extra_config: m.querySelector('#s-extra').value,
    };
    const importMode = m.querySelector('input[name="s-import"]:checked');
    if (importMode && importMode.value === 'group' && imported) {
      payload.import_config = true;
      payload.template = m.querySelector('#s-import-template').value;
    }
    try {
      let res;
      try {
        res = s ? await apiPut('/api/servers/' + s.id, payload) : await apiPost('/api/servers', payload);
      } catch (e) {
        // 分组已有模板 -> 需要用户确认覆盖
        if (e.status === 409 && e.code === 'group_template_exists') {
          if (!confirm(`分组「${e.group_name || ''}」已有模板，确定用刚读取的远端配置覆盖它吗？
（覆盖后同组其它服务器同步时会使用新模板）`)) return;
          payload.overwrite_group_template = true;
          res = s ? await apiPut('/api/servers/' + s.id, payload) : await apiPost('/api/servers', payload);
        } else throw e;
      }
      const wasNew = !s;
      closeModal();
      toast(res && res.import ? ('已保存，并导入分组模板到「' + res.import.group_name + '」') : (s ? '服务器已更新' : '服务器已添加'), 'ok');
      await loadAll(); render();
      if (res && res.install && res.install.token) showInstallModal(res, wasNew);
    } catch (e) { toast(e.message, 'err'); }
  };
};

/**
 * 生成 Agent 安装命令弹窗
 * @param {object} server 服务端返回的 server 对象（含 install.token）
 * @param {boolean} isNew 是否为新建
 */
function showInstallModal(server, isNew) {
  const token = server.install && server.install.token;
  const panelUrl = (server.install && server.install.panel_url) || location.origin;
  const cmd = `curl -fsSL ${AGENT_RAW_URL} | bash -s -- --panel ${panelUrl} --token ${token}`;
  openModal('在目标服务器安装 Agent（探针）', `
    <div class="hint" style="margin-bottom:12px">
      ${isNew
        ? '服务器已添加。请在目标服务器上执行下面的命令安装 Agent。<b>Agent 注册成功后会自动读取该机现有的 haproxy.cfg 并入库</b>。'
        : '已生成一次性安装 Token。请在目标服务器上执行下面的命令安装 Agent。'}
    </div>
    <div class="field"><label>面板地址</label><input class="mono" readonly value="${esc(panelUrl)}"></div>
    <div class="field"><label>安装命令</label>
      <textarea class="mono" rows="4" readonly>${esc(cmd)}</textarea>
      <div class="hint">Token 有效期 ${server.install.ttl_minutes || 30} 分钟，<b>只能使用一次</b>。过期后请重新生成。</div>
    </div>
    <div class="field"><label>手动启动方式（不走 systemd 时）</label>
      <textarea class="mono" rows="3" readonly>node haproxy-agent.js --panel ${esc(panelUrl)} --token ${esc(token)}</textarea>
    </div>
  `, `<button class="btn" data-close>关闭</button>`);
}


/**
 * 分组级批量装机：生成一条命令，在该分组的任意多台服务器上执行即可自动建档。
 */
window.groupInstallCmd = async function (groupId) {
  const g = state.groups.find(x => x.id === groupId);
  if (!g) return;
  try {
    const r = await apiPost('/api/groups/' + groupId + '/install-token', {});
    const panelUrl = r.panel_url || location.origin;
    const cmd = `curl -fsSL ${AGENT_RAW_URL} | bash -s -- --panel ${panelUrl} --group-token ${r.token}`;
    openModal('批量装机：' + g.name, `
      <div class="hint" style="margin-bottom:12px">
        在<b>该分组下任意多台服务器</b>上执行<b>同一条命令</b>即可。Agent 会自动向面板注册，
        并以机器自身的 <span class="mono">hostname</span> 命名建档，无需再逐台「添加服务器」。
        每台机器会自动读取本机现有 <span class="mono">haproxy.cfg</span> 并回传面板。
      </div>
      <div class="field"><label>面板地址</label><input class="mono" readonly value="${esc(panelUrl)}"></div>
      <div class="field"><label>批量安装命令（一条命令，多台机器通用）</label>
        <textarea class="mono" rows="5" readonly>${esc(cmd)}</textarea>
        <div class="hint">组安装 Token 有效期 ${r.ttl_minutes || 10080} 分钟（${r.max_uses ? '最多可用 ' + r.max_uses + ' 台' : '使用次数不限'}），
        <b>同组多台机器可重复使用</b>。用完可在分组页重新生成。</div>
      </div>
      <div class="field"><label>手动启动方式（不走 systemd 时）</label>
        <textarea class="mono" rows="3" readonly>node haproxy-agent.js --panel ${esc(panelUrl)} --group-token ${esc(r.token)}</textarea>
      </div>
    `, `<button class="btn" data-close>关闭</button>`);
  } catch (e) { toast(e.message || '生成组安装命令失败', 'err'); }
};

window.showInstall = async function (id) {
  try {
    const r = await apiPost('/api/servers/' + id + '/install-token', {});
    const s = state.servers.find(x => x.id === id) || { id, name: r.server_name || id };
    showInstallModal({ id, install: { token: r.token, ttl_minutes: r.ttl_minutes, panel_url: r.panel_url || location.origin } }, false);
  } catch (e) { toast(e.message || '生成安装 Token 失败', 'err'); }
};

window.delServer = async function (id) {
  const s = state.servers.find(x => x.id === id);
  if (!confirm(`删除服务器「${s?.name}」？`)) return;
  try { await apiDel('/api/servers/' + id); toast('已删除', 'ok'); await loadAll(); render(); }
  catch (e) { toast(e.message, 'err'); }
};

window.upgradeAgent = async function (id) {
  const s = state.servers.find(x => x.id === id);
  const name = s ? s.name : id;
  if (!confirm('确认升级 ' + name + ' 的 agent 到最新版？\n\nagent 升级后会自动重启（约 10 秒内恢复）。')) return;
  try {
    const r = await apiPost('/api/servers/' + id + '/upgrade-agent', {});
    if (r && r.ok) toast(r.message || 'agent 升级任务已下发');
    else toast('升级未完成：' + ((r && r.message) || '未知错误'));
  } catch (e) {
    toast('升级失败：' + e.message);
  }
  loadAll();
};

window.haproxyMenu = function (id) {
  const s = state.servers.find(x => x.id === id);
  if (!s) return;
  const installed = !!Number(s.haproxy_installed);
  const ver = s.haproxy_version ? s.haproxy_version : (s.agent_info && s.agent_info.haproxy_version) || '';
  const online = !!s.online;
  const rows = `
    <div class="field">
      <label>当前状态</label>
      <div>${installed ? '<span class="tag ok">已安装</span>' : '<span class="tag err">未安装</span>'}
      ${ver ? '<span class="mono hint" style="margin-left:8px">' + esc(ver) + '</span>' : ''}</div>
    </div>
    <div class="field">
      <label>操作</label>
      <div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn primary" onclick="haproxyAction('${id}','install')">安装 haproxy</button>
        <button class="btn danger" onclick="haproxyAction('${id}','uninstall')">卸载 haproxy</button>
      </div>
      <div class="hint">安装：装发行版最新版 haproxy（不改动配置文件）。<br>
      卸载：先停止并禁用服务，备份 /etc/haproxy 到 /opt/haproxy-panel/backup/ 后卸载软件包，保留配置文件。</div>
      ${online ? '' : '<div class="hint" style="color:var(--err)">探针离线，执行会失败。</div>'}
    </div>`;
  openModal('HAProxy 管理：' + (s.name || ''), rows, '<button class="btn" data-close>关闭</button>');
};

window.haproxyAction = async function (id, action) {
  const s = state.servers.find(x => x.id === id);
  const name = s ? s.name : id;
  if (action === 'uninstall') {
    if (!confirm('确认在 ' + name + ' 上【卸载 haproxy】？\n\n会停止并禁用 haproxy 服务，卸载软件包。\n配置文件会先备份到 /opt/haproxy-panel/backup/ 后保留。\n该机的 443 转发将立即中断。')) return;
  } else {
    if (!confirm('确认在 ' + name + ' 上【安装 haproxy】？（已是最新版本则不会重复安装）')) return;
  }
  closeModal && closeModal();
  toast((action === 'install' ? '正在安装 haproxy' : '正在卸载 haproxy') + ' …');
  try {
    const r = await apiPost('/api/servers/' + id + '/haproxy', { action });
    if (r && r.ok) {
      toast((action === 'install' ? '安装完成：' : '卸载完成：') + (r.message || '成功'), 'ok');
      if (r.backup_dir) toast('配置备份：' + r.backup_dir);
    } else {
      toast((action === 'install' ? '安装失败：' : '卸载失败：') + ((r && r.message) || '未知错误'), 'err');
    }
  } catch (e) {
    toast('操作失败：' + e.message, 'err');
  }
  await loadAll(); render();
};

window.startHaproxy = async function (id) {
  const s = state.servers.find(x => x.id === id);
  if (!s) return;
  if (!confirm('确认在 ' + s.name + ' 上启动 HAProxy？会先校验配置，然后启动服务并设为开机自启。')) return;
  toast('正在校验并启动 ' + s.name + ' …');
  try {
    const r = await apiPost('/api/servers/' + id + '/haproxy', {action:'start'});
    if (r?.ok) toast(r.message || 'HAProxy 已启动', 'ok');
    else toast('启动失败：' + (r?.message || '未知错误'), 'err');
  } catch(e) { toast('启动失败：' + e.message, 'err'); }
  await loadAll(); render();
};

window.reloadServer = async function (id) {
  const s = state.servers.find(x => x.id === id);
  const name = s ? s.name : id;
  toast('正在平滑重载 ' + name + ' …');
  try {
    const r = await apiPost('/api/servers/' + id + '/reload', { graceful: true });
    if (r && r.ok) toast((r.message || '平滑重载完成') + (r.service_state ? '（' + r.service_state + '）' : ''), 'ok');
    else toast('重载失败：' + ((r && r.message) || '未知错误'), 'err');
  } catch (e) {
    toast('重载失败：' + e.message, 'err');
  }
  loadAll();
};

window.reloadGroup = async function (id) {
  const g = state.groups.find(x => x.id === id);
  const n = g ? state.servers.filter(s => s.group_id === id && s.enabled && s.sync_enabled).length : 0;
  if (!n) return toast('该组没有启用的服务器', 'err');
  if (!confirm('确认对本组 ' + n + ' 台服务器执行平滑重载？\n\n平滑重载不会断开现有连接。')) return;
  toast('正在重载本组 ' + n + ' 台 …');
  try {
    const r = await apiPost('/api/groups/' + id + '/reload', { graceful: true });
    const okc = (r.results || []).filter(x => x.ok).length;
    openModal('本组平滑重载结果', `<table><thead><tr><th>服务器</th><th>结果</th><th>详情</th></tr></thead><tbody>
      ${(r.results || []).map(x => `<tr><td>${esc(x.server)}</td><td>${x.ok ? '<span class="tag ok">成功</span>' : '<span class="tag err">失败</span>'}</td><td style="color:var(--fg2)">${esc(x.message || '')}</td></tr>`).join('')}
      </tbody></table>`, `<button class="btn" data-close>关闭</button>`);
    toast(`重载完成：成功 ${okc}/${r.total}`, okc === r.total ? 'ok' : 'warn');
    await loadAll(); render();
  } catch (e) { toast(e.message, 'err'); }
};

window.testServer = async function (id) {
  const srv = state.servers.find(s => s.id === id) || {};
  toast('正在测试连接…');
  try {
    const r = await apiPost('/api/servers/' + id + '/test', {});
    const isProbe = r.mode === 'probe' || srv.management_mode === 'probe';
    const st = r.stats || null;
    const beRows = st && st.backends && st.backends.length ? st.backends.map(b => `
        <tr><td class="mono">${esc(b.name)}</td>
        <td>${esc((b.servers || []).map(x => x.name + ' [' + (x.status || '?') + ']').join(', ') || '—')}</td>
        <td class="mono">${b.bin || 0} / ${b.bout || 0}</td></tr>`).join('') : '';
    openModal('连接测试：' + (srv.name || ''), `
      <div class="grid2">
        <div class="field"><label>结果</label><div>${r.ok ? '<span class="tag ok">连通</span>' : (r.timed_out ? '<span class="tag warn">超时</span>' : '<span class="tag err">失败</span>')}</div></div>
        <div class="field"><label>耗时</label><div>${r.ms} ms</div></div>
        <div class="field"><label>主机名</label><div class="mono">${esc(r.hostname || '—')}</div></div>
        <div class="field"><label>HAProxy 版本</label><div class="mono">${esc(r.version || '—')}</div></div>
        <div class="field"><label>通道</label><div>${isProbe ? '<span class="tag">探针</span>' : '<span class="tag">SSH</span>'}</div></div>
        <div class="field"><label>配置语法</label><div>${r.syntax_ok === undefined ? '—' : (r.syntax_ok ? '<span class="tag ok">通过</span>' : '<span class="tag err">失败</span>')}</div></div>
      </div>
      ${st ? `<div class="field"><label>流量与后端健康</label>
        <div class="grid2">
          <div>入口 443：<span class="mono">${st.in_bytes || 0}</span> in / <span class="mono">${st.out_bytes || 0}</span> out</div>
          <div>转发后端：<span class="mono">${st.backend_in_bytes || 0}</span> in / <span class="mono">${st.backend_out_bytes || 0}</span> out</div>
          <div>会话：<span class="mono">${st.sessions || 0}</span>（当前 <span class="mono">${st.current_sessions || 0}</span>）</div>
          <div>后端：UP <span class="mono">${st.srv_up || 0}</span> / DOWN <span class="mono">${st.srv_down || 0}</span> / 共 <span class="mono">${st.srv_total || 0}</span></div>
        </div></div>` : ''}
      ${beRows ? `<div class="field"><label>后端明细</label><table><thead><tr><th>后端</th><th>服务器状态</th><th>in / out</th></tr></thead><tbody>${beRows}</tbody></table></div>` : ''}
      <pre class="config">${esc(r.output || '')}</pre>`,
      `<button class="btn" data-close>关闭</button>`);
  } catch (e) { toast(e.message, 'err'); }
};

window.previewServer = async function (id) {
  try {
    const r = await apiGet('/api/servers/' + id + '/preview');
    openModal('配置预览：' + r.server.name, `
      <div class="field"><label>目标路径：${esc(r.server.config_path)}</label></div>
      <pre class="config">${esc(r.content)}</pre>`,
      `<button class="btn" data-close>关闭</button>`);
  } catch (e) { toast(e.message, 'err'); }
};

window.diffServer = async function (id) {
  toast('正在拉取远端配置…');
  try {
    const r = await apiGet('/api/servers/' + id + '/diff');
    const add = r.diff.added.map(l => `<div class="diff-add">+ ${esc(l)}</div>`).join('') || '<div class="hint">无新增行</div>';
    const del = r.diff.removed.map(l => `<div class="diff-del">- ${esc(l)}</div>`).join('') || '<div class="hint">无删除行</div>';
    openModal('配置差异', `
      <div class="row" style="margin-bottom:12px">
        <span class="tag ${r.identical ? 'ok' : 'warn'}">${r.identical ? '与远端一致' : '存在差异'}</span>
        <span class="tag ${r.syntaxOk ? 'ok' : 'err'}">语法检查：${r.syntaxOk ? '通过' : '失败'}</span>
      </div>
      <div class="field"><label>新增</label>${add}</div>
      <div class="field"><label>删除</label>${del}</div>
      ${r.syntaxOutput ? `<div class="field"><label>远端语法检查输出</label><pre class="config">${esc(r.syntaxOutput)}</pre></div>` : ''}
    `, `<button class="btn" data-close>关闭</button><button class="btn primary" ${state.servers.find(x=>x.id===id)?.sync_enabled===false?'disabled':''} onclick="syncServer('${id}')">立即同步</button>`);
  } catch (e) { toast(e.message, 'err'); }
};

window.syncServer = async function (id) {
  try {
    const r = await apiPost('/api/servers/' + id + '/sync', {});
    if (r.skipped) toast(r.message || '配置没有变化，已跳过写入和重载');
    else if (r.ok) toast('同步成功：' + (r.reloadMsg || ''), 'ok');
    else toast('同步失败：' + (r.error || ''), 'err');
    await loadAll(); render();
  } catch (e) { toast(e.message, 'err'); }
};

window.syncGroup = async function (id) {
  toast('正在批量同步…');
  try {
    const r = await apiPost('/api/groups/' + id + '/sync', {});
    const ok = r.results.filter(x => x.ok).length;
    openModal('批量同步结果', `<table><thead><tr><th>服务器</th><th>结果</th><th>详情</th></tr></thead><tbody>
      ${r.results.map(x => `<tr><td>${esc(x.server)}</td><td>${x.ok ? '<span class="tag ok">成功</span>' : '<span class="tag err">失败</span>'}</td>
      <td style="color:var(--fg2)">${esc(x.error || x.reloadMsg || (x.skipped ? '无变化，跳过' : ''))}</td></tr>`).join('')}
      </tbody></table>`, `<button class="btn" data-close>关闭</button>`);
    toast(`同步完成：成功 ${ok}/${r.total}`, ok === r.total ? 'ok' : 'warn');
    await loadAll(); render();
  } catch (e) { toast(e.message, 'err'); }
};

window.clearLogs = async function () {
  if (!confirm('确定清空所有同步日志？')) return;
  try { await apiDel('/api/logs'); toast('日志已清空', 'ok'); await loadAll(); render(); }
  catch (e) { toast(e.message, 'err'); }
};


/* ============ 名称自定义 & 流量详情 ============ */
window.renameServer = async function (id) {
  const s = state.servers.find(x => x.id === id);
  if (!s) return;
  const m = openModal('重命名服务器', `
    <div class="field"><label>名称</label><input id="rn-name" value="${esc(s.name || '')}" placeholder="例如：香港Glow-Lv1-1"></div>
    <div class="hint">同一分组内名称不能重复。</div>
  `, `<button class="btn" data-close>取消</button><button class="btn primary" id="rn-save">保存</button>`);
  const input = m.querySelector('#rn-name');
  input.focus();
  input.select();
  const save = async () => {
    const name = input.value.trim();
    if (!name) { toast('名称不能为空', 'err'); return; }
    if (name === s.name) { closeModal(); return; }
    try {
      await apiPut('/api/servers/' + id, { name });
      toast('名称已更新', 'ok');
      closeModal();
      await loadAll(); render();
    } catch (e) {
      toast(e.message || ('保存失败：' + e.status), 'err');
    }
  };
  m.querySelector('#rn-save').onclick = save;
  input.onkeydown = e => { if (e.key === 'Enter') save(); };
};


function uncheckedCount(stats) {
  return (stats?.backends || []).reduce((n,b) => n + (b.servers || [])
    .filter(s=>/no\s*check/i.test(s.status) && !s.abnormal).length, 0);
}

function checkedTag(up, total, unchecked) {
  if (!unchecked) return `<span class="tag ok">正常 ${up}/${total}</span>`;
  const label = unchecked === total ? '未启用检查' : `已通过 ${up-unchecked} · 未检查 ${unchecked}`;
  return `<span class="tag" title="未启用健康检查的后端仍可转发，无法确认其健康状态">${label}</span>`;
}

function qualityRows(cur, domains = []) {
  const routes = new Map(domains.map(d => [d.backend, d]));
  const ms = n => Number.isFinite(n) ? fmtCount(n) + ' ms' : '—';
  const count = n => Number.isFinite(n) ? fmtCount(n) : '—';
  const recent = n => n > 0 ? `<b class="q-warn">${count(n)}</b>` : count(n);
  const item = (label,value) => `<div><dt>${label}</dt><dd>${esc(value)}</dd></div>`;
  const scope = new Set(cur.backend_names || []);
  return (cur.backends || []).filter(b=>scope.has(b.name)).map(b => {
    const route = routes.get(b.name);
    const origins = new Map(route?.origins);
    const sni = route?.sni.join('、') || '';
    const match = [sni && 'SNI ' + sni, route?.fallback && '默认回源'].filter(Boolean).join(' · ');
    const rows = (b.servers || []).map(sv => {
      const origin = origins.get(sv.name);
      const q = sv.quality || {};
      // stot/connect 包含失败的尝试。仅凭计数非零，无法区分未计时和亚毫秒建连。
      const timed = q.ctime > 0 || q.ctime_max > 0 || sv.bout > 0;
      const st = sv.status || '';
      const hard = b.backend_abnormal || /DOWN|NOLB|MAINT/.test(st);
      const noCheck = !hard && /no\s*check/i.test(st);
      const cls = hard || sv.abnormal ? 'err' : sv.warning ? 'warn' : /^UP/.test(st) ? 'ok' : '';
      const label = b.backend_abnormal ? '后端停用' : noCheck ? '未启用检查' : sv.warning ? '检查告警' : st || '未知';
      const addr = sv.addr || (sv.srv_port ? ':' + sv.srv_port : '—');
      const key = esc(JSON.stringify([b.name,sv.name,addr]));
      const duration = Number.isFinite(q.window_seconds) ? q.window_seconds : null;
      const range = duration == null ? (sv.quality ? '等待采样' : '—') :
        duration < 60 ? duration + ' 秒' : Math.floor(duration/60) + ' 分' + (duration%60 ? ' ' + duration%60 + ' 秒' : '钟');
      const details = [
        item('后端名称', b.name), item('服务器名称',sv.name), item('转发地址',addr),
        item('入口 SNI',sni || (route?.fallback ? '默认回源' : '—')), item('回源域名',origin || '—'),
        item('最大建连耗时',ms(timed ? q.ctime_max : null)), item('平均排队耗时',ms(q.qtime)),
        item('最近检查结果',noCheck ? '未启用检查' : [sv.check_status,sv.last_chk].filter(Boolean).join(' · ') || '—'),
        item('检查失败次数',count(q.chkfail)), item('转为离线次数',count(q.chkdown)),
        item('累计离线时长',q.downtime == null ? '—' : count(q.downtime) + ' 秒'),
        item('连接错误次数',count(sv.quality ? q.econ : sv.econ)), item('连接重试次数',count(q.wretr)),
        item('响应错误次数',count(sv.eresp)), item('请求错误次数',count(sv.ereq)),
        item('拒绝请求次数',count(sv.dreq)), item('拒绝连接次数',count(sv.dcon)),
        item('累计会话',count(sv.stot)), item('累计收发',fmtBytes(sv.bin + sv.bout)),
        item('HAProxy 状态', [st,...(sv.reasons || [])].join(' · ') || '—')
      ].join('');
      return `<tr class="q-server">
        <td><button class="q-toggle" type="button" aria-expanded="false" data-key="${key}" title="${esc([sv.name,origin,addr].filter(Boolean).join(' · '))}">
          <span>${esc(sv.name)}</span>
          ${origin ? `<small class="q-origin">回源 ${esc(origin)}</small>` : ''}
          <small>${esc(addr)}</small></button></td>
        <td><span class="tag ${cls}">${esc(label)}</span></td>
        <td>${ms(timed ? q.ctime : null)}</td><td>${noCheck?'—':ms(q.check_duration)}</td>
        <td>${count(sv.scur)}</td><td>${recent(q.recent_errors)}</td>
        <td>${recent(q.recent_retries)}</td><td>${range}</td></tr>
        <tr class="q-detail" hidden><td colspan="8"><div>
          <strong>运行累计与最近检查</strong> · 重载或重置计数后重新统计
          <dl>${details}</dl></div></td></tr>`;
    }).join('');
    return `<tr class="q-group"><td colspan="8"><div><strong>${esc(b.name)}</strong>
      ${match ? `<span class="q-sni">${esc(match)}</span>` : ''}
      <span>累计收发 ${fmtBytes(b.bin+b.bout)}　累计会话 ${count(b.stot)}</span>
      ${b.backend_abnormal?'<span class="tag err">后端停用</span>':''}</div></td></tr>${rows}`;
  }).join('');
}

function setQualityDomains(modal, data) {
  modal.domains = data.domains || [];
  modal.domainsAt = data.domains_at || null;
  modal.domainsScope = JSON.stringify(data.current?.backend_names);
}

function refreshQuality(modal, s) {
  const fresh = freshSample(s);
  const cur = fresh ? s.stats : null;
  // 实时推送只更新运行指标。配置或后端列表变化时，单独刷新弹窗的域名映射。
  const changed = modal.domainsAt !== (s.last_config_at || null) ||
    modal.domainsScope !== JSON.stringify(cur?.backend_names);
  if (cur && changed && !modal.loadingDomains) {
    modal.loadingDomains = true;
    apiGet('/api/servers/' + s.id + '/stats?limit=1').then(data => {
      if (!modal.isConnected) return;
      setQualityDomains(modal, data);
      delete modal.dataset.stamp;
      const latest = state.servers.find(x => x.id === s.id);
      if (latest) refreshQuality(modal, latest);
    }).catch(() => {}).finally(() => { modal.loadingDomains = false; });
  }
  const stamp = JSON.stringify([s.stats_at, fresh, changed]);
  if (modal.dataset.stamp === stamp) return;
  modal.dataset.stamp = stamp;
  const pane = modal.querySelector('[data-pane="quality"]');
  const scroller = pane.querySelector('.flow-scroll');
  const expanded = new Set([...pane.querySelectorAll('[aria-expanded="true"]')].map(b=>b.dataset.key));
  const focusKey = pane.contains(document.activeElement) && document.activeElement.dataset.key;
  const {scrollTop,scrollLeft} = scroller;
  const rows = cur ? qualityRows(cur, changed ? [] : modal.domains) : '';
  pane.querySelector('.q-note').textContent = !cur ? '暂无有效实时采样，已隐藏旧健康状态' :
    !rows ? '暂无可归属到 443 入口的 SNI 后端' :
    !cur.backends.some(b=>b.servers?.some(sv=>sv.quality)) ? '当前 Agent 未上报连接质量，请升级至 1.20.0 或以上。' :
    '平均建连取自实际业务，检查耗时取自最近一次健康检查。错误和重试按最近 5 分钟内的有效采样计算。';
  scroller.hidden = !rows;
  scroller.querySelector('tbody').innerHTML = rows;
  for (const btn of pane.querySelectorAll('.q-toggle')) {
    if (expanded.has(btn.dataset.key)) {
      btn.setAttribute('aria-expanded','true');
      btn.closest('tr').nextElementSibling.hidden = false;
    }
    if (btn.dataset.key === focusKey) btn.focus({preventScroll:true});
  }
  scroller.scrollTop = scrollTop;
  scroller.scrollLeft = scrollLeft;
  pane.querySelector('.q-sample').textContent = '最近采样 ' + fmtTime(s.stats_at) +
    (cur ? '　入口当前连接 ' + fmtCount(cur.current_sessions) + '　累计会话 ' + fmtCount(cur.sessions) : '');
}

window.showTraffic = async function (id, initial = 'today') {
  const s = state.servers.find(x => x.id === id);
  if (!s) return;
  const loading = openModal('流量统计 · ' + s.name, '<div class="loading">加载中…</div>');
  let d;
  try { d = await apiGet('/api/servers/' + id + '/stats?limit=60'); }
  catch (e) {
    if (loading.isConnected) openModal('流量统计', '<div class="hint">加载失败：' + esc(e.message) + '</div>');
    return;
  }
  if (!loading.isConnected) return;
  const flow = d.flow_today || {};
  const modal = openModal('流量统计 · ' + (d.server_name || s.name), `
    <div class="traffic-tabs">
      <button type="button" class="tab" data-tab="today">今日流量</button>
      <button type="button" class="tab" data-tab="quality">后端连接质量</button>
      <button type="button" class="tab" data-tab="daily">每日流量</button>
    </div>
    <section data-pane="today" hidden>
      ${flowCards(flow)}
      <p class="hint">香港时间 · 上传从用户流向后端，下载从后端返回用户。入口与后端分别计量，两段无需相加。</p>
      ${backendTable(flow.backends,'今日各后端总流量')}
    </section>
    <section data-pane="quality" hidden>
      <div class="q-sample"></div><p class="q-note"></p>
      <div class="flow-scroll" tabindex="0" aria-label="后端连接质量"><table class="q-table">
        <thead><tr><th scope="col">后端服务器 · 回源域名 / IP</th><th scope="col">健康状态</th>
        <th scope="col" title="HAProxy 最近最多 1024 次业务样本的平均建连时间">平均建连</th>
        <th scope="col">检查耗时</th><th scope="col">当前会话</th>
        <th scope="col">近期连接错误</th><th scope="col">近期重试</th><th scope="col">统计时长</th>
        </tr></thead><tbody></tbody>
      </table></div>
      <div class="q-help">点击服务器名展开累计指标。— 表示缺少可用样本。未见回传且建连读数全为零时也显示 —。0 ms 为毫秒精度读数。重试次数不能换算为丢包率。</div>
    </section>
    <section data-pane="daily" hidden>${flowDays(d.flow)}</section>
  `, '<button class="btn" data-close>关闭</button>');
  modal.classList.add('traffic-modal');
  modal.dataset.server = id;
  const select = tab => {
    for (const btn of modal.querySelectorAll('[data-tab]')) {
      btn.classList.toggle('active',btn.dataset.tab === tab);
      btn.setAttribute('aria-pressed',String(btn.dataset.tab === tab));
    }
    for (const p of modal.querySelectorAll('[data-pane]')) p.hidden = p.dataset.pane !== tab;
    modal.querySelector('.modal-body').scrollTop = 0;
  };
  modal.addEventListener('click', e=>{
    const tab = e.target.closest('[data-tab]');
    if (tab) select(tab.dataset.tab);
    const btn = e.target.closest('.q-toggle');
    if (!btn) return;
    const detail = btn.closest('tr').nextElementSibling;
    detail.hidden = !detail.hidden;
    btn.setAttribute('aria-expanded',String(!detail.hidden));
  });
  select(initial);
  setQualityDomains(modal, d);
  refreshQuality(modal, {...s,last_config_at:d.domains_at,stats_at:d.current_at,stats:d.current,health:null});
};


/* ============ topbar user ============ */
function updateTopbar() {
  const el = document.getElementById('whoami');
  if (el && state.user) el.textContent = state.user.username;
  const admin = state.user && state.user.role === 'admin';
  const mgr = document.querySelector('#userdrop .item[onclick="openUsers()"]');
  if (mgr) mgr.style.display = admin ? '' : 'none';
}
document.addEventListener('DOMContentLoaded', () => {
  const btn = document.getElementById('btn-user');
  const drop = document.getElementById('userdrop');
  if (btn && drop) {
    btn.onclick = e => { e.stopPropagation(); drop.classList.toggle('open'); };
    document.addEventListener('click', () => drop.classList.remove('open'));
  }
});

/* ============ boot ============ */
const DEFAULT_TEMPLATE = `global
    daemon
    maxconn 20000
    stats socket /var/run/haproxy.sock mode 660 level admin

defaults
    mode http
    log global
    option httplog
    timeout connect 5s
    timeout client 30s
    timeout server 30s
    timeout http-request 10s

{{#each upstreams}}
frontend {{ this.name }}
    bind *:{{ this.port }}
    default_backend {{ this.name }}_be

backend {{ this.name }}_be
    balance roundrobin
    option httpchk GET /healthz
{{#each this.servers}}
    server {{ this.name }} {{ this.addr }}:{{ this.port }} check inter 3s fall 3 rise 2
{{/each}}
{{/each}}
`;

document.querySelectorAll('.tab').forEach(t => {
  t.onclick = async () => {
    document.querySelectorAll('.tab').forEach(x => x.classList.remove('active'));
    t.classList.add('active');
    state.view = t.dataset.view;
    localStorage.setItem('hp.view', t.dataset.view);
    // 首次进入某些页时按需拉取附加数据
    if (state.view === 'traffic') { await loadDailyStatsQuiet(state.trafficDays); }
    if (state.view === 'templates' && !(state.templates || []).length) { await refreshTemplates().catch(() => {}); }
    if (state.view === 'alerts' && !(state.alerts || []).length) { await refreshAlerts().catch(() => {}); }
    if (state.view === 'audit' && !(state.audit || []).length) { await refreshAudit().catch(() => {}); }
    render();
  };
});

$('#btn-sync-all').onclick = async () => {
  if (!confirm('同步所有已启用且参与同步的服务器？仅在配置变化时写入并平滑重载。')) return;
  toast('正在全量同步…');
  try {
    const r = await apiPost('/api/sync-all', {});
    const ok = r.results.filter(x => x.ok).length;
    toast(`全量同步完成：成功 ${ok}/${r.total}`, ok === r.total ? 'ok' : 'warn');
    await loadAll(); render();
  } catch (e) { toast(e.message, 'err'); }
};

$('#btn-sync-all-dry').onclick = async () => {
  toast('正在计算全部差异…');
  try {
    const r = await apiPost('/api/sync-all', { dryRun: true });
    const rows = r.results.map(x => {
      const name=esc(x.server || '');
      if (x.ok!==true || !Array.isArray(x.diff?.added) || !Array.isArray(x.diff?.removed)) {
        return `<tr><td>${name}</td><td>—</td><td>—</td><td><span class="tag err">读取失败</span> ${esc(x.error || '未返回差异')}</td></tr>`;
      }
      const add=x.diff.lines_added ?? x.diff.added.length, del=x.diff.lines_removed ?? x.diff.removed.length;
      const changed=x.identical===false || add || del;
      return `<tr><td>${name}</td><td>${add}</td><td>${del}</td><td>${changed ? '<span class="tag warn">有差异</span>' : '<span class="tag ok">一致</span>'}</td></tr>`;
    });
    openModal('全量差异预览（未写入）', `<table><thead><tr><th>服务器</th><th>新增行</th><th>删除行</th><th>状态</th></tr></thead><tbody>${rows.join('')}</tbody></table>`, `<button class="btn" data-close>关闭</button>`);
    await loadAll(); render();
  } catch (e) { toast(e.message, 'err'); }
};

/* ============ login ============ */
function showLogin(msg) {
  document.body.classList.add('logged-out');
  $('#topbar').style.display = 'none';
  $('#view-root').innerHTML = `
  <div class="login-wrap">
    <form class="login-box" id="login-form">
      <div class="login-logo">⬢</div>
      <h2>HAProxy 管理面板</h2>
      <p class="login-sub">请登录以管理各服务器的 HAProxy 配置</p>
      ${msg ? `<div class="login-err">${esc(msg)}</div>` : ''}
      <label>用户名</label>
      <input id="login-user" autocomplete="username" autofocus placeholder="admin">
      <label>密码</label>
      <input id="login-pass" type="password" autocomplete="current-password" placeholder="••••••••">
      <button class="btn primary" type="submit" style="width:100%;margin-top:14px;padding:9px">登 录</button>
    </form>
  </div>`;
  const form = $('#login-form');
  form.onsubmit = async e => {
    e.preventDefault();
    const btn = form.querySelector('button');
    btn.disabled = true;
    try {
      await apiPost('/api/auth/login', {
        username: $('#login-user').value.trim(),
        password: $('#login-pass').value,
      });
      location.reload();
    } catch (err) {
      btn.disabled = false;
      showLogin(err.message);
    }
  };
}

async function logout() {
  try { await apiPost('/api/auth/logout', {}); } catch {}
  localStorage.removeItem('haproxy_token');
  location.reload();
}

/* ============ users ============ */
async function openUsers() {
  let users = [];
  try { users = await apiGet('/api/users'); } catch (e) { toast(e.message, 'err'); return; }
  openModal('用户管理', `
  <table><thead><tr><th>用户名</th><th>角色</th><th>状态</th><th>最后登录</th><th>操作</th></tr></thead>
  <tbody>${users.map(u => `<tr>
    <td><b>${esc(u.username)}</b></td>
    <td>${u.role === 'admin' ? '<span class="tag ok">管理员</span>' : '<span class="tag">只读</span>'}</td>
    <td>${u.enabled ? '<span class="tag ok">启用</span>' : '<span class="tag err">禁用</span>'}</td>
    <td style="color:var(--fg3)">${fmtTime(u.last_login_at)}</td>
    <td class="row">
      <button class="btn sm" onclick="resetUserPass('${u.id}','${esc(u.username)}')">重置密码</button>
      <button class="btn sm danger" onclick="delUser('${u.id}','${esc(u.username)}')">删除</button>
    </td></tr>`).join('')}</tbody></table>
  <div class="row" style="margin-top:14px">
    <input id="nu-name" placeholder="新用户名" style="max-width:160px">
    <input id="nu-pass" type="password" placeholder="密码（至少6位）" style="max-width:180px">
    <select id="nu-role" style="max-width:110px"><option value="admin">管理员</option><option value="viewer">只读</option></select>
    <button class="btn primary" onclick="addUser()">添加用户</button>
  </div>`, '<button class="btn" data-close>关闭</button>');
}

async function addUser() {
  try {
    await apiPost('/api/users', {
      username: $('#nu-name').value.trim(),
      password: $('#nu-pass').value,
      role: $('#nu-role').value,
    });
    toast('用户已创建', 'ok');
    closeModal();
    openUsers();
  } catch (e) { toast(e.message, 'err'); }
}

async function resetUserPass(id, name) {
  const pwd = prompt('为 ' + name + ' 设置新密码（至少6位）：');
  if (!pwd) return;
  try {
    await apiPut('/api/users/' + id, { password: pwd });
    toast('密码已重置', 'ok');
  } catch (e) { toast(e.message, 'err'); }
}

async function delUser(id, name) {
  if (!confirm('删除用户 ' + name + '？')) return;
  try {
    await apiDel('/api/users/' + id);
    toast('已删除', 'ok');
    closeModal();
    openUsers();
  } catch (e) { toast(e.message, 'err'); }
}

/* 修改自己的密码：正式弹窗（替代 prompt），密码框 + 确认 + 实时校验 */
window.changeMyPassword = function () {
  openModal('修改密码', `
    <div class="field"><label>当前密码</label><input id="cp-old" type="password" autocomplete="current-password" placeholder="当前登录密码"></div>
    <div class="field"><label>新密码</label><input id="cp-new" type="password" autocomplete="new-password" placeholder="至少 6 位"></div>
    <div class="field"><label>确认新密码</label><input id="cp-confirm" type="password" autocomplete="new-password" placeholder="再输入一次新密码"></div>
    <div class="hint" id="cp-tip">修改成功后其它设备的登录会失效，需要重新登录。</div>
  `, `<button class="btn" data-close>取消</button><button class="btn primary" id="cp-save">确认修改</button>`);

  const oldEl = document.getElementById('cp-old');
  const newEl = document.getElementById('cp-new');
  const confEl = document.getElementById('cp-confirm');
  const tip = document.getElementById('cp-tip');
  const save = document.getElementById('cp-save');

  function validate() {
    let msg = '', bad = false;
    if (!oldEl.value) { msg = '请输入当前密码'; bad = true; }
    else if (newEl.value.length < 6) { msg = '新密码至少 6 位'; bad = true; }
    else if (newEl.value !== confEl.value) { msg = '两次输入的新密码不一致'; bad = true; }
    tip.textContent = msg || '修改成功后其它设备的登录会失效，需要重新登录。';
    tip.style.color = bad ? 'var(--err)' : 'var(--fg3)';
    return !bad;
  }
  [oldEl, newEl, confEl].forEach(el => el.addEventListener('input', validate));
  newEl.addEventListener('blur', validate);
  confEl.addEventListener('blur', validate);

  async function submit() {
    if (!validate()) return;
    save.disabled = true; save.textContent = '提交中…';
    try {
      await apiPost('/api/auth/password', { old_password: oldEl.value, new_password: newEl.value });
      closeModal();
      toast('密码已修改，请记好新密码', 'ok');
    } catch (e) {
      tip.textContent = e.message || '修改失败';
      tip.style.color = 'var(--err)';
      save.disabled = false; save.textContent = '确认修改';
    }
  }
  save.onclick = submit;
  // 回车提交
  [oldEl, newEl, confEl].forEach(el => el.addEventListener('keydown', e => { if (e.key === 'Enter') submit(); }));
  oldEl.focus();
};

/* ============ boot ============ */
(async function boot() {
  try {
    const me = await apiGet('/api/auth/me');
    state.user = me.user;
    document.body.classList.remove('logged-out');
    await loadAll();
    render();
    startDataPush();
    updateTopbar();
  } catch (e) {
    if (e.status === 401) { showLogin(); return; }
    showLogin(e.message);
  }
})();
