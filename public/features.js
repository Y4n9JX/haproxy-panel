/* ============================================================================
 * 新增功能模块（配置模板 / 流量统计 / 告警 / 审计日志 / 批量操作 / 版本历史）
 * 依赖 app.js 中的 api / state / esc / openModal / toast 等全局量。
 * ========================================================================== */

/* ---------------- 独立模板管理 ---------------- */
function viewTemplates() {
  const ts = state.templates || [];
  return `
  <div class="row" style="margin-bottom:14px">
    <button class="btn primary" onclick="editTemplate()">新建模板</button>
    <span class="hint">独立模板可被多个分组引用（分组编辑时选择），避免复制粘贴。</span>
  </div>
  ${ts.length ? `<table>
    <thead><tr><th>名称</th><th>描述</th><th>被引用分组</th><th>更新时间</th><th>操作</th></tr></thead>
    <tbody>${ts.map(t => {
      const refs = state.groups.filter(g => g.template_id === t.id).map(g => g.name);
      return `<tr>
      <td><b>${esc(t.name)}</b></td>
      <td style="color:var(--fg2)">${esc(t.description || '—')}</td>
      <td>${refs.length ? refs.map(r => `<span class="tag">${esc(r)}</span>`).join(' ') : '<span class="hint">未引用</span>'}</td>
      <td style="color:var(--fg2)">${fmtTime(t.updated_at)}</td>
      <td class="row">
        <button class="btn sm" onclick="viewTemplate('${t.id}')">查看</button>
        <button class="btn sm" onclick="editTemplate('${t.id}')">编辑</button>
        <button class="btn sm danger" onclick="delTemplate('${t.id}')">删除</button>
      </td></tr>`;
    }).join('')}</tbody></table>` : '<div class="empty">还没有独立模板</div>'}`;
}

window.viewTemplate = function (id) {
  const t = (state.templates || []).find(x => x.id === id);
  if (!t) return;
  openModal('模板：' + t.name, `
    <div class="field"><label>描述</label><div>${esc(t.description || '—')}</div></div>
    <div class="field"><label>模板内容</label><pre class="config">${esc(t.content || '')}</pre></div>
  `, `<button class="btn" data-close>关闭</button><button class="btn primary" onclick="editTemplate('${t.id}')">编辑</button>`);
};

window.editTemplate = function (id) {
  const t = id ? (state.templates || []).find(x => x.id === id) : null;
  const m = openModal(t ? '编辑模板' : '新建模板', `
    <div class="field"><label>名称 *</label><input id="t-name" value="${esc(t?.name || '')}" placeholder="例如：TLS 443 标准模板"></div>
    <div class="field"><label>描述</label><input id="t-desc" value="${esc(t?.description || '')}"></div>
    <div class="field"><label>模板内容 (HAProxy 配置)</label>
      <textarea id="t-content" rows="18" class="mono" placeholder="global&#10;    daemon&#10;&#10;defaults&#10;    mode http">${esc(t?.content || '')}</textarea>
    </div>
  `, `<button class="btn" data-close>取消</button><button class="btn primary" id="t-save">保存</button>`);
  m.querySelector('#t-save').onclick = async () => {
    const name = m.querySelector('#t-name').value.trim();
    if (!name) return toast('名称不能为空', 'err');
    const body = { name, description: m.querySelector('#t-desc').value, content: m.querySelector('#t-content').value };
    try {
      if (t) await apiPut('/api/templates/' + t.id, body); else await apiPost('/api/templates', body);
      closeModal(); toast(t ? '模板已更新' : '模板已创建', 'ok');
      await refreshTemplates(); render();
    } catch (e) { toast(e.message, 'err'); }
  };
};

window.delTemplate = async function (id) {
  const t = (state.templates || []).find(x => x.id === id);
  const refs = state.groups.filter(g => g.template_id === id);
  if (!confirm(`删除模板「${t?.name}」？` + (refs.length ? `\n注意：有 ${refs.length} 个分组正在引用它，删除后这些分组将回退到各自的内嵌模板。` : ''))) return;
  try { await apiDel('/api/templates/' + id); toast('模板已删除', 'ok'); await refreshTemplates(); render(); }
  catch (e) { toast(e.message, 'err'); }
};

async function refreshTemplates() {
  try { state.templates = await apiGet('/api/templates'); } catch (e) { state.templates = []; }
}

/* ---------------- 流量统计（每日汇总） ---------------- */
function coverageTag(r) {
  return r.coverage===0 ? ' <span class="tag">缺少采样</span>' : r.coverage===1 ? ' <span class="tag warn">部分采样</span>' : '';
}
function ipBreakdown(rows, title, server, sample) {
  const total = rows.reduce((a,r)=>a+r.in_bytes+r.out_bytes,0);
  const pct = n => total ? (100*n/total).toFixed(1)+'%' : '—';
  const status = sample?.status;
  let notice = '在分组编辑中开启「按入口 IP 统计 443 流量」，再同步配置。';
  if (server && state.groups.find(g=>g.id===server.group_id)?.ip_traffic) {
    notice = '等待采集。请确认已同步配置，并使用 Agent 1.13.0 或更高版本。';
    if (status==='ok') notice = rows.length ? '首次采样作为基准，此后按增量统计。' : '采集已开启，尚未观察到连接。';
    if (status==='full') notice = '地址表已满，可能遗漏部分 IP。';
    if (status==='error' || status==='incomplete') notice = '最近一次读取未完成，仅展示已采集数据。';
    if (!liveHealth(server)) notice = '服务器离线，仅展示已采集数据。';
  } else if (!server && rows.length) notice = '仅统计已采集的入口地址。占比按入站与出站之和计算。';
  const summary = [4,6].map(f=>{
    const bytes=rows.filter(r=>r.family===f).reduce((a,r)=>a+r.in_bytes+r.out_bytes,0);
    return `<span class="tag">IPv${f}　${fmtBytes(bytes)} · ${pct(bytes)}</span>`;
  }).join(' ');
  return `<div class="panel"><h3>${esc(title)}</h3>
    <p class="hint">${esc(notice)} NAT 环境显示 HAProxy 实际看到的目标地址。</p>
    ${rows.length ? `<div class="row" style="margin-bottom:10px">${summary}</div>
      <div class="tbl-wrap"><table>
      <thead><tr>${server?'':'<th>服务器</th>'}<th>入口 IP</th><th>协议</th><th>入站</th><th>出站</th><th>合计</th><th>占比</th><th>最后采样</th></tr></thead>
      <tbody>${rows.map(r=>`<tr>${server?'':'<td>'+esc(r.server_name)+'</td>'}
        <td class="mono">${esc(r.ip)}</td><td>IPv${Number(r.family)}</td>
        <td>${fmtBytes(r.in_bytes)}</td><td>${fmtBytes(r.out_bytes)}</td>
        <td><b>${fmtBytes(r.in_bytes+r.out_bytes)}</b></td><td>${pct(r.in_bytes+r.out_bytes)}</td>
        <td>${fmtTime(r.updated_at)}</td></tr>`).join('')}</tbody>
      </table></div>` : ''}</div>`;
}

function viewTraffic() {
  const rows = state.dailyStats || [];
  const sum = rows.reduce((a, r) => {
    a.in += Number(r.in_bytes || 0); a.out += Number(r.out_bytes || 0);
    a.beIn += Number(r.be_in_bytes || 0); a.beOut += Number(r.be_out_bytes || 0);
    a.sessions += Number(r.sessions || 0);
    return a;
  }, { in: 0, out: 0, beIn: 0, beOut: 0, sessions: 0 });
  const max = rows.reduce((m, r) => Math.max(m, Number(r.in_bytes || 0) + Number(r.out_bytes || 0)), 0);
  return `
  <div class="panel"><h3>VPS 网卡流量与套餐</h3>
    <p class="hint">香港时间 · ↓ 入站 / ↑ 出站 · 全机 IPv4 / IPv6 收发占比 · 部分采样时可在套餐中校准本月已用量。</p>
    <div class="tbl-wrap"><table><thead><tr><th>服务器</th><th>今日双向</th><th>本月已用与剩余</th><th>最后采样</th></tr></thead><tbody>
    ${state.servers.map(s=>`<tr><td>${esc(s.name)}</td><td class="net-cell">${todayUsage(s)}</td><td class="net-cell">${monthlyUsage(s)}</td><td>${s.usage?.ts?fmtTime(s.usage.ts):'—'}</td></tr>`).join('')}
    </tbody></table></div>
  </div>
  <h3>HAProxy 转发流量</h3>
  <div class="row" style="margin-bottom:14px">
    <select id="t-days" onchange="loadDailyStats(this.value)">
      <option value="7" ${state.trafficDays===7?'selected':''}>最近 7 天</option>
      <option value="30" ${state.trafficDays===30?'selected':''}>最近 30 天</option>
      <option value="90" ${state.trafficDays===90?'selected':''}>最近 90 天</option>
      <option value="365" ${state.trafficDays===365?'selected':''}>最近 1 年</option>
    </select>
    <span class="hint">HAProxy · 香港时间 · 仅合计可核算流量。部分采样表示基准或时段有缺失。</span>
  </div>
  <div class="cards">
    <div class="card"><div class="lbl">入口总入站</div><div class="num">${fmtBytes(sum.in)}</div></div>
    <div class="card"><div class="lbl">入口总出站</div><div class="num">${fmtBytes(sum.out)}</div></div>
    <div class="card"><div class="lbl">转发后端入站</div><div class="num">${fmtBytes(sum.beIn)}</div></div>
    <div class="card"><div class="lbl">转发后端出站</div><div class="num">${fmtBytes(sum.beOut)}</div></div>
    <div class="card"><div class="lbl">累计会话</div><div class="num">${fmtCount(sum.sessions)}</div></div>
    <div class="card"><div class="lbl">异常后端数</div><div class="num">${rows.reduce((a, r) => a + Number(r.srv_down || 0), 0)}</div></div>
  </div>
  ${ipBreakdown(state.ipTraffic || [],'入口 IP 流量 · 最近 '+state.trafficDays+' 天')}
  <div class="panel"><h3>每日流量趋势</h3>
  ${rows.length ? `<table>
    <thead><tr><th>日期</th><th>总流量</th><th>入站</th><th>出站</th><th>后端入站</th><th>后端出站</th><th>会话</th><th>服务器</th><th>异常后端</th><th>趋势</th></tr></thead>
    <tbody>${rows.map(r => {
      const tot = Number(r.in_bytes || 0) + Number(r.out_bytes || 0);
      const pct = max > 0 ? Math.round(tot / max * 100) : 0;
      return `<tr>
        <td style="white-space:nowrap">${esc(r.day)}${coverageTag(r)}</td>
        ${r.coverage===0 ? '<td colspan="9">缺少原始采样，无法核算</td></tr>' : `
        <td><b>${fmtBytes(tot)}</b></td>
        <td>↓ ${fmtBytes(r.in_bytes)}</td>
        <td>↑ ${fmtBytes(r.out_bytes)}</td>
        <td>↓ ${fmtBytes(r.be_in_bytes)}</td>
        <td>↑ ${fmtBytes(r.be_out_bytes)}</td>
        <td>${fmtCount(r.sessions)}</td>
        <td>${r.servers}</td>
        <td>${r.srv_down ? `<span class="tag err">${r.srv_down}</span>` : '<span class="tag ok">0</span>'}</td>
        <td><div class="bar"><div class="bar-fill" style="width:${pct}%"></div></div></td>
      </tr>`}`;
    }).join('')}</tbody></table>` : '<div class="empty">暂无流量数据</div>'}
  </div>`;
}

window.loadDailyStats = async function (days) {
  state.trafficDays=Number(days);
  localStorage.setItem('hp.days',String(state.trafficDays));
  await loadDailyStatsQuiet(state.trafficDays);
  render();
};

/* ---------------- 告警 ---------------- */
function viewAlerts() {
  const st = state.alertSettings || {};
  const list = state.alerts || [];
  return `
  <div class="panel"><h3>告警设置</h3>
    <div class="grid2">
      <div class="field"><label>启用告警</label>
        <select id="al-enabled"><option value="1" ${st.enabled ? 'selected' : ''}>启用</option><option value="0" ${!st.enabled ? 'selected' : ''}>停用</option></select>
      </div>
      <div class="field"><label>Webhook 地址</label>
        <input id="al-webhook" value="${esc(st.webhook || '')}" placeholder="钉钉/飞书/Telegram/Slack Webhook URL">
        <div class="hint">钉钉、飞书、Telegram、Slack 的 webhook 都可以直接填。</div>
      </div>
      <div class="field"><label>探针离线告警</label>
        <select id="al-offline-en"><option value="1" ${st.offline ? 'selected' : ''}>开启</option><option value="0" ${!st.offline ? 'selected' : ''}>关闭</option></select>
      </div>
      <div class="field"><label>探针离线阈值（分钟）</label><input id="al-offline" type="number" value="${st.offline_minutes ?? 10}" min="1">
        <div class="hint">超过该时长未收到 agent 心跳即触发离线告警。</div>
      </div>
      <div class="field"><label>后端异常告警</label>
        <select id="al-backend"><option value="1" ${st.backend ? 'selected' : ''}>开启</option><option value="0" ${!st.backend ? 'selected' : ''}>关闭</option></select>
      </div>
      <div class="field"><label>同步失败告警</label>
        <select id="al-syncfail"><option value="1" ${st.syncFail ? 'selected' : ''}>开启</option><option value="0" ${!st.syncFail ? 'selected' : ''}>关闭</option></select>
      </div>
      <div class="field"><label>重复告警冷却（分钟）</label><input id="al-cooldown" type="number" value="${st.cooldown ?? 30}" min="1">
        <div class="hint">同一问题在冷却期内不重复推送，避免刷屏。</div>
      </div>
    </div>
    <div class="row">
      <button class="btn primary" onclick="saveAlertSettings()">保存设置</button>
      <button class="btn" onclick="testAlert()">发送测试告警</button>
    </div>
  </div>
  <div class="panel"><h3>告警记录</h3>
    ${list.length ? `<table>
      <thead><tr><th>时间</th><th>类型</th><th>对象</th><th>级别</th><th>信息</th></tr></thead>
      <tbody>${list.map(a => `<tr>
        <td style="white-space:nowrap;color:var(--fg2)">${fmtTime(a.created_at)}</td>
        <td class="mono">${esc(a.type)}</td>
        <td>${esc(a.server_name || '—')}</td>
        <td>${a.level === 'critical' ? '<span class="tag err">critical</span>' : (a.level === 'info' ? '<span class="tag">info</span>' : '<span class="tag warn">warning</span>')}</td>
        <td style="color:var(--fg2)">${esc(a.message || '')}</td>
      </tr>`).join('')}</tbody></table>` : '<div class="empty">暂无告警</div>'}
    <div class="row" style="margin-top:10px"><button class="btn danger" onclick="clearAlerts()">清空告警记录</button></div>
  </div>`;
}

window.saveAlertSettings = async function () {
  const body = {
    enabled: document.querySelector('#al-enabled').value === '1',
    webhook: document.querySelector('#al-webhook').value.trim(),
    offline: document.querySelector('#al-offline-en').value === '1',
    offline_minutes: Number(document.querySelector('#al-offline').value || 10),
    backend: document.querySelector('#al-backend').value === '1',
    sync_fail: document.querySelector('#al-syncfail').value === '1',
    cooldown_minutes: Number(document.querySelector('#al-cooldown').value || 30),
  };
  try {
    state.alertSettings = await apiPut('/api/alerts/settings', body);
    toast('告警设置已保存', 'ok'); render();
  } catch (e) { toast(e.message, 'err'); }
};

window.testAlert = async function () {
  try { const r = await apiPost('/api/alerts/test', {}); toast(r.message || '已发送测试告警', 'ok'); }
  catch (e) { toast(e.message, 'err'); }
};

window.clearAlerts = async function () {
  if (!confirm('清空全部告警记录？')) return;
  try { await apiDel('/api/alerts'); toast('已清空', 'ok'); await refreshAlerts(); render(); }
  catch (e) { toast(e.message, 'err'); }
};

async function refreshAlerts() {
  try { state.alerts = await apiGet('/api/alerts?limit=100'); } catch (e) { state.alerts = []; }
  try { state.alertSettings = await apiGet('/api/alerts/settings'); } catch (e) { state.alertSettings = null; }
}

/* ---------------- 审计日志 ---------------- */
function viewAudit() {
  const rows = state.audit || [];
  return `
  <div class="row" style="margin-bottom:14px">
    <button class="btn danger" onclick="clearAudit()">清空审计日志</button>
    <span class="hint">记录登录、增删改、同步、回滚等所有关键操作。</span>
  </div>
  ${rows.length ? `<table>
    <thead><tr><th>时间</th><th>操作人</th><th>动作</th><th>对象</th><th>详情</th><th>IP</th></tr></thead>
    <tbody>${rows.map(a => `<tr>
      <td style="white-space:nowrap;color:var(--fg2)">${fmtTime(a.created_at)}</td>
      <td>${esc(a.username || '—')}</td>
      <td class="mono">${esc(a.action)}</td>
      <td>${esc(a.target_name || a.target_type || '—')}</td>
      <td style="color:var(--fg2)">${esc(a.detail || '')}</td>
      <td class="mono" style="color:var(--fg3)">${esc(a.ip || '')}</td>
    </tr>`).join('')}</tbody></table>` : '<div class="empty">暂无审计记录</div>'}`;
}

window.clearAudit = async function () {
  if (!confirm('清空全部审计日志？')) return;
  try { await apiDel('/api/audit'); toast('已清空', 'ok'); await refreshAudit(); render(); }
  catch (e) { toast(e.message, 'err'); }
};

async function refreshAudit() {
  // 后端返回 { total, items }
  try {
    const r = await apiGet('/api/audit?limit=200');
    state.audit = Array.isArray(r) ? r : (r && Array.isArray(r.items) ? r.items : []);
  } catch (e) { state.audit = []; }
}

/* ---------------- 批量操作 ---------------- */
window.toggleSel = function (id) {
  if (state.selected.has(id)) state.selected.delete(id); else state.selected.add(id);
  render();
};
window.toggleSelAll = function () {
  const ids = visibleIds();
  if (state.selected.size === ids.length) state.selected.clear();
  else ids.forEach(i => state.selected.add(i));
  render();
};
window.clearSel = function () { state.selected.clear(); render(); };

function batchBarHtml() {
  const n = state.selected.size;
  if (!n) return '';
  const opts = state.groups.map(g => `<option value="${g.id}">${esc(g.name)}</option>`).join('');
  return `
  <div class="panel batchbar">
    <b>已选 ${n} 台</b>
    <select id="b-group"><option value="">批量移动到分组…</option>${opts}</select>
    <button class="btn sm" onclick="batchMove()">移动</button>
    <button class="btn sm" onclick="batchAction('sync')">批量同步</button>
    <button class="btn sm" onclick="batchAction('reload')">批量平滑重载</button>
    <button class="btn sm" onclick="batchHap('install')">批量安装 HAProxy</button>
    <button class="btn sm danger" onclick="batchHap('uninstall')">批量卸载 HAProxy</button>
    <button class="btn sm" onclick="batchAction('upgrade-agent')">批量升级 Agent</button>
    <button class="btn sm" onclick="batchAction('enable')">批量启用</button>
    <button class="btn sm" onclick="batchAction('disable')">批量停用</button>
    <button class="btn sm" onclick="batchRename()">批量重命名</button>
    <button class="btn sm danger" onclick="batchAction('delete')">批量删除</button>
    <button class="btn sm" onclick="clearSel()">取消选择</button>
    <span class="hint" id="b-result"></span>
  </div>`;
}

window.batchMove = async function () {
  const gid = document.querySelector('#b-group').value;
  if (!gid) return toast('请选择目标分组', 'err');
  try {
    const r = await apiPost('/api/servers/batch', { ids: [...state.selected], action: 'move', group_id: gid });
    toast(`已移动 ${r.moved.length} 台` + (r.failed.length ? `，${r.failed.length} 台失败` : ''), 'ok');
    state.selected.clear(); await loadAll(); render();
  } catch (e) { toast(e.message, 'err'); }
};

window.batchHap = async function (action) {
  const n = state.selected.size;
  if (!n) return toast('请先选择服务器', 'err');
  const verb = action === 'install' ? '安装' : '卸载';
  if (action === 'uninstall' && !confirm('确认在选中的 ' + n + ' 台服务器上【卸载 haproxy】？\n\n会停止并禁用 haproxy 服务，卸载软件包，443 转发将中断。\n配置文件会先备份再保留。')) return;
  if (action === 'install' && !confirm('确认在选中的 ' + n + ' 台服务器上【安装 haproxy】？')) return;
  document.querySelector('#b-result').textContent = '执行中…';
  try {
    const ids = [...state.selected];
    // 逐台调用（逐台返回结果更清晰）
    const results = [];
    for (const id of ids) {
      const r = await apiPost('/api/servers/' + id + '/haproxy', { action });
      results.push({ id, ok: !!r.ok, message: r && r.message });
    }
    const okc = results.filter(x => x.ok).length;
    document.querySelector('#b-result').textContent = '完成 ' + okc + '/' + results.length;
    toast('批量' + verb + '完成：成功 ' + okc + '/' + results.length, okc === results.length ? 'ok' : 'err');
    state.selected.clear(); await loadAll(); render();
  } catch (e) {
    const el = document.querySelector('#b-result'); if (el) el.textContent = '失败: ' + e.message;
    toast(e.message, 'err');
  }
};
window.batchAction = async function (action) {
  if (action === 'delete' && !confirm(`确定删除选中的 ${state.selected.size} 台服务器？此操作不可恢复。`)) return;
  if (action === 'sync' && !confirm(`同步选中的 ${state.selected.size} 台服务器？会改写远端 haproxy.cfg 并 reload。`)) return;
  if (action === 'reload' && !confirm(`对选中的 ${state.selected.size} 台服务器执行平滑重载？现有连接不会中断。`)) return;
  document.querySelector('#b-result').textContent = '执行中…';
  try {
    const r = await apiPost('/api/servers/batch', { ids: [...state.selected], action });
    const okc = (r.results || []).filter(x => x.ok).length;
    const total = r.total ?? r.count ?? (r.results || []).length;
    document.querySelector('#b-result').textContent = `完成 ${okc}/${total}`;
    toast(`批量操作完成：成功 ${okc}/${total}`, okc === total ? 'ok' : 'err');
    if (action === 'delete') state.selected.clear();
    await loadAll(); render();
  } catch (e) {
    const el = document.querySelector('#b-result'); if (el) el.textContent = '失败: ' + e.message;
    toast(e.message, 'err');
  }
};

window.batchRename = function () {
  const n = state.selected.size;
  const m = openModal('批量重命名', `
    <div class="field"><label>名称前缀</label><input id="rn-prefix" placeholder="例如：hk-">
      <div class="hint">将给选中的 ${n} 台服务器名称统一加上前缀（重名自动加序号）。</div>
    </div>
  `, `<button class="btn" data-close>取消</button><button class="btn primary" id="rn-ok">执行</button>`);
  m.querySelector('#rn-ok').onclick = async () => {
    const prefix = m.querySelector('#rn-prefix').value.trim();
    if (!prefix) return toast('前缀不能为空', 'err');
    closeModal();
    try {
      const r = await apiPost('/api/servers/batch', { ids: [...state.selected], action: 'rename', prefix });
      toast(`已重命名 ${(r.results || []).filter(x => x.ok).length} 台`, 'ok');
      await loadAll(); render();
    } catch (e) { toast(e.message, 'err'); }
  };
};

/* ---------------- 配置版本历史 ---------------- */
window.showVersions = async function (serverId) {
  const s = state.servers.find(x => x.id === serverId);
  let list = [];
  try { list = await apiGet('/api/servers/' + serverId + '/versions?limit=30'); } catch (e) { toast(e.message, 'err'); }
  openModal('配置版本历史 · ' + (s?.name || ''), `
    ${list.length ? `<table>
      <thead><tr><th>#</th><th>时间</th><th>来源</th><th>大小</th><th>说明</th><th>操作</th></tr></thead>
      <tbody>${list.map(v => `<tr>
        <td>${v.id}</td>
        <td style="white-space:nowrap;color:var(--fg2)">${fmtTime(v.created_at)}</td>
        <td class="mono">${esc(v.source)}</td>
        <td>${v.size ?? (v.content || '').length} B</td>
        <td style="color:var(--fg2)">${esc(v.message || '')}</td>
        <td class="row">
          <button class="btn sm" onclick="versionDiff('${serverId}','${v.id}')">与上次采集配置比较</button>
          <button class="btn sm" onclick="versionView('${v.id}')">查看</button>
          <button class="btn sm" onclick="versionRollback('${serverId}','${v.id}')">回滚</button>
          <button class="btn sm danger" onclick="versionDelete('${v.id}')">删除</button>
        </td>
      </tr>`).join('')}</tbody></table>` : '<div class="empty">暂无历史版本</div>'}
  `, `<button class="btn" data-close>关闭</button>`);
};

window.versionView = async function (vid) {
  try {
    const v = await apiGet('/api/versions/' + vid);
    openModal('配置版本 #' + vid, `
      <div class="field"><label>时间</label><div>${fmtTime(v.created_at)} · ${esc(v.source || '')} ${esc(v.message || '')}</div></div>
      <div class="field"><label>内容</label><pre class="config">${esc(v.content || '')}</pre></div>
    `, `<button class="btn" data-close>关闭</button>`);
  } catch (e) { toast(e.message, 'err'); }
};

window.versionDiff = async function (serverId, vid) {
  try {
    const r = await apiGet('/api/servers/' + serverId + '/versions/' + vid + '/diff');
    const d = r.diff || {};
    openModal('版本 #' + vid + ' 与上次采集配置的差异', `
      <div class="row" style="margin-bottom:10px">
        <span class="tag ok">新增 ${d.added_count ?? (d.added || []).length} 行</span>
        <span class="tag err">删除 ${d.removed_count ?? (d.removed || []).length} 行</span>
        <span class="hint">当前版本时间：${fmtTime(r.version?.created_at)}</span>
      </div>
      ${(d.added || []).length ? `<div class="field"><label>新增</label><pre class="config">${d.added.map(l => '+ ' + esc(l)).join('\n')}</pre></div>` : ''}
      ${(d.removed || []).length ? `<div class="field"><label>删除</label><pre class="config">${d.removed.map(l => '- ' + esc(l)).join('\n')}</pre></div>` : ''}
      ${!d.changed ? '<div class="empty">与当前配置完全一致</div>' : ''}
    `, `<button class="btn" data-close>关闭</button>`);
  } catch (e) { toast(e.message, 'err'); }
};

window.versionRollback = async function (serverId, vid) {
  if (!confirm(`回滚到配置版本 #${vid}？将改写远端 haproxy.cfg 并 reload（失败会自动回滚）。`)) return;
  try {
    const r = await apiPost('/api/servers/' + serverId + '/versions/' + vid + '/rollback', {});
    toast(r.message || '回滚成功', 'ok');
    await loadAll(); render();
  } catch (e) { toast(e.message, 'err'); }
};

window.versionDelete = async function (vid) {
  if (!confirm(`删除配置版本 #${vid}？`)) return;
  try { await apiDel('/api/versions/' + vid); toast('已删除', 'ok'); }
  catch (e) { toast(e.message, 'err'); }
};
let trafficRequest=0;
async function loadDailyStatsQuiet(days) {
  const request=++trafficRequest;
  try {
    const [rows,ips]=await Promise.all([
      apiGet('/api/daily-stats?days='+days),
      apiGet('/api/ip-traffic?days='+days).catch(()=>{ toast('IP 流量读取失败','err'); return []; })
    ]);
    if (request===trafficRequest) { state.dailyStats=rows; state.ipTraffic=ips; }
  } catch(e) {
    if (request===trafficRequest) { state.dailyStats=[]; state.ipTraffic=[]; toast('流量统计读取失败','err'); }
  }
}
/* ---------------- 后端健康去抖展示 ----------------
 * 后端 srv_down 是 HAProxy show stat 的瞬时快照，偶发抖动不应立刻标红。
 * 后端 /api/servers 已附带 health（去抖状态）：
 *   debounced_down=1 -> 已连续 N 个周期异常，判定为「确认异常」
 *   debounced_down=0 且瞬时 down>0 -> 「瞬时异常（待确认）」
 */
function healthTagDebounced(s) {
  if (!liveHealth(s)) return '<span class="tag">离线 · 已过期</span>';
  const st = s && s.stats;
  if (!st) return '<span class="tag">无数据</span>';
  const up = Number(st.srv_up || 0), down = Number(st.srv_down || 0), total = Number(st.srv_total || 0);
  const abn = abnormalList(st);
  const beAbn = (Array.isArray(st.backends) ? st.backends : []).filter(b => b.backend_abnormal).map(b => b.name);
  const h = (s && s.health) || {};
  const confirmed = !!Number(h.debounced_down || 0);
  const streak = Number(h.down_streak || 0);
  const thr = Number(h.threshold || 2);
  const tipParts = [];
  if (abn.length) tipParts.push('异常后端：\n' + abn.map(a => a.name + ' (' + (a.reasons || []).join(',') + ')').join('\n'));
  if (beAbn.length) tipParts.push('后端整体被停用：\n' + beAbn.join('\n'));
  const tip = tipParts.join('\n');
  if (!total) return '<span class="tag">无数据</span>';
  if (confirmed) {
    return '<span class="tag err" title="' + esc((tip || (down + ' 个后端 DOWN')) + '\n已连续 ' + streak + ' 个采集周期异常，确认异常。') + '">异常 ' + up + '/' + total + (abn.length ? ' ⚠' + abn.length : '') + '</span>';
  }
  if (down > 0 || abn.length || beAbn.length) {
    return '<span class="tag pending" title="' + esc((tip || (down + ' 个后端 DOWN')) + '\n瞬时异常，等待连续 ' + thr + ' 个周期确认（当前 ' + streak + '/' + thr + '）。') + '">待确认 ' + up + '/' + total + (abn.length ? ' ⚠' + abn.length : '') + '</span>';
  }
  return healthTag(st);
}
window.healthTagDebounced = healthTagDebounced;