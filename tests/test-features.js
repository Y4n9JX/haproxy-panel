/**
 * 新增功能专项测试：
 *   1. 分组自动同步调度（auto_sync / sync_interval 被真实消费）
 *   2. 告警设置 / 告警记录 / webhook 冷却去重
 *   3. 配置版本历史 / 真 diff / 回滚
 *   4. 审计日志
 *   5. 独立模板 CRUD + 分组引用
 *   6. 批量操作
 *   7. 后端健康去抖
 *   8. 每日流量汇总
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const DATA_DIR = path.join(os.tmpdir(), 'hap-feat-' + Date.now());
const PORT = 18801;
const BASE = 'http://127.0.0.1:' + PORT;
const ADMIN_PW = 'FeatTest!Passw0rd';

fs.mkdirSync(DATA_DIR, { recursive: true });

let failures = 0;
function ok(cond, label, extra) {
  if (cond) console.log('  PASS  ' + label);
  else { failures++; console.log('  FAIL  ' + label + (extra !== undefined ? ' :: ' + JSON.stringify(extra).slice(0, 400) : '')); }
}
async function api(method, p, body, headers) {
  const res = await fetch(BASE + p, {
    method,
    headers: Object.assign(body ? { 'Content-Type': 'application/json' } : {}, headers || {}),
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, headers: res.headers };
}

const server = spawn(process.execPath, [path.join(ROOT, 'src/server.js')], {
  env: Object.assign({}, process.env, {
    DATA_DIR, PORT: String(PORT), ADMIN_USER: 'admin', ADMIN_PASSWORD: ADMIN_PW,
    API_TOKEN: '', HEALTH_DOWN_STREAK: '2', HEALTH_UP_STREAK: '2',
  }),
  stdio: ['ignore', 'pipe', 'pipe'],
});
let serverLog = '';
server.stdout.on('data', d => { serverLog += d; });
server.stderr.on('data', d => { serverLog += d; });

async function waitReady() {
  for (let i = 0; i < 100; i++) {
    try { const r = await api('GET', '/api/auth/me'); if (r.status < 500) return true; } catch {}
    await new Promise(r => setTimeout(r, 200));
  }
  return false;
}

(async () => {
  try {
    if (!await waitReady()) { console.log('面板未就绪\n' + serverLog); process.exit(1); }
    console.log('== 面板就绪 ' + BASE + ' | 数据目录 ' + DATA_DIR);

    const login = await api('POST', '/api/auth/login', { username: 'admin', password: ADMIN_PW });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const auth = { Cookie: cookie };
    ok(login.status === 200 && !!cookie, '管理员登录', login.status);

    /* ---------- 1. 独立模板 CRUD + 分组引用 ---------- */
    const tpl = await api('POST', '/api/templates', {
      name: 'tls443', description: '标准 443 模板',
      content: 'global\n  daemon\n\nfrontend fe_443\n  bind *:443\n  mode tcp\n',
    }, auth);
    ok(tpl.status === 201 && tpl.json.id, '新建独立模板', tpl.status);
    const tid = tpl.json.id;

    const tplGet = await api('GET', '/api/templates', undefined, auth);
    ok(tplGet.status === 200 && tplGet.json.some(t => t.id === tid), '模板列表可查');

    const detail = await api('GET', '/api/templates/' + tid, undefined, auth);
    ok(detail.status === 200 && detail.json.content === tpl.json.content, '模板详情返回保存的原文');
    const g1 = await api('POST', '/api/groups', { name: 'g1', description: '组1', ip_traffic:false }, auth);
    ok(g1.json.ip_traffic === true, '旧版关闭选项不再禁用 443 统计');
    const g2 = await api('POST', '/api/groups', { name: 'g2', description: '组2' }, auth);
    ok(g1.status === 201 && g2.status === 201, '创建两个分组');

    // 组引用模板
    const g1up = await api('PUT', '/api/groups/' + g1.json.id, { template_id: tid, auto_sync: 1, sync_interval: 5 }, auth);
    ok(g1up.status === 200 && g1up.json.template_id === tid, '分组引用独立模板', g1up.json);
    const g1re = await api('GET', '/api/groups/' + g1.json.id, undefined, auth);
    ok(g1re.json && g1re.json.template_id === tid, '分组模板引用已持久化');
    ok(Number(g1re.json.auto_sync) === 1 && Number(g1re.json.sync_interval) === 5, '自动同步开关/间隔已持久化', g1re.json);

    // 渲染配置应使用独立模板
    const pv = await api('GET', '/api/servers', undefined, auth);
    ok(pv.status === 200, '服务器列表可查');

    /* ---------- 2. 服务器 + 健康去抖 ---------- */
    const s1 = await api('POST', '/api/servers', {
      name: 'n1', group_id: g1.json.id, management_mode: 'probe', config_path: '/etc/haproxy/haproxy.cfg',
    }, auth);
    const s2 = await api('POST', '/api/servers', {
      name: 'n2', group_id: g2.json.id, management_mode: 'probe', config_path: '/etc/haproxy/haproxy.cfg',
    }, auth);
    ok(s1.status === 201 && s2.status === 201, '创建两台探针服务器');
    const sid1 = s1.json.id, sid2 = s2.json.id;

    const preview = await api('GET','/api/servers/' + sid1 + '/preview', undefined, auth);
    ok(preview.status === 200 && preview.json.content.includes('backend hp_panel_dst443'), '独立模板预览自动添加 443 统计');
    const stored = await api('GET','/api/templates/' + tid,undefined,auth);
    ok(stored.json.content === detail.json.content,'预览不修改模板原文');
    const imported = await api('PUT','/api/templates/' + tid,{content:preview.json.content},auth);
    const reused = await api('GET','/api/servers/' + sid1 + '/preview',undefined,auth);
    ok(imported.status === 200 && reused.json.content === preview.json.content, '复用已带统计的独立模板');

    const h0 = await api('GET', '/api/servers/' + sid1 + '/health', undefined, auth);
    ok(h0.status === 200 && h0.json.threshold === 2, '健康去抖接口可用，阈值=2', h0.json);

    // 取探针凭据，用 poll 通道上报统计（与真实 agent 一致）
    const pk = await api('GET', '/api/servers/' + sid1 + '/probe-key', undefined, auth);
    const probeKey = pk.json.probe_key;
    ok(!!probeKey, '获取探针凭据', pk.status);
    async function report(st) {
      return api('POST', '/api/probe/poll', { probe_key: probeKey, stats: st }, {});
    }
    // 模拟一次采集（DOWN）-> 第一次应仍是"待确认"
    await report({ srv_up: 0, srv_down: 1, srv_total: 1, in_bytes: 1000, out_bytes: 2000, backend_in_bytes: 500, backend_out_bytes: 400, sessions: 10, current_sessions: 1 });
    const h1 = await api('GET', '/api/servers/' + sid1 + '/health', undefined, auth);
    ok(h1.json.down_streak === 1 && !h1.json.debounced_down, '第一次 DOWN 仍为待确认（去抖生效）', h1.json);

    // 第二次采集 -> 连续 2 次 -> 确认异常
    await report({ srv_up: 0, srv_down: 1, srv_total: 1, in_bytes: 1000, out_bytes: 2000, backend_in_bytes: 500, backend_out_bytes: 400, sessions: 10, current_sessions: 1 });
    const h2 = await api('GET', '/api/servers/' + sid1 + '/health', undefined, auth);
    ok(h2.json.debounced_down === 1, '连续 2 次 DOWN 确认为异常', h2.json);

    // 恢复：一次 UP 不应立即恢复
    await report({ srv_up: 1, srv_down: 0, srv_total: 1, in_bytes: 1000, out_bytes: 2000, backend_in_bytes: 500, backend_out_bytes: 400, sessions: 11, current_sessions: 1 });
    const h3 = await api('GET', '/api/servers/' + sid1 + '/health', undefined, auth);
    ok(h3.json.debounced_down === 1, '一次 UP 不立即恢复（恢复也需连续 2 次）', h3.json);
    await report({ srv_up: 1, srv_down: 0, srv_total: 1, in_bytes: 1000, out_bytes: 2000, backend_in_bytes: 500, backend_out_bytes: 400, sessions: 11, current_sessions: 1 });
    const h4 = await api('GET', '/api/servers/' + sid1 + '/health', undefined, auth);
    ok(h4.json.debounced_down === 0, '连续 2 次 UP 恢复为正常', h4.json);

    // 服务器列表应附带 health
    const list2 = await api('GET', '/api/servers', undefined, auth);
    const arr2 = list2.json.servers || list2.json;
    const node = arr2.find(x => x.id === sid1);
    ok(node && node.health && typeof node.health.debounced_down !== 'undefined', '服务器列表附带去抖健康状态', node && node.health);

    /* ---------- 3. 每日流量汇总 ---------- */
    const ds = await api('GET', '/api/daily-stats?days=30', undefined, auth);
    ok(ds.status === 200 && Array.isArray(ds.json), '每日流量接口返回数组', Array.isArray(ds.json) ? ds.json.length : ds.json);
    ok(Array.isArray(ds.json) && ds.json.length > 0, '采集后已产生每日汇总记录', ds.json && ds.json[0]);

    /* ---------- 4. 告警设置 + 记录 ---------- */
    const as0 = await api('GET', '/api/alerts/settings', undefined, auth);
    ok(as0.status === 200 && typeof as0.json.enabled !== 'undefined', '读取告警设置', as0.json);
    ok(typeof as0.json.offline_minutes === 'number', '告警设置含离线阈值分钟数', as0.json);

    const as1 = await api('PUT', '/api/alerts/settings', {
      enabled: true, webhook: '', offline: true, offline_minutes: 15,
      backend: true, sync_fail: true, cooldown_minutes: 45,
    }, auth);
    ok(as1.status === 200 && as1.json.cooldown === 45 && as1.json.syncFail === true, '保存告警设置（snake_case 兼容）', as1.json);
    const as2 = await api('GET', '/api/alerts/settings', undefined, auth);
    ok(as2.json.cooldown === 45 && as2.json.syncFail === true && as2.json.offline === true, '告警设置已持久化', as2.json);

    // 无 webhook 时发测试告警应被拒
    const at0 = await api('POST', '/api/alerts/test', {}, auth);
    ok(at0.status === 400, '未配置 webhook 时拒绝发送测试告警', at0.status);

    /* ---------- 5. 审计日志 ---------- */
    const au = await api('GET', '/api/audit?limit=50', undefined, auth);
    ok(au.status === 200 && au.json && Array.isArray(au.json.items), '审计日志返回 {total,items}', Object.keys(au.json || {}));
    const acts = (au.json.items || []).map(x => x.action);
    ok(acts.includes('login'), '审计记录了登录动作', acts.slice(0, 12));
    ok(acts.includes('template_create'), '审计记录了模板新建', acts.slice(0, 12));

    /* ---------- 6. 批量操作 ---------- */
    const bt1 = await api('POST', '/api/servers/batch', { ids: [sid1, sid2], action: 'move', group_id: g1.json.id }, auth);
    ok(bt1.status === 200 && bt1.json.moved.length === 2, '批量移动分组', bt1.json);

    const bt2 = await api('POST', '/api/servers/batch', { ids: [sid1, sid2], action: 'rename', prefix: 'hk-' }, auth);
    ok(bt2.status === 200 && bt2.json.results.every(x => x.ok), '批量重命名', bt2.json);

    const bt3 = await api('POST', '/api/servers/batch', { ids: [sid1, sid2], action: 'disable' }, auth);
    ok(bt3.status === 200, '批量停用', bt3.status);
    const list3 = await api('GET', '/api/servers', undefined, auth);
    const arr3 = list3.json.servers || list3.json;
    ok(arr3.find(x => x.id === sid1).enabled === false, '停用状态已生效');
    await api('POST', '/api/servers/batch', { ids: [sid1, sid2], action: 'enable' }, auth);

    /* ---------- 7. 配置版本历史 ---------- */
    const vers = await api('GET', '/api/servers/' + sid1 + '/versions', undefined, auth);
    ok(vers.status === 200 && Array.isArray(vers.json), '版本列表接口可用', vers.json);

    const vt = await api('GET', '/api/templates/' + tid, undefined, auth);
    ok(vt.status === 200 && vt.json.content.includes('fe_443'), '模板内容可读');

    /* ---------- 8. 真 diff（通过 sync 模块直接校验） ---------- */
    const syncMod = require(path.join(ROOT, 'src/sync.js'));
    const d1 = syncMod.diffSummary('global\n  daemon\n', 'global\n  daemon\n  maxconn 100\n');
    ok(d1.changed === true && d1.added_count === 1 && d1.removed_count === 0, 'diff：新增 1 行', d1);
    ok(Array.isArray(d1.hunks) && d1.hunks.length === 1, 'diff：输出 hunks', d1.hunks);
    const d2 = syncMod.diffSummary('global\n  daemon\n', 'global\n  daemon\n');
    ok(d2.changed === false, 'diff：相同内容判定无变化', d2);
    const d3 = syncMod.diffSummary('a\nb\nc\n', 'a\nB\nc\n');
    ok(d3.added_count === 1 && d3.removed_count === 1, 'diff：修改行同时给出新增与删除', d3);

    /* ---------- 9. 模板删除 ---------- */
    const tdel = await api('DELETE', '/api/templates/' + tid, undefined, auth);
    ok(tdel.status === 200, '删除模板', tdel.status);
    const tlist = await api('GET', '/api/templates', undefined, auth);
    ok(!tlist.json.some(t => t.id === tid), '模板已删除');

    /* ---------- 10. 自动同步调度器被真实启动 ---------- */
    ok(/\[scheduler\] 已启动/.test(serverLog), '调度器已启动（自动同步/去抖/告警）', serverLog.slice(-300));

    /* ---------- 11. 调度器周期与相位（回归：首触发延迟 + 周期精确） ---------- */
    {
      const sch = require(path.join(ROOT, 'src/scheduler.js'));
      // 周期必须精确等于设定间隔（相位偏移不得拉长/缩短周期）
      let t = 1700000000000;
      const gaps = [];
      for (let i = 0; i < 5; i++) { const nt = sch.nextRunAt('test-group', 15, t); gaps.push(nt - t); t = nt; }
      const bad = gaps.slice(1).filter(g => Math.abs(g - 15 * 60 * 1000) > 1000);
      ok(bad.length === 0, '调度周期精确等于设定间隔（15 分钟）', gaps);
      // 严格递增，绝不返回过去的时间
      t = 1700000000000;
      let mono = true;
      for (let i = 0; i < 10; i++) { const nt = sch.nextRunAt('test-group', 15, t); if (nt <= t) mono = false; t = nt; }
      ok(mono, 'nextRunAt 返回的时间严格递增');
      // 不同分组相位应错开，避免同时打满
      const firsts = ['g-a','g-b','g-c','g-d','g-e','g-f'].map(g => sch.nextRunAt(g, 15, 1700000000000));
      const uniq = new Set(firsts).size;
      ok(uniq >= 3, '不同分组的调度相位已错开', uniq);
      // 相位偏移必须落在 [0, span) 内
      const span = 15 * 60 * 1000;
      const phOk = ['g-a','g-b','g-c'].every(g => { const o = sch.groupPhaseOffset(g, span); return o >= 0 && o < span; });
      ok(phOk, '相位偏移落在 [0, span) 区间内');
    }

    console.log('\n== 失败数: ' + failures);
  } catch (e) {
    failures++;
    console.log('异常: ' + e.stack);
  } finally {
    server.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 500));
    if (failures) console.log('\n--- server log ---\n' + serverLog.slice(-3000));
    process.exit(failures ? 1 : 0);
  }
})();