/**
 * 自动同步调度器端到端验证：
 *  - 开启 auto_sync + sync_interval=1
 *  - 用 SCHEDULER_TICK_MS 缩短 tick
 *  - 等待 tick 真正触发 syncGroup（sync_logs 出现 sync-group 记录）
 * 这是"死开关 -> 真正被消费"的证据。
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const DATA_DIR = path.join(os.tmpdir(), 'hap-autosync-' + Date.now());
const PORT = 18802;
const BASE = 'http://127.0.0.1:' + PORT;
const ADMIN_PW = 'AutoSync!Passw0rd';
fs.mkdirSync(DATA_DIR, { recursive: true });

let failures = 0;
function ok(cond, label, extra) {
  if (cond) console.log('  PASS  ' + label);
  else { failures++; console.log('  FAIL  ' + label + (extra !== undefined ? ' :: ' + JSON.stringify(extra).slice(0, 500) : '')); }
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
    API_TOKEN: '', SCHEDULER_TICK_MS: '1000',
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
    const login = await api('POST', '/api/auth/login', { username: 'admin', password: ADMIN_PW });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const auth = { Cookie: cookie };
    ok(login.status === 200, '登录成功', login.status);

    // 分组：开启自动同步，间隔 1 分钟
    const g = await api('POST', '/api/groups', { name: 'ag1', auto_sync: 1, sync_interval: 1 }, auth);
    ok(g.status === 201, '创建开启自动同步的分组', g.status);
    const gid = g.json.id;

    // 分组下放一台探针服务器（探针在线时同步会真正执行）
    const s = await api('POST', '/api/servers', {
      name: 'ag1-n1', group_id: gid, management_mode: 'probe', config_path: '/etc/haproxy/haproxy.cfg',
    }, auth);
    ok(s.status === 201, '创建探针服务器', s.status);
    const sid = s.json.id;

    // 探针上线（模拟 agent 握手）
    const pk = await api('GET', '/api/servers/' + sid + '/probe-key', undefined, auth);
    const probeKey = pk.json.probe_key;
    await api('POST', '/api/probe/poll', { probe_key: probeKey, stats: { srv_up: 1, srv_down: 0, srv_total: 1, in_bytes: 1, out_bytes: 1 } }, {});

    // 初始无 sync-group 记录
    const before = await api('GET', '/api/logs', undefined, auth);
    const beforeItems = (before.json && (before.json.items || before.json)) || [];
    const beforeCount = beforeItems.filter(x => x.action === 'sync-group').length;
    ok(beforeCount === 0, '初始无 sync-group 记录', beforeCount);

    // 等待调度器 tick 真正触发（tick=1s，间隔 1 分钟 -> 错峰最多 60s）
    let triggered = false, afterItems = [];
    for (let i = 0; i < 90; i++) {
      await new Promise(r => setTimeout(r, 1000));
      const lg = await api('GET', '/api/logs', undefined, auth);
      afterItems = (lg.json && (lg.json.items || lg.json)) || [];
      if (afterItems.filter(x => x.action === 'sync-group').length > beforeCount) { triggered = true; break; }
    }
    ok(triggered, '调度器在等待窗口内真实触发了分组自动同步', { waitedSec: 90, logs: afterItems.slice(0, 3) });
    const grp = afterItems.find(x => x.action === 'sync-group');
    ok(!!grp, 'sync_logs 记录了 sync-group 动作', grp);
    ok(/批量同步/.test(grp?.message || ''), '同步日志消息描述了批量同步', grp?.message);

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

