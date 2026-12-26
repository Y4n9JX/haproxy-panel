/**
 * 专项测试：HAProxy 安装 / 卸载按钮
 *   1. 心跳上报 haproxy_installed -> servers 表落库
 *   2. POST /api/servers/:id/haproxy  action=install / uninstall
 *   3. 非法 action 被拒
 *   4. 探针离线时返回失败
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const DATA_DIR = path.join(os.tmpdir(), 'hap-hp-' + Date.now());
const PORT = 18803;
const BASE = 'http://127.0.0.1:' + PORT;
const ADMIN_PW = 'HpTest!Passw0rd';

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
    DATA_DIR, PORT: String(PORT), ADMIN_USER: 'admin', ADMIN_PASSWORD: ADMIN_PW, API_TOKEN: '',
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
    console.log('== 面板就绪 ' + BASE);

    const login = await api('POST', '/api/auth/login', { username: 'admin', password: ADMIN_PW });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const auth = { Cookie: cookie };
    ok(login.status === 200 && !!cookie, '管理员登录', login.status);

    const g = await api('POST', '/api/groups', { name: 'hp-grp' }, auth);
    const gid = g.json.id;
    ok(g.status === 201 && gid, '创建分组', g.status);

    const mk = async (name) => {
      const r = await api('POST', '/api/servers', {
        name, group_id: gid, host: '10.0.0.1', username: 'root', auth_type: 'password', password: 'x',
        management_mode: 'probe', reload_cmd: 'echo ok',
      }, auth);
      return r.json;
    };
    const s1 = await mk('hp-a');
    const s2 = await mk('hp-b');
    ok(s1 && s1.id, '创建探针服务器', s1);

    /* ---------- 1. 心跳上报安装状态 -> 落库 ---------- */
    const pkResp = await api('GET', '/api/servers/' + s1.id + '/probe-key', undefined, auth);
    const pk = pkResp.json.probe_key;
    await api('POST', '/api/probe/poll', { probe_key: pk, heartbeat: true, haproxy_installed: true, haproxy_version: 'HAProxy 2.8.5' });
    await new Promise(r => setTimeout(r, 500));
    let list = await api('GET', '/api/servers', undefined, auth);
    let s1n = list.json.find(x => x.id === s1.id);
    ok(s1n && Number(s1n.haproxy_installed) === 1, '心跳上报的 haproxy 安装状态已落库', s1n && s1n.haproxy_installed);
    ok(s1n && s1n.haproxy_version === 'HAProxy 2.8.5', 'haproxy 版本已落库', s1n && s1n.haproxy_version);

    /* ---------- 2. 非法 action 被拒 ---------- */
    const bad = await api('POST', '/api/servers/' + s1.id + '/haproxy', { action: 'rm -rf /' }, auth);
    ok(bad.status === 400, '非法 action 被拒绝（400）', bad.status);

    /* ---------- 3. 离线探针拒绝启动服务 ---------- */
    const offStart = await api('POST', '/api/servers/' + s2.id + '/haproxy', { action: 'start' }, auth);
    ok(offStart.status === 200 && offStart.json.ok === false && /离线/.test(offStart.json.message || ''),
      '离线探针启动返回明确错误', offStart.json);

    /* ---------- 4. 探针离线时返回失败 ---------- */
    const off = await api('POST', '/api/servers/' + s2.id + '/haproxy', { action: 'install' }, auth);
    ok(off.status === 200 && off.json.ok === false && /离线/.test(off.json.message || ''),
      '探针离线时安装返回失败', off.json);

    /* ---------- 4. 启动 agent，下发 install 任务 ---------- */
    const agentDir = path.join(DATA_DIR, 'agent');
    fs.mkdirSync(agentDir, { recursive: true });
    const agent = spawn(process.execPath, [path.join(ROOT, 'agent/haproxy-agent.js'),
      '--panel', BASE, '--key', pk, '--state', agentDir,
      '--config-path', path.join(agentDir, 'haproxy.cfg')],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    let agentLog = '';
    agent.stdout.on('data', d => { agentLog += d; });
    agent.stderr.on('data', d => { agentLog += d; });
    await new Promise(r => setTimeout(r, 4000));

    list = await api('GET', '/api/servers', undefined, auth);
    s1n = list.json.find(x => x.id === s1.id);
    ok(s1n && s1n.online, 'agent 已上线', s1n && s1n.online);

    // install：agent 侧走 ensure 逻辑（本机没 haproxy，会尝试安装；无 root/无包管理器时返回失败也可以）
    const ins = await api('POST', '/api/servers/' + s1.id + '/haproxy', { action: 'install' }, auth);
    ok(ins.status === 200 && typeof ins.json.ok === 'boolean', 'install 请求有明确结果', ins.json);
    ok(ins.json.ok === false || ins.json.installed === true, 'install 结果语义正确', ins.json);

    // uninstall：agent 侧「本就未安装」应返回 ok
    const un = await api('POST', '/api/servers/' + s1.id + '/haproxy', { action: 'uninstall' }, auth);
    ok(un.status === 200 && un.json.ok === true, 'uninstall 请求成功返回', un.json);
    ok(/未安装|已卸载/.test(un.json.message || ''), 'uninstall 消息语义正确', un.json.message);

    /* ---------- 5. 日志留痕 ---------- */
    const logs = await api('GET', '/api/logs', undefined, auth);
    const items = logs.json.items || logs.json || [];
    ok(items.some(x => x.action === 'haproxy-uninstall'), '卸载动作写入 sync_logs');
    ok(items.some(x => x.action === 'haproxy-install'), '安装动作写入 sync_logs');

    /* ---------- 6. agent 端 uninstallHaproxy 逻辑存在（源码级断言） ---------- */
    const src = fs.readFileSync(path.join(ROOT, 'agent/haproxy-agent.js'), 'utf8');
    ok(/function uninstallHaproxy\s*\(/.test(src), 'agent 含 uninstallHaproxy 实现');
    ok(/kind === 'haproxy_manage'/.test(src), 'agent 支持 haproxy_manage 任务类型');
    ok(/backup.*haproxy/i.test(src), 'agent 卸载前备份 /etc/haproxy');

    agent.kill('SIGTERM');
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
