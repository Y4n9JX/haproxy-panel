/**
 * 专项测试：
 *   1. 探针心跳携带新 IP 时，面板自动纠正 servers.host（auto_managed=1 才纠正）
 *   2. IP 纠正写入 sync_logs（action=ip-change）
 *   3. POST /api/servers/:id/reload —— 探针离线返回失败；在线返回成功
 *   4. POST /api/groups/:id/reload 批量
 *   5. 批量 action=reload
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const DATA_DIR = path.join(os.tmpdir(), 'hap-reload-' + Date.now());
const PORT = 18802;
const BASE = 'http://127.0.0.1:' + PORT;
const ADMIN_PW = 'ReloadTest!Passw0rd';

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

    /* ---------- 准备分组 + 两台探针服务器 ---------- */
    const g = await api('POST', '/api/groups', { name: 'reload-grp' }, auth);
    ok(g.status === 201 && g.json.id, '创建分组', g.status);
    const gid = g.json.id;

    const mk = async (name, ip) => {
      const r = await api('POST', '/api/servers', {
        name, group_id: gid, host: ip, username: 'root', auth_type: 'password', password: 'x',
        management_mode: 'probe',
        // 自定义 reload 命令：本机没有 haproxy 服务，用一条恒成功的命令验证「任务下发 → agent 执行 → 结果回传」链路
        reload_cmd: 'echo reload-ok',
      }, auth);
      return r;
    };
    const s1 = await mk('probe-a', '10.0.0.1');
    const s2 = await mk('probe-b', '10.0.0.2');
    ok(s1.status === 201 && s2.status === 201, '创建两台探针服务器', [s1.status, s2.status]);

    /* ---------- 1. 探针离线时 reload 返回失败 ---------- */
    const rl = await api('POST', '/api/servers/' + s1.json.id + '/reload', { graceful: true }, auth);
    ok(rl.status === 200 && rl.json.ok === false && /离线/.test(rl.json.message || ''),
      '探针离线时重载返回失败并提示离线', rl.json);

    /* ---------- 2. 探针在线时 reload 下发任务并成功 ---------- */
    // 用真实 agent 模拟探针
    const agentDir = path.join(DATA_DIR, 'agent');
    fs.mkdirSync(agentDir, { recursive: true });
    const pkResp0 = await api('GET', '/api/servers/' + s1.json.id + '/probe-key', undefined, auth);
    const agentProc = spawn(process.execPath, [path.join(ROOT, 'agent/haproxy-agent.js'),
      '--panel', BASE, '--key', pkResp0.json.probe_key, '--state', agentDir,
      '--config-path', path.join(agentDir, 'haproxy.cfg')],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    let agentLog = '';
    agentProc.stdout.on('data', d => { agentLog += d; });
    agentProc.stderr.on('data', d => { agentLog += d; });
    await new Promise(r => setTimeout(r, 4000));

    const s1List = await api('GET', '/api/servers', undefined, auth);
    const live = s1List.json.find(x => x.id === s1.json.id);
    ok(live && live.agent_status === 'online', '探针 agent 已上线', live && live.agent_status);

    /* ---------- 3. 心跳携带新 IP → 面板自动纠正 host ---------- */
    const pkResp = await api('GET', '/api/servers/' + s1.json.id + '/probe-key', undefined, auth);
    const pk = pkResp.json.probe_key;
    const pollNewIp = await api('POST', '/api/probe/poll', {
      probe_key: pk, heartbeat: true, config_hash: 'deadbeef',
      host_ip: '203.0.113.77',
    });
    ok(pollNewIp.status === 200, '心跳带新 IP 上报成功', pollNewIp.status);
    await new Promise(r => setTimeout(r, 800));
    const afterIp = await api('GET', '/api/servers', undefined, auth);
    const fixed = afterIp.json.find(x => x.id === s1.json.id);
    ok(fixed && fixed.host === '203.0.113.77', 'IP 自动纠正：host 已更新为 agent 上报的 IP', fixed && fixed.host);

    const logs = await api('GET', '/api/logs', undefined, auth);
    const ipLog = (logs.json.items || logs.json || []).find(l => l.action === 'ip-change');
    ok(!!ipLog, 'IP 纠正写入 sync_logs（action=ip-change）', ipLog && ipLog.message);

    /* ---------- 4. 探针在线时 reload 成功 ---------- */
    const rl2 = await api('POST', '/api/servers/' + s1.json.id + '/reload', { graceful: true }, auth);
    ok(rl2.status === 200 && rl2.json.ok === true, '探针在线时重载成功', rl2.json);

    /* ---------- 5. 批量 reload ---------- */
    const batch = await api('POST', '/api/servers/batch', { ids: [s1.json.id, s2.json.id], action: 'reload' }, auth);
    ok(batch.status === 200 && batch.json.total === 2, '批量重载返回结果', batch.json);
    ok((batch.json.results || []).filter(x => x.ok).length === 1, '批量重载：在线的那台成功，离线那台失败', batch.json.results);

    /* ---------- 6. 分组重载 ---------- */
    const gr = await api('POST', '/api/groups/' + gid + '/reload', { graceful: true }, auth);
    ok(gr.status === 200 && gr.json.total === 2, '分组重载接口可用', gr.json);

    agentProc.kill('SIGTERM');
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
