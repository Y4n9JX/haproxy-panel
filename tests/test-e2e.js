/**
 * 端到端测试：真实 agent 进程 + 面板
 * 覆盖：注册自动读取现有配置 -> 轮询取任务 -> read_config -> 候选配置校验失败阻止发布
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');

const ROOT = path.resolve(__dirname, "..");
const DATA_DIR = path.join(os.tmpdir(), 'hap-e2e-' + Date.now());
const AGENT_STATE = path.join(os.tmpdir(), 'hap-e2e-agent-' + Date.now());
const PORT = 18799;
const BASE = 'http://127.0.0.1:' + PORT;
const ADMIN_PW = 'E2eTest!Passw0rd';
const FAKE_CFG_DIR = path.join(os.tmpdir(), 'hap-e2e-cfg-' + Date.now());

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(AGENT_STATE, { recursive: true });
fs.mkdirSync(FAKE_CFG_DIR, { recursive: true });
const FAKE_CFG = path.join(FAKE_CFG_DIR, 'haproxy.cfg');
const ORIG_CFG = [
'global',
'  daemon',
'  maxconn 4096',
'',
'defaults',
'  mode http',
'  timeout connect 5s',
'',
'frontend fe_http',
'  bind *:80',
'  default_backend be_app',
'',
'backend be_app',
'  server app1 127.0.0.1:8080 check',
''
].join('\n');
fs.writeFileSync(FAKE_CFG, ORIG_CFG);

let failures = 0;
function ok(cond, label, extra) {
  if (cond) console.log('  PASS  ' + label);
  else { failures++; console.log('  FAIL  ' + label + (extra ? ' :: ' + JSON.stringify(extra).slice(0, 500) : '')); }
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
    API_TOKEN: '', PROBE_READ_TIMEOUT_MS: '15000',
  }), stdio: ['ignore', 'pipe', 'pipe'],
});
let serverLog = '';
server.stdout.on('data', d => { serverLog += d; });
server.stderr.on('data', d => { serverLog += d; });

let agent = null;
let agentLog = '';

async function waitReady() {
  for (let i = 0; i < 80; i++) {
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

    const g = await api('POST', '/api/groups', { name: 'e2e-group', description: 'e2e' }, auth);
    ok(g.status === 201, '创建分组', g.status);

    // 用面板创建探针服务器，指定本机假配置路径（agent 会用 --config-path 覆盖探测）
    const s = await api('POST', '/api/servers', {
      name: 'e2e-node', group_id: g.json.id, management_mode: 'probe',
      config_path: FAKE_CFG, service_name: 'haproxy',
    }, auth);
    ok(s.status === 201 && s.json.install && s.json.install.token, '创建探针服务器 + 安装 Token', s.status);
    const sid = s.json.id;
    const installToken = s.json.install.token;

    // 隔离包管理器和服务，仅模拟已安装的校验器。
    fs.writeFileSync(path.join(FAKE_CFG_DIR,'haproxy'),'#!/bin/sh\nif [ "$1" = -c ]; then exit 1; fi\necho HAProxy\n',{mode:0o755});
    // 启动真实 agent
    agent = spawn(process.execPath, [path.join(ROOT, 'agent/haproxy-agent.js'),
      '--panel', BASE, '--token', installToken, '--state', AGENT_STATE,
      '--config-path', FAKE_CFG, '--service-name', 'haproxy'],
      { env:{...process.env,PATH:FAKE_CFG_DIR+path.delimiter+process.env.PATH,HAPROXY_AGENT_AUTO_UPDATE:'0'},stdio: ['ignore', 'pipe', 'pipe'] });
    agent.stdout.on('data', d => { agentLog += d; process.stdout.write('  [agent] ' + d); });
    agent.stderr.on('data', d => { agentLog += d; process.stdout.write('  [agent!] ' + d); });

    // 等 agent 注册
    let registered = false;
    for (let i = 0; i < 60; i++) {
      await new Promise(r => setTimeout(r, 500));
      const list = await api('GET', '/api/servers', undefined, auth);
      const node = (list.json.servers || list.json || []).find(x => x.id === sid);
      if (node && node.agent_status === 'online') { registered = true; break; }
    }
    ok(registered, 'agent 注册成功并在线', agentLog.slice(-400));
    if (!registered) throw new Error('agent 未注册');

    // 自动读取现有配置
    const list2 = await api('GET', '/api/servers', undefined, auth);
    const node2 = (list2.json.servers || list2.json || []).find(x => x.id === sid);
    ok(node2 && node2.has_last_config === true, '自动读取现有 haproxy 配置已入库', node2 && { has: node2.has_last_config, at: node2.last_config_at });

    const rc = await api('GET', '/api/servers/' + sid + '/remote-config', undefined, auth);
    ok(rc.status === 200 && rc.json.content.includes('be_app'), 'remote-config 经 agent 取回原文', rc.json && String(rc.json.content).slice(0, 60));

    // diff（探针通道）
    const df = await api('GET', '/api/servers/' + sid + '/diff', undefined, auth);
    ok(df.status === 200 && df.json.mode === 'probe', 'diff 走探针通道', df.json && df.json.mode);

    // apply_config：候选校验失败，原件不变
    const grp2 = await api('PUT', '/api/groups/' + g.json.id, { template: 'global\n  daemon\n\nfrontend fe_x\n  bind *:8081\n' }, auth);
    ok(grp2.status === 200, '设置分组模板', grp2.status);

    const sy = await api('POST', '/api/servers/' + sid + '/sync', { reload: true }, auth);
    console.log('  INFO  sync 结果: ' + JSON.stringify(sy.json).slice(0, 400));
    ok(sy.status === 200 && sy.json.ok === false && sy.json.rolledBack === false && /候选配置校验失败/.test(sy.json.error), '校验失败时拒绝下发', sy.json);
    const after = fs.readFileSync(FAKE_CFG, 'utf8');
    ok(after === ORIG_CFG, '原配置未被覆盖', { len: after.length });

    // 日志
    const logs = await api('GET', '/api/logs', undefined, auth);
    ok(logs.status === 200, '同步日志已记录', logs.status);

    console.log('\n== 失败数: ' + failures);
  } catch (e) {
    failures++;
    console.log('异常: ' + e.stack);
  } finally {
    if (agent) agent.kill('SIGTERM');
    server.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 500));
    if (failures) console.log('\n--- server log ---\n' + serverLog.slice(-3000));
    process.exit(failures ? 1 : 0);
  }
})();
