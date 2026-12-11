/**
 * 冒烟测试：探针模式全链路
 * 用法: DATA_DIR=<隔离目录> node test/smoke.js
 * 严禁使用生产库 data/haproxy-panel.db
 */
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { spawn } = require('node:child_process');

const ROOT = path.resolve(__dirname, "..");
const DATA_DIR = process.env.DATA_DIR || path.join(os.tmpdir(), 'hap-smoke-' + Date.now());
const PORT = Number(process.env.SMOKE_PORT || 18787);
const BASE = 'http://127.0.0.1:' + PORT;
const ADMIN_PW = 'SmokeTest!Passw0rd';

fs.mkdirSync(DATA_DIR, { recursive: true });
if (fs.existsSync(path.join(DATA_DIR, 'haproxy-panel.db'))) {
  throw new Error('测试库已存在，终止以免污染');
}

let failures = 0;
function ok(cond, label, extra) {
  if (cond) { console.log('  PASS  ' + label); }
  else { failures++; console.log('  FAIL  ' + label + (extra ? ' :: ' + JSON.stringify(extra).slice(0, 400) : '')); }
}

async function api(method, p, body, headers) {
  const res = await fetch(BASE + p, {
    method,
    headers: Object.assign(body ? { 'Content-Type': 'application/json' } : {}, headers || {}),
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, headers: res.headers };
}

const server = spawn(process.execPath, [path.join(ROOT, 'src/server.js')], {
  env: Object.assign({}, process.env, {
    DATA_DIR, PORT: String(PORT),
    ADMIN_USER: 'admin', ADMIN_PASSWORD: ADMIN_PW,
    API_TOKEN: 'smoke-api-token',
    SESSION_TTL_HOURS: '1',
  }),
  stdio: ['ignore', 'pipe', 'pipe'],
});
let serverLog = '';
server.stdout.on('data', d => { serverLog += d; });
server.stderr.on('data', d => { serverLog += d; });

async function waitReady() {
  for (let i = 0; i < 60; i++) {
    try {
      const r = await api('GET', '/api/auth/me');
      if (r.status < 500) return true;
    } catch {}
    await new Promise(r => setTimeout(r, 200));
  }
  return false;
}

(async () => {
  try {
    if (!await waitReady()) { console.log('面板未就绪\n' + serverLog); process.exit(1); }
    console.log('== 面板已启动，数据目录: ' + DATA_DIR);

    // 1. 登录
    const login = await api('POST', '/api/auth/login', { username: 'admin', password: ADMIN_PW });
    ok(login.status === 200 && login.json && login.json.user, '登录成功', login);
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    ok(!!cookie, '返回会话 Cookie');
    const auth = { Cookie: cookie };

    // 2. 错误密码被拒
    const bad = await api('POST', '/api/auth/login', { username: 'admin', password: 'wrong' });
    ok(bad.status === 401 || bad.status === 400, '错误密码被拒绝', bad);

    // 3. 未登录访问受保护接口
    const anon = await api('GET', '/api/servers');
    ok(anon.status === 401 || anon.status === 403, '未登录访问 /api/servers 被拦截', anon);

    // 4. Bearer Token 可用
    const bearer = await api('GET', '/api/servers', undefined, { Authorization: 'Bearer smoke-api-token' });
    ok(bearer.status === 200, 'Bearer API Token 访问正常', bearer);

    // 5. 创建分组
    const g = await api('POST', '/api/groups', { name: 'smoke-group', description: 't' }, auth);
    ok(g.status === 201 && g.json.id, '创建分组', g);
    const gid = g.json.id;

    // 6. 创建探针模式服务器（不带 SSH 信息）
    const s = await api('POST', '/api/servers', {
      name: 'probe-node-1', group_id: gid, management_mode: 'probe',
      config_path: '/tmp/smoke-haproxy.cfg', service_name: 'haproxy',
    }, auth);
    ok(s.status === 201, '创建探针服务器', s);
    ok(s.json && s.json.management_mode === 'probe', '管理模式为 probe', s.json);
    ok(s.json && s.json.install && s.json.install.token, '返回一次性安装 Token', s.json && s.json.install);
    const sid = s.json.id;
    const installToken = s.json.install.token;

    // 7. 无效 token 注册失败
    const badReg = await api('POST', '/api/probe/register', { install_token: 'deadbeef', hostname: 'x' });
    ok(badReg.status === 401, '无效安装 Token 注册被拒', badReg);

    // 8. 用安装 Token 注册并上报现有配置
    const CFG = 'global\n  daemon\n  maxconn 4096\n\ndefaults\n  mode http\n  timeout connect 5s\n\nfrontend fe_http\n  bind *:80\n  default_backend be_app\n\nbackend be_app\n  server app1 127.0.0.1:8080 check\n';
    const reg = await api('POST', '/api/probe/register', {
      install_token: installToken, hostname: 'smoke-host', platform: 'linux',
      agent_version: '1.0.0', config_path: '/tmp/smoke-haproxy.cfg',
      service_name: 'haproxy', config_content: CFG,
    });
    ok(reg.status === 200 && reg.json.probe_key, '注册成功并返回 probe_key', reg);
    ok(reg.json && reg.json.config_stored === true, '配置已入库', reg.json);
    const probeKey = reg.json.probe_key;

    // 9. 安装 Token 重放（同服务器）必须幂等成功 —— 否则首次响应丢包后重跑必然 401
    const reReg = await api('POST', '/api/probe/register', { install_token: installToken, hostname: 'smoke-host' });
    ok(reReg.status === 200 && reReg.json.probe_key === probeKey,
      '安装 Token 同服务器重放幂等', reReg);
    // 9b. 另一个（不存在/过期）的 token 仍必须被拒
    const badReg2 = await api('POST', '/api/probe/register', { install_token: 'deadbeef' + '0'.repeat(40), hostname: 'x' });
    ok(badReg2.status === 401, '无效安装 Token 被拒', badReg2);

    // 10. 服务器列表显示 agent 状态
    const list = await api('GET', '/api/servers', undefined, auth);
    const node = (list.json.servers || list.json || []).find(x => x.id === sid);
    ok(node && node.agent_status === 'online', 'Agent 状态为 online', node);
    ok(node && node.has_last_config === true, 'last_config 已保存(标记)', node);

    // 11. Agent 轮询取任务
    const poll = await api('POST', '/api/probe/poll', { probe_key: probeKey });
    ok(poll.status === 200 && poll.json && poll.json.ok === true && Array.isArray(poll.json.tasks), 'poll 正常', poll);

    // 12. 无效 probe_key 不能 poll
    const badPoll = await api('POST', '/api/probe/poll', { probe_key: 'nope' });
    ok(badPoll.status === 401, '无效 probe_key poll 被拒', badPoll);

    // 13. remote-config（探针离线时应降级返回 last_config，不 500、不长时间阻塞）
    const t0 = Date.now();
    const rc = await api('GET', '/api/servers/' + sid + '/remote-config', undefined, auth);
    const elapsed = Date.now() - t0;
    ok(rc.status === 200, 'remote-config 调用返回 200', rc);
    ok(rc.json && typeof rc.json.content === 'string' && rc.json.content.includes('be_app'),
       'remote-config 返回已入库的现有配置', rc.json && String(rc.json.content).slice(0, 80));
    console.log('  INFO  remote-config 用时 ' + elapsed + 'ms: ' + JSON.stringify(rc.json).slice(0, 160));

    // 14. probe-key 管理员接口
    const pk = await api('GET', '/api/servers/' + sid + '/probe-key', undefined, auth);
    ok(pk.status === 200 && pk.json.probe_key === probeKey, 'probe-key 接口一致', pk);

    // 15. install-token 重新生成
    const it = await api('POST', '/api/servers/' + sid + '/install-token', { panel_url: BASE, ttl_minutes: 10 }, auth);
    ok(it.status === 200 && it.json.token && it.json.token !== installToken, '重新生成安装 Token', it);

    // 16. 同步日志存在
    const logs = await api('GET', '/api/logs', undefined, auth);
    ok(logs.status === 200, '日志接口正常', logs);


    // 17. 分组批量装机：一条组令牌，多台机器自动建档
    const gt = await api('POST', '/api/groups/' + gid + '/install-token',
      { panel_url: BASE, ttl_minutes: 60, max_uses: 0, label: '批量装机测试' }, auth);
    ok(gt.status === 200 && gt.json && gt.json.token, '生成组批量安装 Token', gt);

    const reg1 = await api('POST', '/api/probe/register', {
      group_token: gt.json.token,
      hostname: 'node-a',
      machine_id: 'machine-aaa',
      host_ip: '1.1.1.1',
      config_content: 'global\n  daemon\n',
    });
    ok(reg1.status === 200 && reg1.json.ok === true, '组令牌注册成功', reg1);
    ok(reg1.json && reg1.json.registered_via === 'group_token', '注册方式标记为 group_token', reg1.json);
    ok(reg1.json && reg1.json.group_id === gid, '自动归入指定分组', reg1.json);

    const reg2 = await api('POST', '/api/probe/register', {
      group_token: gt.json.token,
      hostname: 'node-b',
      machine_id: 'machine-bbb',
      host_ip: '2.2.2.2',
      config_content: 'global\n  daemon\n',
    });
    ok(reg2.status === 200 && reg2.json.server_id !== reg1.json.server_id, '同组第二台机器独立建档', reg2);

    // 重装幂等：同一 machine_id 不应重复建档
    const reg1again = await api('POST', '/api/probe/register', {
      group_token: gt.json.token,
      hostname: 'node-a-renamed',
      machine_id: 'machine-aaa',
      host_ip: '1.1.1.1',
    });
    ok(reg1again.status === 200 && reg1again.json.server_id === reg1.json.server_id, '同 machine_id 重装不重复建档', reg1again);

    const srvList = await api('GET', '/api/servers?group_id=' + gid, undefined, auth);
    const inGroup = (srvList.json && srvList.json.servers ? srvList.json.servers : srvList.json || [])
      .filter(s => s.group_id === gid);
    ok(inGroup.length >= 2, '分组内已自动建档多台服务器', { count: inGroup.length });
    ok(inGroup.some(s => s.name === 'node-a'), '服务器名取自 hostname', inGroup.map(s => s.name));
    ok(inGroup.some(s => s.host === '1.1.1.1'), '自动记录主机 IP', inGroup.map(s => s.host));

    const gtList = await api('GET', '/api/groups/' + gid + '/install-tokens', undefined, auth);
    ok(gtList.status === 200 && gtList.json && Array.isArray(gtList.json.tokens), '组令牌列表可查', gtList.json);
    ok(!(gtList.json.tokens || []).some(t => t.token), '列表不泄露明文令牌', gtList.json.tokens);

    console.log('\n== 失败数: ' + failures);
  } catch (e) {
    failures++;
    console.log('异常: ' + e.stack);
  } finally {
    server.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 300));
    if (failures) {
      console.log('\n--- server log ---\n' + serverLog.slice(-3000));
    }
    console.log('\n测试库保留于: ' + DATA_DIR);
    process.exit(failures ? 1 : 0);
  }
})();
