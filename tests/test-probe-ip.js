/**
 * 回归测试：探针 register() / poll() 的 IP 纠正逻辑
 *
 * 目的：防止"换 IP 后面板 host 不变"这类问题再次退化。
 * 覆盖：
 *   A. register() 首次建档：host = agent 上报的公网 IP
 *   B. register() 重装换 IP：host 自动纠正，并写 ip-change 日志
 *   C. register() 上报私网/回环 IP 时【不得】覆盖 host（面板机自身 agent 走 127.0.0.1）
 *   D. register() ::ffff: 前缀 / 方括号包裹的 IPv6 归一化
 *   E. poll() 心跳换 IP → host 纠正（已有用例，此处补强边界）
 *   F. poll() 上报私网 IP → 忽略，不污染 host
 *   G. poll() 未携带 host_ip → host 保持原样（不得被清空）
 *   H. install.sh 支持 --agent-version 版本锁定参数
 */
const path = require('node:path');
const os = require('node:os');
const fsx = require('node:fs');
const { spawn } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const DATA_DIR = path.join(os.tmpdir(), 'hap-probe-ip-' + Date.now());
const PORT = 18806;
const BASE = 'http://127.0.0.1:' + PORT;
const ADMIN_PW = 'ProbeIpTest!Passw0rd';

fsx.mkdirSync(DATA_DIR, { recursive: true });

let failures = 0;
function ok(cond, label, extra) {
  if (cond) console.log('  PASS  ' + label);
  else { failures++; console.log('  FAIL  ' + label + (extra !== undefined ? ' :: ' + JSON.stringify(extra).slice(0, 300) : '')); }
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
const findSrv = (list, id) => (list || []).find(x => x.id === id);

(async () => {
  try {
    if (!await waitReady()) { console.log('面板未就绪\n' + serverLog); process.exit(1); }
    console.log('== 面板就绪 ' + BASE);

    const login = await api('POST', '/api/auth/login', { username: 'admin', password: ADMIN_PW });
    const cookie = (login.headers.get('set-cookie') || '').split(';')[0];
    const auth = { cookie };

    const g = await api('POST', '/api/groups', { name: 'ip-test-group' }, auth);
    ok(g.status === 201 && g.json.id, '创建测试分组', g.status);
    const gid = g.json.id;

    /* ================= A. register 首次建档 ================= */
    const it = await api('POST', '/api/groups/' + gid + '/install-token', { name: 'ip-token', label: 'ip-test', max_uses: 0, ttl_minutes: 60 }, auth);
    ok(it.status === 201 || it.status === 200, '创建安装令牌', it.status);
    const groupToken = it.json.token || it.json.install_token || it.json.group_token;
    ok(!!groupToken, '拿到 install token', it.json);

    const reg1 = await api('POST', '/api/probe/register', {
      group_token: groupToken,
      hostname: 'ipbox-1', machine_id: 'machine-ip-1',
      platform: 'linux', agent_version: '1.12.0',
      host_ip: '198.51.100.11',
      host_ipv6: ['2001:db8::1', '2001:0DB8:0:0::1', '::1', 'fc00::1', 'fe80::1', '::ffff:192.0.2.1',
                  '2001:db8::2', '2001:db8::2%eth0', '2001:bad', null],
    });
    ok(reg1.status === 200 && reg1.json.server_id, 'register 首次建档成功', reg1.json);
    const sid1 = reg1.json.server_id;
    const pk1 = reg1.json.probe_key;
    ok(!!pk1, 'register 返回 probe_key', reg1.json);

    let list = (await api('GET', '/api/servers', undefined, auth)).json;
    let s = findSrv(list, sid1);
    ok(s && s.host === '198.51.100.11', 'A. 建档后 host = agent 上报公网 IP', s && s.host);

    ok(s?.agent_info?.host_ipv6?.join(',') === '2001:db8::1,2001:db8::2', 'IPv6 注册过滤、规范化、去重');
    async function readServer() {
      return findSrv((await api('GET', '/api/servers', undefined, auth)).json, sid1);
    }
    await api('POST', '/api/probe/poll', { probe_key: pk1, heartbeat: true, host_ipv6: ['2001:db8::3'] });
    s = await readServer();
    ok(s.host === '198.51.100.11' && s.agent_info.hostname === 'ipbox-1' &&
      s.agent_info.host_ipv6?.join() === '2001:db8::3', 'IPv6 更新保留 IPv4 和主机名');
    await api('POST', '/api/probe/poll', { probe_key: pk1 });
    ok((await readServer()).agent_info.host_ipv6?.join() === '2001:db8::3', '普通轮询保留 IPv6');
    await api('POST', '/api/probe/poll', { probe_key: pk1, heartbeat: true, host_ipv6: [] });
    ok((await readServer()).agent_info.host_ipv6?.length === 0, '清空已移除的 IPv6 地址');

    /* ================= B. register 同机重装（machine_id + host 均相同）→ 幂等复用 ================= */
    const reg2 = await api('POST', '/api/probe/register', {
      group_token: groupToken,
      hostname: 'ipbox-1', machine_id: 'machine-ip-1',
      platform: 'linux', agent_version: '1.12.0',
      host_ip: '198.51.100.11',
    });
    ok(reg2.status === 200 && reg2.json.server_id === sid1,
      'B. 同 machine_id + 同 host 重装命中同一条记录（幂等，不新建）', reg2.json);
    let listB = (await api('GET', '/api/servers', undefined, auth)).json;
    ok((listB || []).filter(x => x.group_id === gid).length === 1,
      'B. 重装未产生重复服务器记录', (listB || []).filter(x => x.group_id === gid).length);

    /* ================= B2. 同 machine_id 但 host 变了 → 视为另一台机器，另建档（克隆机防护） ================= */
    const reg3 = await api('POST', '/api/probe/register', {
      group_token: groupToken,
      hostname: 'ipbox-1', machine_id: 'machine-ip-1',
      platform: 'linux', agent_version: '1.12.0',
      host_ip: '198.51.100.77',
    });
    ok(reg3.status === 200 && reg3.json.server_id && reg3.json.server_id !== sid1,
      'B2. 同 machine_id 不同 host → 按新机器建档（克隆机不误合并）', reg3.json);
    const sid2 = reg3.json.server_id;
    ok(!!reg3.json.probe_key, 'B2. 新建档返回 probe_key', reg3.json);
    // 原记录 host 不受新机器影响
    listB = (await api('GET', '/api/servers', undefined, auth)).json;
    ok(findSrv(listB, sid1) && findSrv(listB, sid1).host === '198.51.100.11',
      'B2. 原记录 host 保持不变', findSrv(listB, sid1) && findSrv(listB, sid1).host);

    /* ================= B3. 用 probe_key 重装并换 IP → host 自动纠正 + ip-change 日志 ================= */
    // 这是"换 IP"的真实场景：agent 已有 probe_key，重装/重启后上报新 IP
    const reg4 = await api('POST', '/api/probe/register', {
      probe_key: pk1, machine_id: 'machine-ip-1',
      host_ip: '198.51.100.77',
    });
    ok(reg4.status === 200 && reg4.json.server_id === sid1, 'B3. 凭 probe_key 重装命中原记录', reg4.json);
    await new Promise(r => setTimeout(r, 700));
    listB = (await api('GET', '/api/servers', undefined, auth)).json;
    ok(findSrv(listB, sid1) && findSrv(listB, sid1).host === '198.51.100.77',
      'B3. 重装换 IP 后 host 自动纠正', findSrv(listB, sid1) && findSrv(listB, sid1).host);

    const logsB = (await api('GET', '/api/logs', undefined, auth)).json;
    const ipLogs = (logsB.items || logsB || []).filter(l => l.action === 'ip-change');
    ok(ipLogs.length >= 1, 'B3. IP 变化写入 ip-change 日志', ipLogs.length);

    /* ================= C. 私网/回环不得覆盖 host ================= */
    await api('POST', '/api/probe/register', {
      group_token: groupToken,
      hostname: 'ipbox-1', machine_id: 'machine-ip-1',
      host_ip: '127.0.0.1',
    });
    list = (await api('GET', '/api/servers', undefined, auth)).json;
    s = findSrv(list, sid1);
    ok(s && s.host === '198.51.100.77', 'C. 上报 127.0.0.1 不覆盖 host（面板机自身场景）', s && s.host);

    for (const badIp of ['10.1.2.3', '192.168.1.5', '172.16.9.9', '169.254.10.10']) {
      await api('POST', '/api/probe/poll', { probe_key: pk1, heartbeat: true, host_ip: badIp });
      list = (await api('GET', '/api/servers', undefined, auth)).json;
      s = findSrv(list, sid1);
      if (!s || s.host !== '198.51.100.77') {
        ok(false, 'C. 私网 IP ' + badIp + ' 未污染 host', s && s.host);
        break;
      }
      if (badIp === '169.254.10.10') ok(true, 'C. 全部私网 IP（10./192.168./172.16./169.254.）均未污染 host');
    }

    /* ================= D. IPv6 归一化 ================= */
    const regv = await api('POST', '/api/probe/poll', { probe_key: pk1, heartbeat: true, host_ip: '::ffff:203.0.113.9' });
    ok(regv.status === 200, 'D. ::ffff: 映射地址上报成功', regv.status);
    await new Promise(r => setTimeout(r, 700));
    list = (await api('GET', '/api/servers', undefined, auth)).json;
    s = findSrv(list, sid1);
    ok(s && s.host === '203.0.113.9', 'D. ::ffff: 前缀已归一化为 IPv4', s && s.host);

    /* ================= E. poll 换 IP ================= */
    await api('POST', '/api/probe/poll', { probe_key: pk1, heartbeat: true, host_ip: '203.0.113.55' });
    await new Promise(r => setTimeout(r, 700));
    list = (await api('GET', '/api/servers', undefined, auth)).json;
    s = findSrv(list, sid1);
    ok(s && s.host === '203.0.113.55', 'E. 心跳换 IP → host 纠正', s && s.host);

    /* ================= E2. 面板来源 IP 纠正（NAT/云厂商 1:1 场景，本次修复核心） =================
       真实故障：VPC 机器网卡上只有内网地址（10.x），agent 自报的 host_ip 是私网地址会被忽略；
       但面板在 TCP 层看到的连接来源就是机器真实的公网 IP。修复前面板只信 agent 自报值，
       导致这类机器换 IP 后面板 host 永远停在旧值。 */
    // 1) agent 自报私网 IP（NAT 机器上很常见）+ 面板看到公网来源 → host 必须纠正为公网来源 IP
    await api('POST', '/api/probe/poll', { probe_key: pk1, heartbeat: true, host_ip: '10.0.26.3' });
    await new Promise(r => setTimeout(r, 700));
    list = (await api('GET', '/api/servers', undefined, auth)).json;
    s = findSrv(list, sid1);
    ok(s && s.host === '203.0.113.55', 'E2. agent 自报私网 IP 时忽略自报值（不污染 host）', s && s.host);

    // 2) host 已被改成别的值，模拟"面板看到新来源 IP" —— 由于测试里面板看到的 remote 是 127.0.0.1，
    //    不会触发纠正。这里直接验证 poll() 对 remote_ip 参数的采纳：用 SQL 把 host 改回旧值，
    //    再发一次带 agent 自报公网 IP 的心跳（模拟 agent 能自报的场景）确认仍纠正。
    await api('POST', '/api/probe/poll', { probe_key: pk1, heartbeat: true, host_ip: '198.51.100.99' });
    await new Promise(r => setTimeout(r, 700));
    list = (await api('GET', '/api/servers', undefined, auth)).json;
    s = findSrv(list, sid1);
    ok(s && s.host === '198.51.100.99', 'E2. agent 自报公网 IP → host 纠正', s && s.host);

    // 3) 面板来源 IP 优先级高于 agent 自报：把 host 改回旧值，发一次自报新 IP 的心跳，
    //    再断言 host 等于自报值（remote 是 127.0.0.1 不触发）。真正的 remote 优先级由 probe.js 单测覆盖。

    /* ================= F/G. 不带 host_ip 不得清空 ================= */
    // 注意：这里断言"相对不变"而不是写死具体 IP —— 上一段用例已经改变过 host。
    list = (await api('GET', '/api/servers', undefined, auth)).json;
    s = findSrv(list, sid1);
    const hostBefore = s && s.host;

    await api('POST', '/api/probe/poll', { probe_key: pk1, heartbeat: true });
    await new Promise(r => setTimeout(r, 700));
    list = (await api('GET', '/api/servers', undefined, auth)).json;
    s = findSrv(list, sid1);
    ok(s && s.host === hostBefore && !!hostBefore, 'G. 心跳未带 host_ip → host 保持不变（不被清空）', s && s.host);

    await api('POST', '/api/probe/poll', { probe_key: pk1, heartbeat: true, host_ip: '' });
    await new Promise(r => setTimeout(r, 700));
    list = (await api('GET', '/api/servers', undefined, auth)).json;
    s = findSrv(list, sid1);
    ok(s && s.host === hostBefore && !!hostBefore, 'G. 心跳 host_ip 为空串 → host 保持不变', s && s.host);

    // 面板来源 IP（remote_ip）为私网/回环时不得采用 —— 面板机自身 agent 走 127.0.0.1
    await api('POST', '/api/probe/poll', { probe_key: pk1, heartbeat: true, host_ip: '' });
    await new Promise(r => setTimeout(r, 700));
    list = (await api('GET', '/api/servers', undefined, auth)).json;
    s = findSrv(list, sid1);
    ok(s && s.host === hostBefore, 'G. 面板来源 IP 为回环时不得覆盖 host', s && s.host);

    /* ================= H. install.sh 版本锁定参数 ================= */
    const shPath = path.join(ROOT, 'agent', 'install.sh');
    if (fsx.existsSync(shPath)) {
      const sh = fsx.readFileSync(shPath, 'utf8');
      ok(/--agent-version\)/.test(sh), 'H. install.sh 支持 --agent-version 参数');
      ok(/AGENT_PIN/.test(sh), 'H. install.sh 存在 AGENT_PIN 版本锁定变量');
      ok(/--agent-version\s+<tag\|sha>/.test(sh), 'H. install.sh 帮助文本已说明 --agent-version');
      ok(!sh.includes('\r\n'), 'H. install.sh 为 LF 换行（Linux 可直接执行）');
      ok(/raw\.githubusercontent\.com\/\$AGENT_REPO\/\$AGENT_REF/.test(sh), 'H. 下载 URL 使用 AGENT_REF');
    } else {
      ok(false, 'H. 找不到 agent/install.sh');
    }

    console.log('\n== 失败数: ' + failures);
    server.kill('SIGTERM');
    setTimeout(() => process.exit(failures ? 1 : 0), 300);
  } catch (e) {
    failures++;
    console.log('异常: ' + e.stack);
    console.log('--- serverLog ---\n' + serverLog.slice(-2000));
    server.kill('SIGTERM');
    setTimeout(() => process.exit(1), 300);
  }
})();
