#!/usr/bin/env node
/**
 * hap — HAProxy 探针 Agent 管理命令
 *
 * 用法：
 *   hap status      查看 agent / haproxy / 服务状态
 *   hap update      手动检查并更新 agent 到最新版
 *   hap uninstall   卸载 agent（不触碰 haproxy 配置与服务）
 *   hap help        显示帮助
 *
 * 卸载不会删除 /etc/haproxy/haproxy.cfg，也不会停止 haproxy.service。
 */
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const https = require('node:https');
const { execFileSync, spawnSync } = require('node:child_process');

const AGENT_REPO = process.env.HAP_AGENT_REPO || 'Y4n9JX/haproxy-panel';
const AGENT_PATH = 'agent/haproxy-agent.js';
const INSTALL_DIR = process.env.HAP_INSTALL_DIR || '/opt/haproxy-panel';
const AGENT_FILE = path.join(INSTALL_DIR, 'haproxy-agent.js');
const STATE_DIR = process.env.HAP_STATE_DIR || '/etc/haproxy-panel';
const STATE_FILE = path.join(STATE_DIR, 'agent.json');
const UNIT_NAME = process.env.HAP_SERVICE_NAME || 'haproxy-panel-agent';
const UNIT_FILE = '/etc/systemd/system/' + UNIT_NAME + '.service';
const HAP_BIN = '/usr/local/bin/hap';

function out(s) { process.stdout.write(s + '\n'); }
function fail(s) { process.stderr.write(s + '\n'); }

function has(cmd) {
  try { execFileSync('command', ['-v', cmd], { shell: '/bin/sh', stdio: 'ignore' }); return true; }
  catch { return false; }
}
function sh(cmd) {
  try { return execFileSync('/bin/sh', ['-c', cmd], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim(); }
  catch (e) { return ''; }
}
function run(cmd, args, opts) {
  return spawnSync(cmd, args || [], Object.assign({ encoding: 'utf8' }, opts || {}));
}
function systemctlExists() {
  return fs.existsSync('/run/systemd/system') || has('systemctl');
}
function unitExists() {
  return fs.existsSync(UNIT_FILE);
}
function svcActive() {
  if (!systemctlExists()) return 'unknown';
  const r = run('systemctl', ['is-active', UNIT_NAME]);
  return (r.stdout || '').trim() || 'unknown';
}
function localVer() {
  try {
    const m = fs.readFileSync(AGENT_FILE, 'utf8').match(/AGENT_VERSION\s*=\s*'([^']+)'/);
    return m ? m[1] : '';
  } catch { return ''; }
}
function parseVer(text) {
  const m = String(text || '').match(/AGENT_VERSION\s*=\s*'([^']+)'/);
  return m ? m[1] : '';
}
function cmpVer(a, b) {
  const pa = String(a || '0').split('.').map(Number);
  const pb = String(b || '0').split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0, y = pb[i] || 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}
function httpGet(url, timeoutMs) {
  return new Promise(function (resolve, reject) {
    const u = new URL(url);
    const req = https.request({
      protocol: u.protocol, hostname: u.hostname, port: u.port || 443,
      path: u.pathname + u.search, method: 'GET', timeout: timeoutMs || 30000,
      headers: { 'User-Agent': 'hap-cli', 'Accept': '*/*' },
    }, function (res) {
      if (res.statusCode && res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        res.resume();
        httpGet(res.headers.location, timeoutMs).then(resolve, reject);
        return;
      }
      const chunks = [];
      res.on('data', function (c) { chunks.push(c); });
      res.on('end', function () { resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }); });
    });
    req.on('error', reject);
    req.on('timeout', function () { req.destroy(new Error('下载超时')); });
    req.end();
  });
}
async function fetchRemoteAgent() {
  const urls = [];
  try {
    const r = await httpGet('https://api.github.com/repos/' + AGENT_REPO + '/commits?path=' + AGENT_PATH + '&per_page=1', 20000);
    const m = r.body.match(/"sha"\s*:\s*"([0-9a-f]{7,40})"/);
    if (m) urls.push('https://raw.githubusercontent.com/' + AGENT_REPO + '/' + m[1] + '/' + AGENT_PATH);
  } catch (e) { /* 忽略，走 main 兜底 */ }
  urls.push('https://raw.githubusercontent.com/' + AGENT_REPO + '/main/' + AGENT_PATH + '?v=' + Date.now());
  urls.push('https://cdn.jsdelivr.net/gh/' + AGENT_REPO + '@main/' + AGENT_PATH);
  for (const u of urls) {
    try {
      const r = await httpGet(u, 30000);
      const ver = parseVer(r.body);
      if (r.status === 200 && ver && r.body.indexOf('haproxy-agent') !== -1) return { ver, content: r.body, url: u };
    } catch (e) { /* 试下一个 */ }
  }
  return null;
}
function detectHaproxy() {
  const bin = sh('command -v haproxy');
  if (!bin) return { installed: false, version: '', bin: '' };
  const v = sh('haproxy -v 2>/dev/null | head -n1');
  return { installed: true, version: v, bin: bin };
}
function detectConfigPath() {
  const candidates = [
    '/etc/haproxy/haproxy.cfg', '/usr/local/etc/haproxy/haproxy.cfg',
    '/usr/local/etc/haproxy.cfg', '/opt/haproxy/conf/haproxy.cfg',
    '/etc/haproxy/haproxy.conf',
  ];
  for (const c of candidates) { if (fs.existsSync(c)) return c; }
  const st = readState();
  if (st && st.config_path && fs.existsSync(st.config_path)) return st.config_path;
  return '';
}
function readState() {
  try { return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')); }
  catch { return null; }
}
function isRoot() {
  return typeof process.getuid === 'function' && process.getuid() === 0;
}

// ---------- status ----------
function cmdStatus() {
  out('=== HAProxy 探针 Agent 状态 ===');
  const ver = localVer();
  out('agent 版本   : ' + (ver || '未安装'));
  out('agent 文件   : ' + AGENT_FILE + (fs.existsSync(AGENT_FILE) ? '' : ' (不存在)'));
  const st = readState();
  out('面板地址     : ' + (st && st.panel ? st.panel : '未知'));
  out('状态文件     : ' + STATE_FILE + (st ? '' : ' (不存在)'));
  out('systemd unit : ' + UNIT_NAME + (unitExists() ? ' (已安装)' : ' (未安装)'));
  out('服务状态     : ' + svcActive());
  const hp = detectHaproxy();
  out('haproxy      : ' + (hp.installed ? hp.version + '  [' + hp.bin + ']' : '未安装'));
  const cfg = detectConfigPath();
  out('配置路径     : ' + (cfg || '未找到'));
  out('');
  out('提示: hap update 更新 agent | hap uninstall 卸载 agent');
  return 0;
}

// ---------- update ----------
async function cmdUpdate() {
  if (!fs.existsSync(AGENT_FILE)) {
    fail('未检测到已安装的 agent，无法更新。请先执行安装脚本。');
    return 1;
  }
  out('正在检查最新版本…');
  let remote = null;
  try { remote = await fetchRemoteAgent(); }
  catch (e) { fail('获取远端版本失败: ' + e.message); return 1; }
  if (!remote) { fail('无法获取远端 agent（网络或 GitHub 不可达）'); return 1; }
  const cur = localVer();
  out('本地版本: ' + (cur || '未知') + ' | 远端版本: ' + remote.ver);
  const cmp = cur ? cmpVer(remote.ver, cur) : 1;
  if (cmp >= 0) await refreshCli(remote.url);
  if (cmp <= 0) {
    out('已是最新版本 (' + (cur || remote.ver) + ')，无需更新。');
    return 0;
  }
  const bak = AGENT_FILE + '.bak.' + Date.now();
  try {
    fs.copyFileSync(AGENT_FILE, bak);
    fs.writeFileSync(AGENT_FILE + '.new', remote.content, 'utf8');
    fs.renameSync(AGENT_FILE + '.new', AGENT_FILE);
    fs.chmodSync(AGENT_FILE, 0o755);
    out('已更新到 ' + remote.ver + '（备份: ' + bak + '）');
  } catch (e) {
    fail('更新失败: ' + e.message);
    return 1;
  }
  if (systemctlExists() && unitExists()) {
    run('systemctl', ['restart', UNIT_NAME]);
    const act = svcActive();
    out('服务已重启，当前状态: ' + act);
    if (act !== 'active') {
      fail('服务未成功启动，请查看: journalctl -u ' + UNIT_NAME + ' -n 50 --no-pager');
      return 1;
    }
  }
  return 0;
}

// ---------- uninstall ----------
async function confirmUninstall() {
  // The terminal handles line editing. Empty EOF cancels.
  const rl = require('node:readline').createInterface({ input: process.stdin, terminal: false });
  try {
    process.stdout.write('确认卸载? 输入 yes 继续: ');
    const answer = await new Promise((resolve, reject) => {
      rl.once('line', resolve);
      rl.once('close', () => resolve(''));
      rl.once('error', reject);
    });
    return answer.trim().toLowerCase() === 'yes';
  } finally {
    rl.close();
  }
}

async function cmdUninstall(argv) {
  const yes = argv.includes('--yes') || argv.includes('-y');
  if (!isRoot()) { fail('卸载需要 root 权限'); return 1; }
  if (!/^[a-zA-Z0-9_.@-]+$/.test(UNIT_NAME) || /^haproxy(?:\.service)?$/.test(UNIT_NAME)) {
    fail('无效的 Agent 服务名，已终止卸载。');
    return 1;
  }
  out('即将卸载 HAProxy 探针 Agent：');
  out('  - 停止并删除 systemd unit: ' + UNIT_NAME);
  out('  - 删除目录: ' + INSTALL_DIR);
  out('  - 删除目录: ' + STATE_DIR);
  out('  - 删除命令: ' + HAP_BIN);
  out('');
  out('注意：不会修改 haproxy.cfg，也不会停止 haproxy 服务。');
  if (!yes) {
    if (!process.stdin.isTTY) { fail('非交互环境请加 --yes 确认'); return 1; }
    if (!await confirmUninstall()) { out('已取消。'); return 0; }
  }
  if (unitExists()) {
    for (const action of ['stop', 'disable']) {
      const r = run('systemctl', [action, UNIT_NAME]);
      if (r.status !== 0) {
        fail('systemctl ' + action + ' 失败，已终止卸载并保留文件。' +
          (r.error?.message || r.stderr?.trim() || ''));
        return 1;
      }
    }
    run('systemctl', ['reset-failed', UNIT_NAME]);
    out('已停止并禁用服务');
    fs.unlinkSync(UNIT_FILE);
    out('已删除 systemd unit');
    if (run('systemctl', ['daemon-reload']).status !== 0) {
      fail('systemd 重新加载失败，已保留 Agent 目录和命令。');
      return 1;
    }
  }
  for (const d of [STATE_DIR, INSTALL_DIR]) {
    fs.rmSync(d, { recursive: true, force: true });
    out('已删除目录 ' + d);
  }
  fs.rmSync(HAP_BIN, { force: true });
  out('已删除 ' + HAP_BIN);
  out('');
  out('卸载完成。haproxy 配置与服务未做任何改动。');
  out('如需重装，请到面板「分组」页复制安装命令。');
  return 0;
}

// ---------- wrapper 安装 ----------
async function refreshCli(agentUrl) {
  const res = await httpGet(agentUrl.replace(AGENT_PATH, 'agent/hap.js'));
  if (res.status !== 200 || !res.body.includes('hap-cli') || /\bfs\.readSyncSync\(/.test(res.body)) {
    throw new Error('下载 hap 命令失败，已保留本地版本');
  }
  const tmp = __filename + '.new.' + process.pid + '.js';
  fs.writeFileSync(tmp, res.body, { flag: 'wx', mode: 0o755 });
  try {
    execFileSync(process.execPath, ['--check', tmp], { stdio: 'ignore' });
    fs.renameSync(tmp, __filename);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
  installWrapper();
  out('已刷新 hap 命令');
}

function installWrapper() {
  const body = [
    '#!/bin/sh',
    '# HAProxy Panel Agent 管理命令（由 install.sh 生成）',
    'exec /usr/bin/env node ' + path.join(__dirname, 'hap.js') + ' "$@"',
    '',
  ].join('\n');
  fs.writeFileSync(HAP_BIN, body, { mode: 0o755 });
  fs.chmodSync(HAP_BIN, 0o755);
}

// ---------- help ----------
function cmdHelp() {
  out('hap — HAProxy 探针 Agent 管理命令');
  out('');
  out('用法: hap <命令> [选项]');
  out('');
  out('命令:');
  out('  status              查看 agent / haproxy / 服务状态');
  out('  update              检查并更新 agent 到最新版（自动重启服务）');
  out('  uninstall [--yes]   卸载 agent（不修改 haproxy 配置，不停止 haproxy）');
  out('  help                显示本帮助');
  out('');
  out('示例:');
  out('  hap status');
  out('  hap update');
  out('  hap uninstall       # 输入 yes 并回车确认，直接回车取消');
}

async function main() {
  const argv = process.argv.slice(2);
  const cmd = (argv[0] || 'status').toLowerCase();
  switch (cmd) {
    case 'status': case 'st': return cmdStatus();
    case 'update': case 'upgrade': return await cmdUpdate();
    case 'uninstall': case 'remove': case 'rm': return cmdUninstall(argv);
    case 'help': case '-h': case '--help': return cmdHelp();
    case 'version': case '-v': case '--version': out('hap (agent ' + (localVer() || '未安装') + ')'); return 0;
    default:
      fail('未知命令: ' + cmd);
      cmdHelp();
      return 2;
  }
}

main().then(function (c) { process.exit(c || 0); }, function (e) {
  fail('执行失败: ' + (e && e.message ? e.message : e));
  process.exit(1);
});
