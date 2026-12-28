#!/usr/bin/env node
/**
 * HAProxy 探针 Agent（独立发布，零 npm 依赖，仅需 Node.js >= 18）
 *
 * 运行方式：
 *   node haproxy-agent.js --panel http://panel:8787 --token <INSTALL_TOKEN>
 *   node haproxy-agent.js --panel http://panel:8787 --key <PROBE_KEY>
 *
 * 行为：
 *   1. 首次启动用一次性 install_token 向面板注册，换取正式 probe_key 并落盘；
 *   2. 自动探测本机现有 haproxy 配置文件路径，把全文回传给面板（= 自动读取现成配置）；
 *   3. 周期心跳 + 轮询任务：
 *        read_config  -> 回传当前配置全文与语法校验结果
 *        apply_config -> 备份 -> 写入 -> haproxy -c 校验 -> 失败回滚 -> reload
 *
 * 安全约定：
 *   - 绝不打印 probe_key / install_token / API Token；
 *   - 未经中心面板下发任务，绝不修改本机 haproxy 配置。
 */
'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const net = require('node:net');
const { execFile, execFileSync } = require('node:child_process');

const AGENT_VERSION = '1.22.1';
const HAP_PATH = 'agent/hap.js';
const DEFAULT_STATE_DIR = '/etc/haproxy-panel';
const POLL_INTERVAL_MS = 5000;
const DEFAULT_CONFIG_PATHS = [
  '/etc/haproxy/haproxy.cfg',
  '/usr/local/etc/haproxy/haproxy.cfg',
  '/usr/local/etc/haproxy.cfg',
  '/opt/haproxy/conf/haproxy.cfg',
  '/etc/haproxy/haproxy.conf',
];

// ---------- 参数 ----------
function parseArgs(argv) {
  const out = { panel: '', token: '', groupToken: '', key: '', state: process.env.AGENT_STATE_DIR || DEFAULT_STATE_DIR, configPath: '', serviceName: '' };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    const next = () => (i + 1 < argv.length ? argv[++i] : '');
    if (a === '--panel' || a === '-p') out.panel = next();
    else if (a === '--token' || a === '-t') out.token = next();
    else if (a === '--group-token' || a === '-g') out.groupToken = next();
    else if (a === '--key' || a === '-k') out.key = next();
    else if (a === '--state') out.state = next();
    else if (a === '--config-path' || a === '-c') out.configPath = next();
    else if (a === '--service-name' || a === '-s') out.serviceName = next();
    else if (a === '--version' || a === '-v') out.version = true;
    else if (a === '--help' || a === '-h') out.help = true;
  }
  return out;
}

// Local destination counters, shared by IPv4, IPv6 and dual-stack binds.
function workerPid(text) {
  return text.match(/^Pid:\s*(\d+)/m)?.[1] || '';
}
function parseDestinationStats(text) {
  const header = text.match(/^# table: hp_panel_dst443, type: ipv6, size:(\d+), used:(\d+)/m);
  if (!header) return { status: 'disabled' };
  const rows = [];
  for (const line of text.split('\n')) {
    const match = line.match(/\bkey=(\S+).*?\bbytes_in_cnt=(\d+).*?\bbytes_out_cnt=(\d+)/);
    if (!match) continue;
    const ip = match[1].replace(/^::ffff:(?=\d+\.)/i,'');
    const family = require('node:net').isIP(ip);
    if (!family) continue;
    rows.push({ ip, family, in_bytes: Number(match[2]), out_bytes: Number(match[3]) });
  }
  if (rows.length !== Number(header[2])) return { status:'incomplete' };
  return { status: rows.length >= Number(header[1]) ? 'full' : 'ok', pid: workerPid(text), rows };
}

function readDestinationStats(endpoint) {
  return new Promise(resolve => {
    const socket = net.createConnection(endpoint);
    let text = '';
    const timer = setTimeout(() => finish({ status:'error' }), 2500);
    function finish(value) {
      clearTimeout(timer);
      socket.destroy();
      resolve(value);
    }
    socket.setEncoding('utf8');
    socket.on('connect', () => socket.write('show info;show table hp_panel_dst443\n'));
    socket.on('data', chunk => {
      text += chunk;
      if (text.length > 2 * 1024 * 1024) finish({ status:'incomplete' });
    });
    socket.on('end', () => finish(parseDestinationStats(text)));
    socket.on('error', () => finish({ status:'error' }));
  });
}

// Report assigned global unicast addresses independently of HAProxy activity.
function detectHostIPv6() {
  let interfaces;
  try { interfaces = os.networkInterfaces(); }
  catch { return undefined; } // A failed read must not clear the last good list.
  const addresses = new Set();
  for (const entries of Object.values(interfaces || {})) {
    for (const { address, internal, family } of entries || []) {
      if (internal || (family !== 'IPv6' && family !== 6)) continue;
      if (/^[23][0-9a-f]{3}:/i.test(address) && require('node:net').isIPv6(address)) {
        addresses.add(address.toLowerCase());
      }
    }
  }
  return [...addresses].sort();
}

// Classify frontend and backend counters by the configured listener and routes.
// HAProxy combines counters for mixed ports and shared backends. Exclude those
// counters rather than attributing unrelated traffic to the 443 listener.
function traffic443(frontends, backends, config) {
  const listeners = new Map();
  let current;
  for (const raw of String(config || '').split('\n')) {
    const line = raw.split('#')[0].trim();
    const section = line.match(/^(frontend|listen|global|defaults|backend|peers|resolvers|userlist|program|cache|ring|mailers|log-forward)(?:\s+(\S+))?(?:\s|$)/i);
    if (section) {
      current = null;
      if (/^(frontend|listen)$/i.test(section[1]) && section[2]) {
        current = {tls:false, other:false, targets:new Set(), dynamic:false};
        if (/^listen$/i.test(section[1])) current.targets.add(section[2]);
        listeners.set(section[2],current);
      }
      continue;
    }
    if (!current) continue;
    const bind = line.match(/^bind\s+(\S+)/i);
    if (bind) for (const addr of bind[1].split(',')) {
      const m = addr.match(/:(\d+)(?:-(\d+))?$/);
      if (m && +m[1]<=443 && +(m[2]||m[1])>=443) current.tls=true;
      if (!m || +m[1]!==443 || +(m[2]||m[1])!==443) current.other=true;
    }
    const route = line.match(/^(?:use_backend|default_backend)\s+(\S+)/i);
    if (route) {
      if (route[1].includes('%')) current.dynamic=true;
      else current.targets.add(route[1]);
    }
  }
  const active=new Set(frontends.map(f=>f.name));
  const wanted=new Set(), unrelated=new Set(), names=new Set();
  let mixed=false, dynamic=false, missing=false;
  for (const [name,l] of listeners) {
    const selected=l.tls && !l.other && active.has(name);
    if (l.tls && l.other) mixed=true;
    if (l.tls && !active.has(name)) missing=true;
    if (selected) names.add(name);
    if (l.dynamic) dynamic=true;
    for (const target of l.targets) (selected?wanted:unrelated).add(target);
  }
  const fe=frontends.filter(f=>names.has(f.name));
  const be=backends.filter(b=>wanted.has(b.name) && !unrelated.has(b.name));
  const sum=(list,k)=>list.reduce((n,row)=>n+row[k],0);
  const entrance_status=!fe.length?'unknown':mixed||missing?'partial':'exact';
  const backend_status=!be.length?'unknown':dynamic||be.length!==wanted.size||entrance_status!=='exact'?'partial':'exact';
  return {frontend_name:[...names].sort().join(', '), entrance_status,backend_status,
    backend_names:be.map(b=>b.name).sort(),
    in_bytes:sum(fe,'bin'),out_bytes:sum(fe,'bout'),sessions:sum(fe,'stot'),current_sessions:sum(fe,'scur'),
    backend_in_bytes:sum(be,'bin'),backend_out_bytes:sum(be,'bout')};
}

// Each file is a durable snapshot plus the deltas since the previous sample.
// Keep the last acknowledged snapshot as the next baseline across Agent restarts.
function trafficQueue(root, owner) {
  const zlib = require('node:zlib');
  const dir = path.join(root,'traffic',crypto.createHash('sha256').update(owner).digest('hex').slice(0,24));
  fs.mkdirSync(dir,{recursive:true,mode:0o700});
  const files=fs.readdirSync(dir).filter(f=>/^\d{16}\.gz$/.test(f)).sort();
  // 只有内容损坏才隔离文件。权限、磁盘等 I/O 错误保留原件等待重试。
  function read(index) {
    const name=files[index], file=path.join(dir,name);
    const bytes=fs.readFileSync(file);
    try {
      const event=JSON.parse(zlib.gunzipSync(bytes));
      if (!Number.isSafeInteger(event?.seq) || event.seq<=0 || event.seq!==Number(name.slice(0,16)) ||
          !Number.isFinite(Date.parse(event.ts)) || !event.stats || typeof event.stats!=='object' ||
          Array.isArray(event.stats) || event.stats.ok===false) throw Error('采样内容无效');
      return event;
    } catch(e) {
      fs.renameSync(file,file+'.corrupt.'+Date.now());
      files.splice(index,1);
      console.error('[traffic] 已隔离损坏的采样文件',name,e.message);
      return null;
    }
  }
  let last=null;
  while (files.length && !last) last=read(files.length-1);
  let sending=false, acknowledged=null;
  function discard() {
    fs.unlinkSync(path.join(dir,files[0]));
    files.shift();
  }
  function append(stats,reason) {
    const prev=last?.stats;
    const seq=Math.max(Date.now(),(last?.seq||0)+1);
    const oldPid=prev?.haproxy_pid || prev?.destinations?.pid;
    const pid=stats.haproxy_pid || stats.destinations?.pid;
    const changed=oldPid && pid && oldPid!==pid;
    const delta={};
    for (const k of ['in_bytes','out_bytes','backend_in_bytes','backend_out_bytes']) {
      delta[k]=!prev?null:changed||stats[k]<prev[k]?stats[k]:stats[k]-prev[k];
    }
    const event={seq,ts:new Date().toISOString(),reason,stats,delta};
    const name=String(seq).padStart(16,'0')+'.gz';
    const file=path.join(dir,name);
    const fd=fs.openSync(file+'.tmp','w',0o600);
    try { fs.writeFileSync(fd,zlib.gzipSync(JSON.stringify(event))); fs.fsyncSync(fd); }
    finally { fs.closeSync(fd); }
    fs.renameSync(file+'.tmp',file);
    files.push(name);
    last=event;
    // Bound disk use on long outages, retaining the latest cumulative baseline.
    while(files.length>11520) discard();
    return event;
  }
  async function drain(send) {
    if(sending) return;
    sending=true;
    try {
      while(files.length) {
        const name=files[0];
        if(name===acknowledged) {
          if(files.length===1) return;
          discard();
          continue;
        }
        const event=read(0);
        if (!event) continue;
        const reply=await send(event);
        if(reply?.ack!==event.seq) return;
        acknowledged=name;
      }
    } finally { sending=false; }
  }
  return {append,drain};
}

if (require.main !== module) {
  module.exports = { parseStatCsv, serverQuality, qualityWindow, startHaproxy, workerPid, parseDestinationStats, readDestinationStats, readStatUnix, readStatTcp, detectHostIPv6, traffic443, trafficQueue, handleTask };
  return;
}

const args = parseArgs(process.argv);
if (args.help || args.version) {
  console.log('haproxy-agent ' + AGENT_VERSION);
  console.log('usage: haproxy-agent --panel <url> [--token <install_token> | --group-token <group_token> | --key <probe_key>] [--state <dir>] [--config-path <path>] [--service-name <name>]');
  process.exit(0);
}

const STATE_DIR = args.state;
const STATE_FILE = path.join(STATE_DIR, 'agent.json');
const PANEL = (args.panel || process.env.PANEL_URL || '').replace(/\/+$/, '');
if (!PANEL) {
  console.error('[agent] 缺少 --panel 参数');
  process.exit(2);
}

// ---------- 日志（绝不输出敏感信息） ----------
const REDACT = /(probe_key|install_token|token|password|secret|key)=([^\s&"']+)/gi;
function log(...args) {
  const ts = new Date().toISOString();
  const msg = args.map(a => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ');
  console.log('[' + ts + '] ' + msg.replace(REDACT, '$1=***'));
}
function err(...args) {
  const ts = new Date().toISOString();
  const msg = args.map(a => (typeof a === 'string' ? a : JSON.stringify(a))).join(' ');
  console.error('[' + ts + '] ' + msg.replace(REDACT, '$1=***'));
}

// ---------- 状态持久化 ----------
function loadState() {
  try {
    return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
  } catch {
    return {};
  }
}
function saveState(st) {
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 });
    fs.writeFileSync(STATE_FILE, JSON.stringify(st, null, 2), { mode: 0o600 });
  } catch (e) {
    err('保存状态失败:', e.message);
  }
}
const state = loadState();
// 关键：命令行显式给出的令牌（一次性 Token / 组令牌）优先级高于 state 中残留的 probe_key。
// 否则旧机器重装时会带着上一次的 probe_key 去注册，导致新令牌被忽略、配置上报到别的机器上。
const explicitToken = String(args.groupToken || args.token || '').trim();
let probeKey = explicitToken ? '' : (state.probe_key || args.key || '');
if (!probeKey && !explicitToken) {
  err('没有可用的 probe_key，请使用 --token <install_token>、--group-token <group_token> 或 --key <probe_key>');
  process.exit(2);
}

// ---------- HTTP 客户端（零依赖） ----------
// Node >= 19 默认开启 HTTP keep-alive 连接复用，而面板端 Node 默认 5s 就关闭空闲连接，
// agent 复用「已被服务端关闭」的 socket 时会抛 socket hang up（表现为该机状态/流量为空）。
// 这里显式关闭连接复用，并对瞬时网络错误做退避重试。
const HTTP_AGENT = new (require('node:http').Agent)({ keepAlive: false, maxSockets: 4 });
const HTTPS_AGENT = new (require('node:https').Agent)({ keepAlive: false, maxSockets: 4 });

// 可重试的瞬时错误（连接被断开、超时等）；HTTP 4xx/5xx 属于业务错误，不重试。
const TRANSIENT_CODES = new Set([
  'ECONNRESET', 'ECONNREFUSED', 'ECONNABORTED', 'EPIPE', 'ETIMEDOUT',
  'EHOSTUNREACH', 'ENETUNREACH', 'ENETDOWN', 'EAI_AGAIN',
]);
const TRANSIENT_MSGS = ['socket hang up', '请求超时', 'socket closed', 'premature close', 'connection reset'];

function isTransient(err) {
  if (!err) return false;
  if (err.code && TRANSIENT_CODES.has(err.code)) return true;
  const msg = String(err.message || '');
  return TRANSIENT_MSGS.some(function (t) { return msg.indexOf(t) >= 0; });
}

function sleep(ms) {
  return new Promise(function (r) { setTimeout(r, ms); });
}

function requestOnce(method, urlPath, bodyObj, extraHeaders) {
  return new Promise(function (resolve, reject) {
    let u;
    try { u = new URL(urlPath, PANEL); } catch (e) { return reject(e); }
    const data = bodyObj === undefined ? null : Buffer.from(JSON.stringify(bodyObj), 'utf8');
    const headers = Object.assign({ 'User-Agent': 'haproxy-agent/' + AGENT_VERSION }, extraHeaders || {});
    if (data) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = data.length;
    }
    const isHttps = u.protocol === 'https:';
    const mod = isHttps ? require('node:https') : require('node:http');
    const req = mod.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port || (isHttps ? 443 : 80),
        path: u.pathname + u.search,
        method,
        headers,
        timeout: 60000,
        rejectUnauthorized: false,
        agent: isHttps ? HTTPS_AGENT : HTTP_AGENT,
      },
      res => {
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try { json = JSON.parse(text); } catch (e) { /* 非 JSON */ }
          if (res.statusCode >= 200 && res.statusCode < 300) return resolve(json);
          const e = new Error('HTTP ' + res.statusCode + ' ' + (json && json.error ? json.error : text.slice(0, 200)));
          e.status = res.statusCode;
          e.payload = json;
          reject(e);
        });
      }
    );
    req.on('error', reject);
    req.on('timeout', () => { req.destroy(Object.assign(new Error('请求超时'), { code: 'ETIMEDOUT' })); });
    if (data) req.write(data);
    req.end();
  });
}

// 对瞬时网络错误做指数退避重试，避免单次 socket 抖动直接导致上报/任务失败。
async function request(method, urlPath, bodyObj, extraHeaders) {
  const maxAttempts = 3;
  let lastErr = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await requestOnce(method, urlPath, bodyObj, extraHeaders);
    } catch (e) {
      lastErr = e;
      if (!isTransient(e) || attempt === maxAttempts) throw e;
      const wait = 1000 * Math.pow(2, attempt - 1);
      err('请求失败（' + e.message + '），' + wait + 'ms 后重试 ' + attempt + '/' + maxAttempts);
      await sleep(wait);
    }
  }
  throw lastErr;
}
// ---------- 本机 haproxy 探测 ----------
function fileExists(p) {
  try { return fs.statSync(p).isFile(); } catch { return false; }
}

function detectConfigPath() {
  // 显式指定优先于自动探测
  if (args.configPath) return args.configPath;
  if (state.config_path && fileExists(state.config_path)) return state.config_path;
  for (const p of DEFAULT_CONFIG_PATHS) {
    if (fileExists(p)) return p;
  }
  // systemd ExecStart
  try {
    const out = execFileSync('sh', ['-c', 'systemctl cat haproxy 2>/dev/null || cat /lib/systemd/system/haproxy.service /etc/systemd/system/haproxy.service 2>/dev/null'], { encoding: 'utf8' });
    const m = out.match(/ExecStart=[^\s]*\s+.*?-f\s+(\S+)/);
    if (m && fileExists(m[1])) return m[1];
    const m2 = out.match(/-f\s+(\S+)/);
    if (m2 && fileExists(m2[1])) return m2[1];
  } catch { /* ignore */ }
  // 运行中的进程命令行
  try {
    const out = execFileSync('sh', ['-c', "ps -eo args 2>/dev/null | grep '[h]aproxy' | head -n 5"], { encoding: 'utf8' });
    const m = out.match(/-f\s+(\S+)/);
    if (m && fileExists(m[1])) return m[1];
  } catch { /* ignore */ }
  return DEFAULT_CONFIG_PATHS[0];
}

function detectServiceName() {
  if (args.serviceName) return args.serviceName;
  if (state.service_name) return state.service_name;
  try {
    const out = execFileSync('sh', ['-c', 'systemctl list-unit-files --type=service --no-legend 2>/dev/null | awk "{print \$1}" | grep -E "^haproxy(\\.service)?$" | head -n 1'], { encoding: 'utf8' });
    const line = (out || '').trim().split('\n')[0].trim();
    if (/^[A-Za-z0-9_.@-]+$/.test(line)) return line;
  } catch { /* ignore */ }
  return 'haproxy';
}


async function startHaproxy(payload={}, ops={}) {
  const check=ops.check || checkSyntax, run=ops.run || runCmd, state=ops.state || haproxyServiceActive;
  const svc = payload.service_name || 'haproxy';
  const cfgPath = payload.config_path || '/etc/haproxy/haproxy.cfg';
  const syntax = check(cfgPath);
  if (!syntax.ok) throw Error('HAProxy 配置校验失败，未启动服务：' + syntax.output);
  const start = await run('systemctl enable --now ' + svc + ' 2>&1', 30000);
  const serviceState = state(svc);
  if (!start.ok || serviceState !== 'active') throw Error('HAProxy 启动失败：' + String(start.output || serviceState || '服务未进入 active').slice(0, 800));
  return { started:true, service_name:svc, service_state:serviceState, message:'配置校验通过，HAProxy 已启动并设为开机自启' };
}
function haproxyVersion() {
  try { return execFileSync('haproxy', ['-v'], { encoding: 'utf8', timeout: 8000 }).split('\n')[0].trim(); }
  catch { return ''; }
}

/** 检测本机是否安装了 haproxy（用于面板显示与安装引导） */
function haproxyInstalled() {
  try { execFileSync('sh', ['-c', 'command -v haproxy >/dev/null 2>&1'], { stdio: 'ignore', timeout: 3000 }); return true; }
  catch { return false; }
}

/** haproxy 服务是否存在（已安装但未运行/未建 unit 的情况） */
function haproxyServiceActive(svc) {
  try {
    const out = execFileSync('sh', ['-c', 'systemctl is-active ' + svc + ' 2>/dev/null || true'], { encoding: 'utf8', timeout: 5000 }).trim();
    return out;
  } catch { return ''; }
}

function readConfig(cfgPath) {
  try {
    const s = fs.readFileSync(cfgPath, 'utf8');
    return { ok: true, content: s };
  } catch (e) {
    return { ok: false, content: '', error: e.message };
  }
}

/** haproxy -c -f <file> 语法校验 */
function checkSyntax(cfgPath) {
  try {
    const out = execFileSync('haproxy', ['-c', '-f', cfgPath], { encoding: 'utf8', timeout: 25000, stdio: ['ignore', 'pipe', 'pipe'] });
    return { ok: true, output: (out || '').trim() };
  } catch (e) {
    const msg = ((e.stdout || '') + (e.stderr || '')).trim();
    return { ok: false, output: msg || String(e.message || e) };
  }
}

function runCmd(cmd, timeoutMs) {
  return new Promise(resolve => {
    // Linux/macOS 用 /bin/sh；Windows 用 cmd.exe（便于在 Windows 上做本地调试/自测）
    const isWin = process.platform === 'win32';
    const file = isWin ? process.env.COMSPEC || 'cmd.exe' : '/bin/sh';
    const argv = isWin ? ['/c', cmd] : ['-c', cmd];
    execFile(file, argv, { timeout: timeoutMs || 60000 }, (e, stdout, stderr) => {
      resolve({ ok: !e, output: ((stdout || '') + (stderr || '')).trim(), code: e ? (e.code == null ? 1 : e.code) : 0 });
    });
  });
}

// 配置下发只允许平滑重载。失败时由调用方还原文件并报告错误。
async function reloadHaproxyGraceful(serviceName, customCmd) {
  if (customCmd) {
    const r = await runCmd(customCmd);
    return { ok: r.ok, message: r.output || (r.ok ? '自定义 reload 命令执行成功' : '自定义 reload 命令执行失败') };
  }
  const svc = serviceName || 'haproxy';
  try {
    const hasSystemd = await runCmd('command -v systemctl >/dev/null 2>&1 && systemctl cat ' + svc + ' >/dev/null 2>&1 && echo yes', 10000);
    if (hasSystemd.ok && hasSystemd.output.includes('yes')) {
      const r = await runCmd('systemctl reload ' + svc + ' 2>&1');
      if (r.ok) return { ok: true, message: 'systemctl reload ' + svc + ' 完成（平滑重载，不断开现有连接）' };
      return { ok: false, message: 'systemctl reload 失败: ' + String(r.output || '').slice(0, 200) };
    }
  } catch { /* ignore */ }
  try {
    const hasInit = await runCmd('test -x /etc/init.d/' + svc + ' && echo yes', 5000);
    if (hasInit.ok && hasInit.output.includes('yes')) {
      const r = await runCmd('/etc/init.d/' + svc + ' reload 2>&1');
      if (r.ok) return { ok: true, message: '/etc/init.d/' + svc + ' reload 完成（平滑重载）' };
      return { ok: false, message: '/etc/init.d reload 失败: ' + String(r.output || '').slice(0, 200) };
    }
  } catch { /* ignore */ }
  try {
    const hasRcm = await runCmd('command -v rc-service >/dev/null 2>&1 && echo yes', 5000);
    if (hasRcm.ok && hasRcm.output.includes('yes')) {
      const r = await runCmd('rc-service ' + svc + ' reload 2>&1');
      if (r.ok) return { ok: true, message: 'rc-service ' + svc + ' reload 完成（平滑重载）' };
      return { ok: false, message: 'rc-service reload 失败: ' + String(r.output || '').slice(0, 200) };
    }
  } catch { /* ignore */ }
  return { ok: false, message: '该服务不支持 reload（systemd / init.d / rc-service 均无 reload 能力）' };
}

/**
 * 卸载 haproxy（面板「卸载 HAProxy」按钮）。
 *
 * 安全约定：
 *   1. 先停用并 disable 服务，避免残留进程占着 443 端口；
 *   2. 卸载前把 /etc/haproxy 整个目录备份到 /opt/haproxy-panel/backup/，
 *      配置文件与证书绝不主动删除（apt remove 也会保留 /etc 下的配置）；
 *   3. 不动 agent 自身（agent 是独立的 node 服务，不依赖 haproxy）。
 */
async function uninstallHaproxy() {
  const svc = detectServiceName();
  const wasInstalled = haproxyInstalled();
  if (!wasInstalled) {
    return { ok: true, installed: false, action: 'uninstall', message: 'haproxy 本就未安装，无需卸载', version: '', service_state: '' };
  }
  const version = haproxyVersion();

  // 1) 备份配置目录（保险）
  let backupDir = '';
  try {
    const ts = new Date().toISOString().replace(/[:.]/g, '-');
    backupDir = path.join(STATE_DIR, 'backup', 'haproxy-' + ts);
    fs.mkdirSync(backupDir, { recursive: true, mode: 0o700 });
    if (fs.existsSync('/etc/haproxy')) {
      fs.cpSync('/etc/haproxy', path.join(backupDir, 'haproxy'), { recursive: true });
    }
  } catch (e) { /* 备份失败不阻断卸载 */ }

  log('正在卸载 haproxy…');
  // 2) 停用服务
  let stopMsg = '';
  try {
    const r = await runCmd('systemctl stop ' + svc + ' 2>&1; systemctl disable ' + svc + ' 2>&1; ' +
      '/etc/init.d/' + svc + ' stop 2>&1; rc-service ' + svc + ' stop 2>&1; true', 60000);
    stopMsg = String(r.output || '').trim();
  } catch (e) { /* ignore */ }

  // 3) 卸载软件包（remove 而非 purge，保留 /etc 配置）
  const rm = await runCmd(
    'DEBIAN_FRONTEND=noninteractive apt-get remove -y haproxy 2>&1 || ' +
    'yum remove -y haproxy 2>&1 || ' +
    'dnf remove -y haproxy 2>&1 || ' +
    'apk del haproxy 2>&1 || true', 300000);

  const stillThere = haproxyInstalled();
  return {
    ok: !stillThere,
    installed: stillThere,
    action: 'uninstall',
    version: stillThere ? version : '',
    service_state: haproxyServiceActive(svc),
    backup_dir: backupDir,
    message: stillThere
      ? ('haproxy 卸载未完成（可能仍被其它包依赖）: ' + String(rm.output || '').slice(0, 300))
      : 'haproxy 已卸载（配置已备份到 ' + (backupDir || '(备份失败)') + '）',
    output: (stopMsg + '\n' + String(rm.output || '')).slice(0, 2000),
  };
}

/** 机器指纹：/etc/machine-id，用于面板侧识别「同一台机器重装」 */
function detectMachineId() {
  // 优先使用 agent 自己持久化的唯一 ID。
  // 原因：很多 VPS 是从同一个镜像克隆出来的，/etc/machine-id 完全相同，
  // 直接用会导致多台机器在面板上被合并成同一条记录。
  try {
    const own = fs.readFileSync(path.join(STATE_DIR, 'machine-id'), 'utf8').trim();
    if (own) return own;
  } catch { /* ignore */ }
  // 首次运行：生成并持久化
  let seed = '';
  try {
    seed = execFileSync('sh', ['-c', "cat /sys/class/dmi/id/product_uuid 2>/dev/null; hostname 2>/dev/null; cat /etc/machine-id 2>/dev/null; cat /proc/sys/kernel/random/boot_id 2>/dev/null"], { encoding: 'utf8', timeout: 5000 }).trim();
  } catch { /* ignore */ }
  // fingerprint seed also includes local IP + hostname: cloned machines share /etc/machine-id and product_uuid,
// which would merge several physical hosts into a single panel record.
try { seed += '|' + os.hostname(); } catch { /* ignore */ }
try { seed += '|' + detectHostIp(); } catch { /* ignore */ }
seed += '|' + crypto.randomBytes(16).toString('hex');
  const own = crypto.createHash('sha256').update(seed).digest('hex').slice(0, 32);
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true });
    fs.writeFileSync(path.join(STATE_DIR, 'machine-id'), own + '\n', { mode: 0o600 });
  } catch { /* ignore */ }
  return own;
}

/** 本机外网 IPv4：优先网卡地址，回退到 DNS 查询 */
function detectHostIp() {
  // 取「到面板的路由源地址」——面板需要用它连回本机，这才是正确的 SSH 目标 IP。
  // 注意不能用 api.ipify.org 之类的外网出口 IP：多 IP / NAT 机器上那是网关地址，不是本机。
  const panelHost = (() => {
    try { return new URL(PANEL).hostname; } catch { return ''; }
  })();
  if (panelHost) {
    try {
      const v = execFileSync('sh', ['-c',
        "ip route get " + panelHost.replace(/'/g, "") + " 2>/dev/null | grep -oP 'src \\K[0-9.]+' | head -1"
      ], { encoding: 'utf8', timeout: 5000 }).trim();
      if (v && /^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return v;
    } catch { /* ignore */ }
  }
  // 回退：出口 IP
  try {
    const v = execFileSync('sh', ['-c',
      "curl -fsS --max-time 5 https://api.ipify.org 2>/dev/null || curl -fsS --max-time 5 https://ifconfig.me/ip 2>/dev/null"
    ], { encoding: 'utf8', timeout: 8000 }).trim();
    if (v && /^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return v;
  } catch { /* ignore */ }
  // 回退：网卡地址（优先非内网段）
  const nets = os.networkInterfaces() || {};
  const priv = new Set(['127.0.0.1', '::1']);
  const privCidr = /^10\./;
  const cands = [];
  const privCands = [];
  for (const name of Object.keys(nets)) {
    for (const ni of nets[name] || []) {
      if (ni.family !== 'IPv4' && ni.family !== 4) continue;
      if (ni.internal || priv.has(ni.address)) continue;
      (privCidr.test(ni.address) ? privCands : cands).push(ni.address);
    }
  }
  if (cands.length) return cands[0];
  if (privCands.length) return privCands[0];
  try {
    const v = execFileSync('sh', ['-c', "hostname -I 2>/dev/null | awk '{print \\$1}'"], { encoding: 'utf8', timeout: 5000 }).trim();
    if (v) return v;
  } catch { /* ignore */ }
  return '';
}

// ---------- 注册 ----------
async function register(opts) {
  const opts2 = opts || {};
  const cfgPath = detectConfigPath();
  const svc = detectServiceName();
  const content = readConfig(cfgPath);
  // 注册令牌优先级：
  //   1) 命令行显式给的组令牌 / 一次性 Token —— 最高优先级
  //   2) state 中已有的 probe_key
  const groupTok = String(args.groupToken || '').trim();
  const oneTok = String(args.token || '').trim();
  const useGroup = !opts2.forceProbeKey && !!groupTok;
  const useInstall = !useGroup && !opts2.forceProbeKey && (opts2.useInstallToken ? !!oneTok : (!probeKey && !!oneTok));
  const payload = {
    group_token: useGroup ? groupTok : undefined,
    install_token: useInstall ? oneTok : undefined,
    probe_key: (useGroup || useInstall) ? undefined : probeKey,
    hostname: os.hostname(),
    machine_id: detectMachineId(),
    host_ip: detectHostIp(),
    host_ipv6: detectHostIPv6(),
    platform: os.platform() + ' ' + os.release(),
    agent_version: AGENT_VERSION,
    haproxy_version: haproxyVersion(),
    config_path: cfgPath,
    service_name: svc,
    config_content: content.ok ? content.content : '',
  };
  const r = await request('POST', '/api/probe/register', payload);
  probeKey = (r && r.probe_key) || probeKey;
  state.probe_key = probeKey;
  state.server_id = r.server_id || state.server_id;
  state.machine_id = payload.machine_id || '';
  state.host_ip = payload.host_ip || '';
  state.config_path = cfgPath;
  state.service_name = svc;
  if (args.configPath) state.config_path = args.configPath;
  state.panel = PANEL;
  state.registered_at = new Date().toISOString();
  saveState(state);
  // 把 systemd unit 里的一次性 token 换成长期有效的 probe_key
  try { rewriteUnitWithKey(probeKey); } catch (e) { err('更新 systemd unit 失败（不影响运行）:', e.message); }
  log('注册成功（凭据方式: ' + (payload.group_token ? '组令牌' : payload.install_token ? '一次性Token' : 'probe_key') + '）。已读取现有配置：' + cfgPath + '（' + (content.ok ? content.content.length : 0) + ' 字节）');
  return r;
}

/**
 * 注册成功后重写 systemd unit：用 --key 取代一次性 --token。
 * 避免 token 过期后 unit 一直带着失效 token 起不来。
 */
function rewriteUnitWithKey(key) {
  if (!key) return;
  if (!args.token && !args.groupToken) return;
  const unitPath = '/etc/systemd/system/haproxy-panel-agent.service';
  if (!fs.existsSync(unitPath)) return;
  let text = fs.readFileSync(unitPath, 'utf8');
  if (text.indexOf('--token') === -1 && text.indexOf('--group-token') === -1) return;
  const next = text
    .replace(/--group-token\s+\S+/, '--key ' + key)
    .replace(/--token\s+\S+/, '--key ' + key);
  if (next === text) return;
  fs.writeFileSync(unitPath, next, 'utf8');
  try {
    execFileSync('systemctl', ['daemon-reload'], { stdio: 'ignore' });
  } catch { /* ignore */ }
  log('已更新 systemd unit，改用长期 probe_key 凭据。');
}


// ---------- 流量统计（show stat） ----------
const STAT_SOCKETS = ['/run/haproxy/admin.sock', '/var/run/haproxy/admin.sock', '/run/haproxy.sock'];
const STAT_TCP = ['127.0.0.1:1999', '127.0.0.1:9999'];

function readStatSocket(endpoint) {
  return new Promise(resolve => {
    const socket=net.createConnection(endpoint);
    let text='',settled=false,idle;
    const timeout=setTimeout(()=>finish(''),5000);
    function finish(value) {
      if(settled) return;
      settled=true;
      clearTimeout(timeout);
      clearTimeout(idle);
      socket.destroy();
      resolve(value);
    }
    socket.setEncoding('utf8');
    socket.on('connect',()=>socket.write('show info;show stat\n'));
    socket.on('data',chunk=>{
      text+=chunk;
      if(text.length>8*1024*1024) return finish('');
      clearTimeout(idle);
      idle=setTimeout(()=>finish(text),150);
    });
    socket.on('end',()=>finish(text));
    socket.on('error',()=>finish(''));
  });
}

/** 通过 unix socket 读取 haproxy show stat */
function readStatUnix(sock) {
  return readStatSocket({ path: sock });
}

/** 通过 TCP 读取 haproxy show stat */
async function readStatTcp(addr) {
  const split = String(addr).lastIndexOf(':');
  if (split < 1) return '';
  const host = String(addr).slice(0, split);
  const port = Number(String(addr).slice(split + 1));
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return '';
  const out = await readStatSocket({ host, port });
  return out && out.indexOf('pxname') !== -1 ? out : '';
}

function numOf(v) { const n = Number(v); return Number.isFinite(n) ? n : 0; }

/** 解析 show stat CSV */
function parseStatCsv(text) {
  const lines = String(text || '').split(/\r?\n/).filter(l => l.trim());
  let header = null;
  const rows = [];
  for (const line of lines) {
    if (!line.trim()) continue;
    if (line.charAt(0) === '#') {
      const h = line.replace(/^#\s*/, '').split(',').map(x => x.trim());
      if (h[0] === 'pxname') header = h;
      continue;
    }
    if (!header) continue;
    const cells = line.split(',');
    const o = {};
    for (let i = 0; i < header.length && i < cells.length; i++) o[header[i]] = cells[i];
    if (o.pxname) rows.push(o);
  }
  if (!header) return [];
  return rows;
}

/**
 * 判断 server 行是否处于「未配置健康检查」状态。
 *
 * haproxy 对没有 check 选项的 server 行，status 字段输出 "no check"（或 "no check" 变体）。
 * 这类 server 本身没有任何健康检查数据，不能因为状态里没有 "UP" 就判成未上线，
 * 否则整台机器会显示成 0/N（实际转发是正常的）。
 */
function isNoCheck(status) {
  const s = String(status || '').trim().toUpperCase();
  if (!s) return false;
  return s === 'NO CHECK' || s === 'NOCHECK' || s.indexOf('NO CHECK') !== -1;
}

/**
 * 判定单个后端服务器是否异常，返回异常原因数组（空数组=正常）。
 *
 * 只依据「当前状态」判定：
 *   - status 含 MAINT / DOWN / NOLB
 *   - check_status 不是 L4OK / L7OK / L7PART
 *
 * 注意：haproxy 的 econ / eresp 是开机以来的**累计**计数，历史上有过一次失败就会一直大于 0，
 * 用它判定会把所有后端永久标成异常，因此只作为提示信息单独展示，不计入异常。
 */
function serverAbnormalReasons(r) {
  const reasons = [];
  const status = String(r.status || '');
  // haproxy 的 check_status 可能带前缀（如 "* L4OK" 表示检查进行中），
  // 也可能是多层状态（"L7OK L4OK"），因此取每个 token 判断，全部正常才算正常
  const chkRaw = String(r.check_status || '').toUpperCase();
  const chkTokens = chkRaw.split(/\s+/).filter(Boolean);
  if (status.indexOf('MAINT') !== -1) reasons.push('MAINT');
  if (status.indexOf('DOWN') !== -1) reasons.push('DOWN');
  if (status.indexOf('NOLB') !== -1) reasons.push('NOLB');
  // 硬故障（DOWN/MAINT/NOLB）才算异常；后端仍在服务（status 以 UP 开头）时，
  // 健康检查超时（如 "UP 2/3" + L4TOUT）只是抖动，单独记为 warning，不计入异常。
  const hardDown = reasons.length > 0;
  const stillServing = /(^|\s|\/)UP(\s|\/|$)/.test(status.toUpperCase());
  if (chkTokens.length) {
    const chkBad = chkTokens.some(t => t !== 'L4OK' && t !== 'L7OK' && t !== 'L7PART' && t !== '*');
    if (chkBad) {
      reasons.push('check=' + chkRaw.trim());
      // 仍在服务但健康检查抖动 → 只是告警，不算异常
      if (!hardDown && stillServing) reasons.warning = true;
    }
  }
  return reasons;
}

// 空列、缺列、负数都表示无有效样本。保留 HAProxy 原生毫秒精度的 0。
function serverQuality(r) {
  const read = key => {
    const raw = String(r[key] ?? '').trim();
    return /^\d+$/.test(raw) && Number.isSafeInteger(Number(raw)) ? Number(raw) : null;
  };
  const hasTraffic = read('stot') > 0 || read('connect') > 0;
  const checked = !isNoCheck(r.status);
  return {
    ctime: hasTraffic ? read('ctime') : null,
    ctime_max: hasTraffic ? read('ctime_max') : null,
    qtime: hasTraffic ? read('qtime') : null,
    check_duration: checked && r.check_status ? read('check_duration') : null,
    chkfail: checked ? read('chkfail') : null,
    chkdown: checked ? read('chkdown') : null,
    downtime: checked ? read('downtime') : null,
    econ: read('econ'), wretr: read('wretr'),
  };
}

// 只保留本机最近五分钟的原始计数，不把历史累计误算成近期增量。
// 仅在定时采样链中更新，诊断请求不会缩短窗口。重载或丢失基线时重新积累。
function qualityWindow() {
  let history = new Map();
  return stats => {
    const now = Date.parse(stats.ts);
    const next = new Map();
    for (const b of stats.backends) for (const sv of b.servers) {
      const q = sv.quality;
      const key = JSON.stringify([stats.haproxy_pid, b.name, sv.name, sv.addr, sv.srv_port]);
      let samples = history.get(key) || [];
      const last = samples.at(-1);
      if (last && (now <= last.ts || now-last.ts > 60000 ||
          ['econ','wretr'].some(k => (q[k] == null) !== (last[k] == null) || q[k] < last[k]))) {
        samples = [];
      }
      while (samples.length && now-samples[0].ts > 300000) samples.shift();
      const first = samples[0];
      if (first) {
        q.window_seconds = Math.round((now-first.ts)/1000);
        q.recent_errors = q.econ == null ? null : q.econ-first.econ;
        q.recent_retries = q.wretr == null ? null : q.wretr-first.wretr;
      }
      samples.push({ts:now, econ:q.econ, wretr:q.wretr});
      next.set(key, samples);
    }
    history = next;
  };
}

/** 提取后端的累计错误计数（仅提示用） */
function serverErrorCounts(r) {
  return { econ: numOf(r.econ), eresp: numOf(r.eresp), errors: numOf(r.econ) + numOf(r.eresp) };
}

/**
 * 采集 haproxy 流量与后端健康状态。
 *
 * 注意：haproxy 的 show stat 输出中，server 行可能出现在其所属 BACKEND 行之前
 * （backend 名与 server 名排序不一致时很常见），因此这里采用两遍解析：
 *   第一遍建立 BACKEND 索引，第二遍再把 server 行回填进对应的 backend。
 */
async function collectStats(source = {}, config) {
  let text = '';
  for (const sock of STAT_SOCKETS) {
    if (!fs.existsSync(sock)) continue;
    source.path = sock;
    text = await readStatUnix(sock);
    if (text) break;
  }
  if (!text) {
    for (const addr of STAT_TCP) {
      delete source.path;
      source.host = addr.split(':')[0];
      source.port = Number(addr.split(':')[1]);
      text = await readStatTcp(addr);
      if (text) break;
    }
  }
  if (!text) {
    // 补充诊断线索：服务是否在跑、是不是在崩溃循环
    let hint = '无法连接 haproxy stats socket';
    try {
      const st = execFileSync('sh', ['-c',
        'systemctl is-active haproxy 2>/dev/null || systemctl is-active ' + (detectServiceName() || 'haproxy') + ' 2>/dev/null'
      ], { encoding: 'utf8', timeout: 5000 }).trim();
      if (st && st !== 'active') hint += '（haproxy 服务状态: ' + st + '，服务未正常运行，流量统计不可用）';
    } catch { /* ignore */ }
    return { ok: false, error: hint };
  }

  const haproxy_pid=workerPid(text);
  const rows = parseStatCsv(text);
  if (!rows.length) return { ok: false, error: 'show stat 无数据' };

  const frontends = [];
  const backends = [];
  const beMap = new Map();
  const serverRows = [];
  let srvUp = 0, srvDown = 0, srvTotal = 0;
  // ---- 第一遍：frontend / backend 行 ----
  for (const r of rows) {
    const px = r.pxname || '';
    if (px === 'hp_panel_dst443') continue;
    const sv = r.svname || '';
    const bin = numOf(r.bin), bout = numOf(r.bout);
    const stot = numOf(r.stot), scur = numOf(r.scur);
    if (sv === 'FRONTEND' || sv === 'LISTEN') {
      frontends.push({ name: px, bin, bout, stot, scur });
      continue;
    }
    if (sv === 'BACKEND') {
      const beStatus = String(r.status || '');
      const be = {
        name: px, bin, bout, stot, scur,
        status: beStatus,
        servers: [], abnormal: [], warning: [],
        srv_up: 0, srv_down: 0, srv_total: 0,
        // backend 整体被停用（MAINT/DOWN/NOLB）也视为异常
        backend_abnormal: /MAINT|DOWN|NOLB/.test(beStatus),
      };
      backends.push(be);
      beMap.set(px, be);
      continue;
    }
    // 后端 server 行：先收集，第二遍再回填
    serverRows.push({ px: px, r: r });
  }

  // ---- 第二遍：server 行回填 ----
  for (const pair of serverRows) {
    const px = pair.px, r = pair.r;
    const sv = r.svname || '';
    const bin = numOf(r.bin), bout = numOf(r.bout);
    const scur = numOf(r.scur), stot = numOf(r.stot);
    const status = String(r.status || '');
    const noCheck = isNoCheck(status);
    // 未配置健康检查的 server 没有 UP/DOWN 概念，只要不是硬故障就算「在线」
    const isUp = noCheck
      ? !(status.indexOf('DOWN') !== -1 || status.indexOf('MAINT') !== -1 || status.indexOf('NOLB') !== -1)
      : (status.indexOf('UP') !== -1 && status.indexOf('DOWN') === -1);
    const isDown = status.indexOf('DOWN') !== -1 || status.indexOf('MAINT') !== -1 || status.indexOf('NOLB') !== -1;
    if (isUp) srvUp++;
    if (isDown) srvDown++;
    srvTotal++;

    const reasons = serverAbnormalReasons(r);
    const item = {
      name: sv, status: status, bin: bin, bout: bout,
      // 实际回源地址（haproxy show stat 的 addr 列，形如 1.2.3.4:443）
      addr: String(r.addr || '').trim(),
      srv_port: String(r.srv_port || '').trim(),
      quality: serverQuality(r),
      check_status: r.check_status || '', check_code: r.check_code || '',
      last_chk: r.last_chk || '', last_chg: r.last_chg || '',
      ereq: numOf(r.ereq), econ: numOf(r.econ), eresp: numOf(r.eresp),
      errors: serverErrorCounts(r).errors,
      dreq: numOf(r.dreq), dcon: numOf(r.dcon),
      scur: scur, stot: stot,
      abnormal: reasons.length > 0 && !reasons.warning,
      warning: !!reasons.warning,
      reasons: reasons.filter(r => r !== 'warning'),
    };

    let be = beMap.get(px);
    if (!be) {
      // 找不到父 BACKEND 的 server 行，兜底建一个
      be = { name: px, fromServers: true, bin: 0, bout: 0, stot: 0, scur: 0, servers: [], abnormal: [], warning: [], srv_up: 0, srv_down: 0, srv_total: 0 };
      backends.push(be);
      beMap.set(px, be);
    }
    if (be.fromServers) { be.bin += bin; be.bout += bout; }
    be.servers.push(item);
    be.srv_total++;
    if (isUp) be.srv_up++;
    if (isDown) be.srv_down++;
    if (item.abnormal) be.abnormal.push({ name: sv, status: status, reasons: reasons, errors: item.errors });
    else if (item.warning) (be.warning = be.warning || []).push({ name: sv, status: status, reasons: reasons, errors: item.errors });
  }

  const entrance = traffic443(frontends, backends, config ?? readConfig(detectConfigPath()).content);

  for (const b of backends) {
    b.abnormal = Array.isArray(b.abnormal) ? b.abnormal : [];
    b.warning = Array.isArray(b.warning) ? b.warning : [];
    b.abnormal_count = b.abnormal.length;
    b.warning_count = b.warning.length;
  }
  const abnormalTotal = backends.reduce((a, b) => a + b.abnormal_count, 0);
  const warningTotal = backends.reduce((a, b) => a + b.warning_count, 0);

  return {
    ok: true,
    ts: new Date().toISOString(),
    ...entrance, haproxy_pid,
    srv_up: srvUp, srv_down: srvDown, srv_total: srvTotal,
    abnormal_total: abnormalTotal,
    warning_total: warningTotal,
    frontends: frontends,
    backends: backends,
  };
}

// ---------- 任务执行 ----------
function checkDeadline(task) {
  if (task.deadline_at && !(Date.parse(task.deadline_at)>Date.now())) throw Error('任务已过期，已取消执行');
}

async function handleTask(task) {
  checkDeadline(task);
  const kind = task.kind;
  const payload = task.payload || {};
  if (kind === 'read_config') {
  const cfgPath = payload.config_path || detectConfigPath();
    const r = readConfig(cfgPath);
    const chk = checkSyntax(cfgPath);
    return {
      content: r.ok ? r.content : '',
      config_path: cfgPath,
      syntax_ok: chk.ok,
      syntax_output: chk.output,
      read_ok: r.ok,
      read_error: r.ok ? '' : r.error,
    };
  }

  if (kind === 'apply_config') {
    const content = typeof payload.content === 'string' ? payload.content : null;
    if (content === null) throw new Error('apply_config 缺少 content');
    const target = payload.config_path || detectConfigPath();
  const cfgPath = fs.existsSync(target) ? fs.realpathSync(target) : target;
    const svc = payload.service_name || detectServiceName();
    const suffix = crypto.randomUUID();
    const backupPath = cfgPath + '.bak.' + suffix;
    const tmpPath = path.join(path.dirname(cfgPath), '.' + path.basename(cfgPath) + '.candidate.' + suffix);
    const orig = readConfig(cfgPath);
    if (!orig.ok && !/ENOENT/.test(orig.error)) throw Error('无法读取原配置，已停止同步。'+orig.error);
    const backedUp=orig.ok;
    const meta=backedUp ? fs.statSync(cfgPath) : null;
    if (!backedUp && fs.lstatSync(cfgPath,{throwIfNoEntry:false})) throw Error('配置路径不可用');
    function prepare(file,body) {
      const fd=fs.openSync(file,'wx',0o600);
      try {
        fs.writeFileSync(fd,body,'utf8');
        if (meta) {
          const own=fs.fstatSync(fd);
          if (own.uid!==meta.uid || own.gid!==meta.gid) fs.fchownSync(fd,meta.uid,meta.gid);
          fs.fchmodSync(fd,meta.mode & 0o777);
        }
        fs.fsyncSync(fd);
      } finally { fs.closeSync(fd); }
    }
    let chk, published=false, reloadMsg='未要求重载';
    try {
      prepare(tmpPath,content);
      chk=checkSyntax(tmpPath);
      if (!chk.ok) throw Object.assign(Error('候选配置校验失败，正式配置未变。'+chk.output.slice(0,500)),{syntaxOutput:chk.output});
      checkDeadline(task);
      if (backedUp) {
        if (fs.readFileSync(cfgPath,'utf8')!==orig.content) throw Error('校验期间配置已变化，请重新预览');
        prepare(backupPath,orig.content);
      } else if (fs.existsSync(cfgPath)) throw Error('校验期间已出现配置文件');
      checkDeadline(task);
      fs.renameSync(tmpPath,cfgPath);
      published=true;
      if (payload.reload!==false) {
        checkDeadline(task);
        const rr=await reloadHaproxyGraceful(svc,payload.reload_cmd || '');
        if (!rr.ok) throw Error('reload 失败。'+rr.message);
        reloadMsg=rr.message;
      }
    } catch (e) {
      if (published) {
        try {
          if (fs.readFileSync(cfgPath,'utf8')!==content) throw Error('文件已被其他操作修改');
          if (backedUp) {
            prepare(tmpPath,orig.content);
            fs.renameSync(tmpPath,cfgPath);
          } else fs.unlinkSync(cfgPath);
          e.rolledBack=true;
          e.rollbackMessage='已恢复原配置';
        } catch (restore) { e.rollbackMessage='回滚失败。'+restore.message; }
        e.message+='。'+e.rollbackMessage;
      }
      throw e;
    } finally {
      try { fs.unlinkSync(tmpPath); } catch (e) { if(e.code!=='ENOENT') console.warn(e.message); }
    }
    return {
      content,
      config_path: cfgPath,
      backup_path: backedUp ? backupPath : '',
      syntax_ok: true,
      syntax_output: chk.output,
      reload_message: reloadMsg,
      rolled_back: false,
    };
  }

  if (kind === 'upgrade') {
    // 面板下发升级：检查 GitHub 上是否有更新版本，有则替换自身并退出（由 systemd 拉起新版）
    const updated = await selfUpdate();
    if (updated) {
      return { upgraded: true, message: '已更新到新版本，agent 即将重启', from: AGENT_VERSION };
    }
    return { upgraded: false, message: '已是最新版本 (' + AGENT_VERSION + ')', from: AGENT_VERSION };
  }

  if (kind === 'start_haproxy') return startHaproxy(payload);


  if (kind === 'ensure_haproxy' || kind === 'haproxy_manage') {
    // ensure_haproxy : 同步前的环境准备（没装就装）
    // haproxy_manage : 面板显式触发的「安装 / 卸载 haproxy」按钮
    const action = kind === 'haproxy_manage' ? String(payload.action || 'install') : 'install';

    if (action === 'uninstall') {
      return uninstallHaproxy();
    }

    // 同步前的环境准备：确认 haproxy 已安装；没有则安装发行版最新版。
    // 只安装 haproxy 包本身，不改任何配置文件。
    const already = haproxyInstalled();
    if (already) {
      return {
        installed: true,
        newly_installed: false,
        action: 'install',
        version: haproxyVersion(),
        service_state: haproxyServiceActive(detectServiceName()),
        message: 'haproxy 已安装',
      };
    }
    log('未检测到 haproxy，开始安装…');
    const r = await runCmd('apt-get update -y >/dev/null 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y haproxy >/dev/null 2>&1 || yum install -y haproxy >/dev/null 2>&1 || dnf install -y haproxy >/dev/null 2>&1 || apk add --no-cache haproxy >/dev/null 2>&1', 600000);
    const ok = haproxyInstalled();
    // 显式点击「安装」时，安装失败必须明确报错，不能让面板误判为成功。
    if (kind==='ensure_haproxy' && (!r.ok || !ok)) throw Error('HAProxy 安装失败或超时，已停止同步');
    const explicit = kind === 'haproxy_manage';
    return {
      ok: explicit ? ok : undefined,
      installed: ok,
      newly_installed: ok,
      action: 'install',
      version: ok ? haproxyVersion() : '',
      service_state: ok ? haproxyServiceActive(detectServiceName()) : '',
      message: ok ? 'haproxy 安装完成' : ('haproxy 安装失败: ' + String(r.output || '').slice(0, 300)),
      output: String(r.output || '').slice(0, 2000),
    };
  }

  if (kind === 'reload') {
    // 平滑重载（graceful reload）：不中断现有连接。
    // 只有明确允许平滑信号的请求才会使用 USR2 兜底。
    const svc = payload.service_name || detectServiceName();
    const graceful = payload.graceful !== false;
    let rr;
    if (graceful) {
      // 优先走 reload（systemctl reload / init.d reload / rc-service reload）
      rr = await reloadHaproxyGraceful(svc, payload.reload_cmd || '');
      if (!rr.ok) {
        checkDeadline(task);
        // reload 不可用时，退回 USR2（haproxy 自身的平滑重载信号）
        const sig = await runCmd("kill -USR2 \$(cat /var/run/haproxy.pid 2>/dev/null) 2>&1 && echo signaled", 10000);
        if (sig.ok && sig.output.includes('signaled')) {
          rr = { ok: true, message: '已向 haproxy master 发送 USR2 信号（平滑重载）' };
        } else {
          rr = { ok: false, message: '平滑重载失败: ' + (rr.message || '无可用方式') };
        }
      }
    } else {
      rr = await reloadHaproxyGraceful(svc, payload.reload_cmd || '');
    }
    if (!rr.ok) throw new Error(rr.message || '重载失败');
    // 重载后确认服务仍在运行
    let state = '';
    try { state = haproxyServiceActive(svc); } catch { /* ignore */ }
    return {
      reloaded: true,
      graceful,
      service_name: svc,
      message: rr.message,
      service_state: state,
      ts: new Date().toISOString(),
    };
  }

  if (kind === 'probe_status') {
    // Read-only health probe: hostname / haproxy version / config path / syntax check / traffic stats.
  const cfgPath = payload.config_path || detectConfigPath();
    const chk = checkSyntax(cfgPath);
    const stats = await collectStats();
    return {
      hostname: os.hostname(),
      platform: os.platform() + ' ' + os.release(),
      haproxy_version: haproxyVersion(),
      config_path: cfgPath,
      service_name: detectServiceName(),
      machine_id: detectMachineId(),
      host_ip: detectHostIp(),
      host_ipv6: detectHostIPv6(),
      syntax_ok: chk.ok,
      syntax_output: chk.output,
      stats: stats.ok ? stats : { ok: false, error: stats.error },
      ts: new Date().toISOString(),
    };
  }

  if (kind === 'ping') return { pong: true, ts: new Date().toISOString() };

  throw new Error('未知任务类型: ' + kind);
}

// ---------- 自动更新 ----------
// agent 定期从 GitHub 检查新版本，发现更高版本则下载替换自身文件并退出，
// 由 systemd (Restart=on-failure / RestartSec=15) 拉起新版本。
const AGENT_REPO = process.env.AGENT_REPO || 'Y4n9JX/haproxy-panel';
const AGENT_PATH = 'agent/haproxy-agent.js';
const AUTO_UPDATE_ENABLED = String(process.env.HAPROXY_AGENT_AUTO_UPDATE || '1') !== '0';
const AUTO_UPDATE_INTERVAL_MS = Number(process.env.HAPROXY_AGENT_AUTO_UPDATE_INTERVAL_MS || 30 * 60 * 1000);

function cmpVer(a, b) {
  const pa = String(a || '').split(/[^0-9]+/).map(x => parseInt(x, 10) || 0);
  const pb = String(b || '').split(/[^0-9]+/).map(x => parseInt(x, 10) || 0);
  const n = Math.max(pa.length, pb.length);
  for (let i = 0; i < n; i++) {
    const x = pa[i] || 0, y = pb[i] || 0;
    if (x !== y) return x > y ? 1 : -1;
  }
  return 0;
}

function httpGet(url, timeoutMs) {
  return new Promise((resolve, reject) => {
    let u;
    try { u = new URL(url); } catch (e) { return reject(e); }
    const mod = u.protocol === 'https:' ? require('node:https') : require('node:http');
    const req = mod.request(
      { hostname: u.hostname, port: u.port || 443, path: u.pathname + u.search, method: 'GET',
        headers: { 'User-Agent': 'haproxy-agent/' + AGENT_VERSION }, timeout: timeoutMs,
        agent: u.protocol === 'https:' ? HTTPS_AGENT : HTTP_AGENT },
      res => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          return httpGet(res.headers.location, timeoutMs).then(resolve, reject);
        }
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error('HTTP ' + res.statusCode));
        }
        const chunks = [];
        res.on('data', c => chunks.push(c));
        res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('下载超时')));
    req.end();
  });
}

/** 提取文本中的 AGENT_VERSION */
function parseVer(text) {
  const m = String(text || '').match(/AGENT_VERSION\s*=\s*'([^']+)'/);
  return m ? m[1] : '';
}

/** 取 GitHub main 分支上 agent 文件的最新 commit sha（避免 raw CDN 缓存旧版本） */
async function fetchRemoteSha() {
  try {
    const txt = await httpGet('https://api.github.com/repos/' + AGENT_REPO + '/commits?path=' + AGENT_PATH + '&per_page=1', 20000);
    const m = txt.match(/"sha"\s*:\s*"([0-9a-f]{7,40})"/);
    return m ? m[1] : '';
  } catch (e) {
    return '';
  }
}

/** 检查远端版本；返回 {ver, content, sha} 或 null */
async function fetchRemoteAgent() {
  const urls = [];
  const sha = await fetchRemoteSha();
  if (sha) urls.push('https://raw.githubusercontent.com/' + AGENT_REPO + '/' + sha + '/' + AGENT_PATH);
  urls.push('https://raw.githubusercontent.com/' + AGENT_REPO + '/main/' + AGENT_PATH + '?v=' + Date.now());
  urls.push('https://cdn.jsdelivr.net/gh/' + AGENT_REPO + '@main/' + AGENT_PATH);
  for (const u of urls) {
    try {
      const txt = await httpGet(u, 30000);
      const ver = parseVer(txt);
      if (ver && txt.indexOf('haproxy-agent') !== -1) return { ver, content: txt, sha };
    } catch (e) { /* 试下一个 */ }
  }
  return null;
}

/** 顺带更新 hap 管理命令（/usr/local/bin/hap 的实现） */
async function refreshHapWrapper() {
  try {
    const urls = [];
    const sha = await fetchRemoteSha();
    if (sha) urls.push('https://raw.githubusercontent.com/' + AGENT_REPO + '/' + sha + '/' + HAP_PATH);
    urls.push('https://raw.githubusercontent.com/' + AGENT_REPO + '/main/' + HAP_PATH + '?v=' + Date.now());
    urls.push('https://cdn.jsdelivr.net/gh/' + AGENT_REPO + '@main/' + HAP_PATH);
    for (const u of urls) {
      try {
        const txt = await httpGet(u, 30000);
        if (!txt.includes('hap-cli') || /\bfs\.readSyncSync\(/.test(txt)) continue;
        const dir = path.dirname(process.argv[1] || __filename);
        const tmp = path.join(dir, 'hap.new.' + process.pid + '.js');
        fs.writeFileSync(tmp, txt, { flag: 'wx', mode: 0o755 });
        try {
          execFileSync(process.execPath, ['--check', tmp], { stdio: 'ignore' });
          fs.renameSync(tmp, path.join(dir, 'hap.js'));
        } finally {
          fs.rmSync(tmp, { force: true });
        }
        const wrapper = '#!/bin/sh\n# HAProxy Panel Agent 管理命令\nexec /usr/bin/env node ' + path.join(dir, 'hap.js') + ' "$@"\n';
        fs.writeFileSync('/usr/local/bin/hap', wrapper, { mode: 0o755 });
        fs.chmodSync('/usr/local/bin/hap', 0o755);
        log('已同步更新 hap 管理命令');
        return true;
      } catch (e) { /* 试下一个 */ }
    }
  } catch (e) { /* 忽略，不影响 agent 自身更新 */ }
  return false;
}

/**
 * 执行自更新：若远端版本更高，备份并覆盖自身脚本，然后退出让 systemd 重启。
 * 返回 true 表示已更新并退出。
 */
async function selfUpdate() {
  if (!AUTO_UPDATE_ENABLED) return false;
  let remote;
  try { remote = await fetchRemoteAgent(); }
  catch (e) { err('自动更新检查失败: ' + e.message); return false; }
  if (!remote) { log('自动更新：无法获取远端版本，跳过'); return false; }
  if (cmpVer(remote.ver, AGENT_VERSION) <= 0) {
    // Older hap update replaced only the agent and shell wrapper, leaving the broken CLI.
    const cli = path.join(__dirname, 'hap.js');
    if (fs.existsSync(cli) && /\bfs\.readSyncSync\(/.test(fs.readFileSync(cli, 'utf8'))) {
      if (!await refreshHapWrapper()) err('hap 命令修复失败，下次更新检查时重试');
    }
    log('自动更新：已是最新版本 (' + AGENT_VERSION + ')');
    return false;
  }
  const selfPath = process.argv[1] || __filename;
  try {
    const bak = selfPath + '.bak.' + Date.now();
    fs.copyFileSync(selfPath, bak);
    fs.writeFileSync(selfPath + '.new', remote.content, 'utf8');
    fs.renameSync(selfPath + '.new', selfPath);
    fs.chmodSync(selfPath, 0o755);
    await refreshHapWrapper();
    log('自动更新：已从 ' + remote.ver + ' 更新（当前 ' + AGENT_VERSION + '），正在重启…');
    // 退出码 1 让 systemd Restart=on-failure 拉起新版本
    setTimeout(() => process.exit(1), 3000);
    return true;
  } catch (e) {
    err('自动更新失败: ' + e.message);
    return false;
  }
}

const recordQuality = qualityWindow();
let samples, sampleChain=Promise.resolve();
function capture(reason) {
  sampleChain=sampleChain.then(async()=>{
    const config=readConfig(detectConfigPath());
    if (!config.ok) return;
    const source={};
    const stats=await collectStats(source,config.content);
    if(!stats.ok) return;
    if(/\btable hp_panel_dst443\b/.test(config.content)) {
      try { stats.destinations=await readDestinationStats(source); }
      catch { stats.destinations={status:'error'}; }
    }
    if(!samples) samples=trafficQueue(STATE_DIR,PANEL+'|'+(state.server_id||state.machine_id));
    recordQuality(stats);
    samples.append(stats,reason);
    samples.drain(event=>request('POST','/api/probe/poll',{
      probe_key:probeKey, heartbeat:true, sample:event
    })).catch(e=>err('采样等待补报',e.message));
  }).catch(e=>err('采样失败',e.message));
  return sampleChain;
}

// ---------- 主循环 ----------
let running = true;
function shutdown(sig) {
  log('收到信号 ' + sig + '，退出');
  running = false;
  setTimeout(() => process.exit(0), 200).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

async function main() {
  log('haproxy-agent ' + AGENT_VERSION + ' 启动，面板: ' + PANEL);
  // 注册：首次带 install_token，之后带已保存的 probe_key
  try {
    await register();
  } catch (e) {
    err('注册失败:', e.message);
    // 401 = 凭据无效/过期，属于不可自愈的致命错误，必须退出，
    // 否则 systemd Restart=always 会变成无限重启风暴。
    if (e.status === 401 || e.status === 403) {
      if (String(args.groupToken || '').trim()) {
        err('组安装 Token 无效或已过期。请到面板「分组」页重新生成组安装命令后再执行。');
      } else {
        err('安装 Token 无效或已过期。请到面板「服务器」页对该服务器重新点击「安装命令」，复制最新的一次性 Token 再执行一次。');
        err('注意：每台服务器必须使用属于它自己的那条安装命令，Token 不能跨服务器复用。');
      }
      process.exit(3);
    }
    if (!probeKey && e.status && e.status >= 500) {
      err('面板暂时不可用，稍后重试。');
      process.exit(4);   // 可重试：由 systemd Restart=on-failure 限次重启
    }
    if (!probeKey && !args.token) process.exit(2);
    if (probeKey) {
      err('使用已有 probe_key 继续轮询');
    } else {
      err('无法取得有效凭据，退出');
      process.exit(2);
    }
  }

  // 启动后延迟一会儿再做第一次版本检查，避免与注册抢网络
  if (AUTO_UPDATE_ENABLED) {
    setTimeout(() => { selfUpdate().catch(e => err('自动更新异常: ' + e.message)); }, 30000).unref();
  }

  capture('startup');
  setInterval(()=>{ if(running) capture('interval'); },15000).unref();
  let tick = 0;
  let lastUpdateCheck = Date.now();
  while (running) {
    try {
      // 周期自更新检查
      if (AUTO_UPDATE_ENABLED && Date.now() - lastUpdateCheck > AUTO_UPDATE_INTERVAL_MS) {
        lastUpdateCheck = Date.now();
        const updated = await selfUpdate();
        if (updated) break;
      }
      const tasks = await request('POST', '/api/probe/poll', { probe_key: probeKey });
      const list = Array.isArray(tasks) ? tasks : (tasks && tasks.tasks) || [];
      for (const t of list) {
        let payload = null;
        try {
          const reload = t.kind==='reload' || (t.kind==='apply_config' && t.payload?.reload!==false);
          if (reload) await capture('before-reload');
          let result;
          try { result = await handleTask(t); }
          finally {
            if(reload) {
              await capture('after-reload');
              setTimeout(()=>capture('reload-check'),2500).unref();
            }
          }
          payload = { probe_key: probeKey, status: 'ok', result };
        } catch (e) {
          err('任务失败: ' + t.kind + ' (' + t.id + '): ' + e.message);
          payload = {
            probe_key: probeKey,
            status: 'error',
            error: e.message,
            result: {
              rolled_back: !!e.rolledBack,
              rollback_message: e.rollbackMessage || '',
              syntax_output: e.syntaxOutput || '',
            },
          };
        }
        // 回传结果必须独立重试：网络抖动导致回传失败时，任务会在面板侧永久卡在
        // running，直到面板超时清理，用户表现为"偶尔点差异报探针未响应"。
        // 这里做多轮退避重试，且不再让回传异常冒泡打断本轮其它任务的处理。
        const completePath = '/api/probe/task/' + encodeURIComponent(t.id) + '/complete';
        let delivered = false;
        for (let round = 1; round <= 4 && !delivered; round++) {
          try {
            await request('POST', completePath, payload);
            delivered = true;
            log('任务完成: ' + t.kind + ' (' + t.id + ')');
          } catch (e2) {
            err('任务结果回传失败(' + round + '/4): ' + t.kind + ' (' + t.id + '): ' + e2.message);
            await sleep(2000 * round);
          }
        }
        if (!delivered) {
          err('任务结果最终未能回传，放弃: ' + t.kind + ' (' + t.id + ')；面板将在超时后标记该任务为 timeout');
        }
      }
      // 每 60 秒做一次轻量心跳（带当前配置指纹，便于面板判断新鲜度）
      if (tick % 12 === 0) {
      const cfgPath = detectConfigPath();
        const r = readConfig(cfgPath);
        const hash = r.ok ? crypto.createHash('sha256').update(r.content).digest('hex').slice(0, 16) : '';
        // 心跳带上本机 IP：IP 变化（换 IP / 重装 / 云厂商漂移）时面板能自动纠正
        let hostIpNow = '';
        try { hostIpNow = detectHostIp(); } catch { /* ignore */ }
        // 心跳同时上报 haproxy 安装状态，面板据此显示「安装 / 卸载」按钮
        let hpInstalled = false, hpVersion = '';
        try { hpInstalled = haproxyInstalled(); hpVersion = haproxyVersion(); } catch { /* ignore */ }
        await request('POST', '/api/probe/poll', {
          probe_key: probeKey, heartbeat: true, config_hash: hash, host_ip: hostIpNow,
          host_ipv6: detectHostIPv6(),
          haproxy_installed: hpInstalled, haproxy_version: hpVersion,
        }).catch(() => {});
      }
    } catch (e) {
      err('轮询失败:', e.message);
      if (e.status === 401 || e.status === 403) {
        err('探针凭据已失效，尝试重新注册…');
        try { await register({ useInstallToken: true, forceProbeKey: false }); }
        catch (e2) {
          if (e2.status === 401 || e2.status === 403) {
            err('重新注册失败（凭据无效），退出。');
            process.exit(3);
          }
        }
      }
    }
    tick++;
    await new Promise(r => setTimeout(r, POLL_INTERVAL_MS));
  }
}

main().catch(e => {
  err('致命错误:', e.message);
  process.exit(1);
});
