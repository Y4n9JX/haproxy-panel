const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { decryptSecret } = require('./db');

const IS_WIN = process.platform === 'win32';
const SSH_BIN = process.env.SSH_BIN || 'ssh';
const ASKPASS_DIR = process.env.ASKPASS_DIR || path.join(os.tmpdir(), 'haproxy-panel-askpass');

/**
 * 生成 askpass 脚本。
 * Windows OpenSSH 会把提示语作为参数传给 askpass，因此不能依赖参数读取密码，
 * 统一从环境变量 HAP_SSH_PASSWORD 读取。
 */
function ensureAskpass() {
  fs.mkdirSync(ASKPASS_DIR, { recursive: true });
  const js = path.join(ASKPASS_DIR, 'askpass.js');
  fs.writeFileSync(js, "process.stdout.write(process.env.HAP_SSH_PASSWORD || '');\n");
  let script;
  if (IS_WIN) {
    script = path.join(ASKPASS_DIR, 'askpass.cmd');
    fs.writeFileSync(script, `@echo off\r\n"${process.execPath}" "${js}"\r\n`);
  } else {
    script = path.join(ASKPASS_DIR, 'askpass.sh');
    fs.writeFileSync(script, `#!/bin/sh\nprintf '%s' "$HAP_SSH_PASSWORD"\n`);
    try { fs.chmodSync(script, 0o755); } catch {}
  }
  return script;
}

/** 安全的单引号 shell 引用（避免 $、反引号、$(...) 被解释） */
function shellQuote(s) {
  const str = String(s == null ? '' : s);
  if (!/^[A-Za-z0-9_./:@%+=,-]+$/.test(str)) {
    return "'" + str.replace(/'/g, "'\\''") + "'";
  }
  return str;
}

/** 校验远端配置路径：必须是以 / 开头的绝对路径，且不含 .. */
function validateRemotePath(p) {
  const s = String(p || '').trim();
  if (!s) return null;
  if (!s.startsWith('/')) return null;
  if (s.includes('..')) return null;
  if (/[\r\n\0]/.test(s)) return null;
  if (s.length > 512) return null;
  return s;
}
function baseArgs(server) {
  const args = ['-o', 'StrictHostKeyChecking=accept-new', '-o', 'ConnectTimeout=10',
    '-o', 'NumberOfPasswordPrompts=1'];
  if (server.ssh_port && server.ssh_port !== 22) args.push('-p', String(server.ssh_port));
  if (server.auth_type === 'key') {
    args.push('-o', 'BatchMode=yes');
  } else {
    // 密码认证必须禁用 BatchMode，否则 OpenSSH 不会调用 askpass
    args.push('-n', '-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password,keyboard-interactive');
  }
  return args;
}

function buildEnv(server) {
  const env = { ...process.env };
  if (server.auth_type === 'password') {
    const pass = decryptSecret(server.password_enc) || server.password_plain || '';
    if (pass) {
      env.SSH_ASKPASS = ensureAskpass();
      env.SSH_ASKPASS_REQUIRE = 'force';
      env.DISPLAY = env.DISPLAY || ':0';
      env.HAP_SSH_PASSWORD = pass;
    }
  }
  return env;
}

function run(bin, args, { server, input, timeout = 30000 } = {}) {
  return new Promise((resolve) => {
    const child = spawn(bin, args, {
      env: server ? buildEnv(server) : process.env,
      windowsHide: true,
      shell: false,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '', stderr = '';
    const timer = setTimeout(() => {
      child.kill();
      resolve({ code: -1, stdout, stderr: 'timeout', timedOut: true });
    }, timeout);
    child.stdout.on('data', d => stdout += d);
    child.stderr.on('data', d => stderr += d);
    child.on('error', e => {
      clearTimeout(timer);
      resolve({ code: -1, stdout, stderr: String(e.message), spawnError: true });
    });
    child.on('close', code => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
    if (input !== undefined) child.stdin.end(input);
    else child.stdin.end();
  });
}

function target(server) {
  return `${server.username}@${server.host}`;
}

async function sshExec(server, command, opts = {}) {
  const args = [...baseArgs(server)];
  if (server.auth_type === 'key' && server.key_path) {
    args.push('-i', server.key_path, '-o', 'IdentitiesOnly=yes');
  }
  args.push(target(server), command);
  const r = await run(SSH_BIN, args, { server, ...opts });
  return { ...r, ok: r.code === 0 };
}

/** 通过 base64 把内容写到远端文件（避免转义问题） */
async function sshWriteFile(server, remotePath, content) {
  const b64 = Buffer.from(content, 'utf8').toString('base64');
  const q = shellQuote(remotePath);
  const cmd = `umask 077; echo ${b64} | base64 -d > ${q} && chmod 600 ${q}`;
  return sshExec(server, cmd);
}

/**
 * 读取远端文件并返回详细结果（不修改远端任何内容，纯只读）。
 * 错误信息区分：认证失败 / 路径不存在 / 权限不足 / 连接失败。
 */
async function sshReadFileResult(server, remotePath) {
  const p = validateRemotePath(remotePath);
  if (!p) {
    return { ok: false, content: null, error: '配置路径无效（必须是绝对路径且不含 ..）', kind: 'invalid_path' };
  }
  const r = await sshExec(server, `cat ${shellQuote(p)} 2>&1`);
  const out = r.stdout || '';
  if (r.ok) {
    return { ok: true, content: out, error: '', kind: '' };
  }
  const combined = (out + '\n' + (r.stderr || '')).trim();
  let kind = 'read_failed';
  let error = combined || `读取失败（退出码 ${r.code}）`;
  if (/Permission denied/i.test(combined) && /cat|open/i.test(combined)) {
    kind = 'permission_denied';
    error = '权限不足，无法读取该文件';
  } else if (/No such file or directory/i.test(combined)) {
    kind = 'not_found';
    error = '远端文件不存在：' + p;
  } else if (/Authentication failed|Permission denied \(publickey/i.test(combined)) {
    kind = 'auth_failed';
    error = 'SSH 认证失败，请检查密码/私钥';
  } else if (/Connection refused|timed out|Could not resolve|no route to host/i.test(combined)) {
    kind = 'unreachable';
    error = '无法连接到目标主机：' + combined.split('\n')[0];
  }
  return { ok: false, content: null, error, kind, raw: combined };
}
async function sshReadFile(server, remotePath) {
  const r = await sshReadFileResult(server, remotePath);
  return r.ok ? r.content : null;
}

async function sshCheckConfig(server, remotePath) {
  const r = await sshExec(server, `haproxy -c -f ${shellQuote(remotePath)} 2>&1`);
  return { ok: r.ok, output: (r.stdout + r.stderr).trim() };
}

async function sshTest(server) {
  const t0 = Date.now();
  const r = await sshExec(server, 'echo __OK__ && hostname && (haproxy -v 2>&1 | head -1 || true)');
  const ms = Date.now() - t0;
  const ok = r.ok && r.stdout.includes('__OK__');
  let version = '';
  const m = r.stdout.match(/HA-?Proxy version ([\d.]+)/i);
  if (m) version = m[1];
  return {
    ok, ms, version,
    hostname: (r.stdout.match(/__OK__\s*\r?\n([^\r\n]+)/) || [])[1] || '',
    output: (r.stdout + r.stderr).trim(),
  };
}

module.exports = { sshExec, sshWriteFile, sshReadFile, sshReadFileResult, sshCheckConfig, sshTest, run, SSH_BIN, shellQuote, validateRemotePath };
