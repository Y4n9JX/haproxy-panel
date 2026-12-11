/**
 * HAProxy 配置结构解析 + 参数化建议。
 * 纯文本分析，不依赖第三方库。
 *
 * 目标：把远端现成的 haproxy.cfg 读回来后，
 *   1) 解析出 frontend/backend/listen/bind/server/crt 等结构；
 *   2) 给出「哪些字面量应该抽成变量」的分组建议；
 *   3) 按用户勾选的建议把字面量替换成 {{var}} 占位符，得到可复用的分组模板。
 */

const SECTION_KEYWORDS = new Set([
  'global', 'defaults', 'frontend', 'backend', 'listen', 'resolvers', 'userlist',
  'peers', 'cache', 'program', 'ring', 'log-forward', 'mailers', 'acme', 'fcgi-app',
]);

const SECTION_LABEL = {
  global: 'global', defaults: 'defaults', frontend: 'frontend',
  backend: 'backend', listen: 'listen',
};

/** 解析配置为区段树 + 统计信息 */
function parseConfig(content) {
  const lines = (content || '').replace(/\r\n/g, '\n').split('\n');
  const sections = [];
  const stats = {
    frontends: [], backends: [], listens: [], userLists: [], resolvers: [],
    binds: [], backendServers: [], crtList: [], statsSocket: '', maxLine: lines.length,
  };
  let cur = null;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const line = raw.replace(/(^|\s)#.*$/, '').trim();
    if (!line) continue;
    const m = line.match(/^([a-zA-Z][\w-]*)\s*(.*)$/);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const rest = m[2].trim();

    if (SECTION_KEYWORDS.has(key)) {
      const name = rest.replace(/^name\s+/i, '').trim().split(/\s+/)[0] || '';
      cur = { type: key, name, line: i + 1, lines: [] };
      sections.push(cur);
      if (key === 'frontend') stats.frontends.push(name);
      else if (key === 'backend') stats.backends.push(name);
      else if (key === 'listen') stats.listens.push(name);
      else if (key === 'userlist') stats.userLists.push(name);
      else if (key === 'resolvers') stats.resolvers.push(name);
      continue;
    }

    if (cur) cur.lines.push({ line: i + 1, text: raw.trim() });

    if (key === 'bind') {
      stats.binds.push({ section: cur ? cur.name : '', line: i + 1, text: raw.trim() });
      // bind 行内联证书：bind ... ssl crt /path 或 crt-list /path
      const cm = line.match(/\bcrt(-list)?\s+(\S+)/i);
      if (cm) {
        stats.crtList.push({ section: cur ? cur.name : '', line: i + 1, text: cm[0], path: cm[2] });
      }
    } else if (key === 'server') {
      const parts = rest.split(/\s+/);
      stats.backendServers.push({
        section: cur ? cur.name : '',
        type: cur ? cur.type : '',
        name: parts[0] || '',
        addr: parts[1] || '',
        line: i + 1,
        text: raw.trim(),
      });
    } else if (key === 'crt' || key === 'crt-list') {
      const pm = rest.match(/^(\S+)/);
      stats.crtList.push({ section: cur ? cur.name : '', line: i + 1, text: raw.trim(), path: pm ? pm[1] : '' });
    } else if (key === 'stats' && /\bsocket\b/i.test(line)) {
      const s = line.match(/socket\s+(\S+)/i);
      if (s) stats.statsSocket = s[1];
    }
  }

  return { sections, stats };
}

/** 统计概览（给 UI 展示） */
function summarize(content) {
  const { stats } = parseConfig(content);
  return {
    lines: stats.maxLine,
    frontends: stats.frontends,
    backends: stats.backends,
    listens: stats.listens,
    binds: stats.binds.length,
    backendServers: stats.backendServers.length,
    crt: stats.crtList.length,
    hasStatsSocket: !!stats.statsSocket,
  };
}

/**
 * 生成参数化建议：把配置里需要按节点变化的字面量抽成变量。
 * 返回分组后的建议列表，供 UI 展示与勾选。
 */
function suggestVars(content) {
  const { stats } = parseConfig(content);
  const groups = new Map();

  const add = (group, name, value, reason) => {
    if (!value) return;
    let g = groups.get(group);
    if (!g) { g = { group, name, values: [], reasons: new Set() }; groups.set(group, g); }
    if (!g.values.includes(value)) g.values.push(value);
    g.reasons.add(reason);
  };

  // 后端 server 行：名称 / 地址 / 端口
  for (const s of stats.backendServers) {
    const addr = s.addr.replace(/^\[|\]$/g, '');
    const idx = addr.lastIndexOf(':');
    const host = idx > 0 ? addr.slice(0, idx) : addr;
    const port = idx > 0 ? addr.slice(idx + 1) : '';
    const where = s.section || '-';
    if (s.name) add('server_name', 'server_name', s.name, `后端 ${where} 的 server 名称`);
    if (host) add('backend_host', 'backend_host', host, `后端 ${where} 的上游地址`);
    if (port) add('backend_port', 'backend_port', port, `后端 ${where} 的上游端口`);
  }

  // bind 行：监听地址与端口
  for (const b of stats.binds) {
    const t = b.text.replace(/^bind\s+/i, '');
    const first = t.split(/\s+/)[0] || '';
    const m = first.match(/^(\S*?):(\d+)$/);
    const port = m ? m[2] : '';
    const host = m ? m[1] : '';
    if (port) add('bind_port', 'bind_port', port, `${b.section || 'frontend'} 的监听端口`);
    if (host && !/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
      add('bind_host', 'bind_host', host, `${b.section || 'frontend'} 的监听地址`);
    }
  }

  // 证书路径
  for (const c of stats.crtList) {
    const p = c.path || c.text.replace(/^crt(-list)?\s+/i, '').split(/\s+/)[0];
    if (p) add('crt_path', 'crt_path', p, `${c.section || '-'} 的证书路径`);
  }

  return [...groups.values()].map(g => ({
    group: g.group,
    name: g.name,
    values: g.values.slice(0, 20),
    count: g.values.length,
    reasons: [...g.reasons].slice(0, 3),
  }));
}

/**
 * 按建议把配置中的字面量替换成 {{var}} 占位符。
 * 只在语义正确的位置替换（server 行替换地址，bind 行替换端口，crt 行替换路径），
 * 避免误伤注释、其它段落或同名字符串。
 */
function parameterize(content, suggestions) {
  const enabled = new Set((suggestions || []).map(s => s.group || s));
  if (!enabled.size) return content;

  const lines = (content || '').replace(/\r\n/g, '\n').split('\n');
  const out = lines.map((raw) => {
    const code = raw.replace(/(^|\s)#.*$/, '').trim();
    if (!code) return raw;
    const kw = (code.match(/^([a-zA-Z][\w-]*)/) || [])[1] || '';
    const lower = kw.toLowerCase();
    const indent = (raw.match(/^\s*/) || [''])[0];

    if (lower === 'server') {
      const m = code.match(/^server\s+(\S+)\s+(\S+)(.*)$/);
      if (!m) return raw;
      const [, sname, addr, tail] = m;
      const a = addr.replace(/^\[|\]$/g, '');
      const idx = a.lastIndexOf(':');
      const host = idx > 0 ? a.slice(0, idx) : a;
      const port = idx > 0 ? a.slice(idx + 1) : '';
      let newAddr = addr;
      if (enabled.has('backend_host') && host) newAddr = newAddr.replace(host, '{{backend_host}}');
      if (enabled.has('backend_port') && port) newAddr = newAddr.replace(port, '{{backend_port}}');
      const newName = enabled.has('server_name') ? '{{server_name}}' : sname;
      return `${indent}server ${newName} ${newAddr}${tail}`;
    }

    if (lower === 'bind') {
      const m = code.match(/^bind\s+(\S+)(.*)$/);
      if (!m) return raw;
      const [, addr, tail] = m;
      const bm = addr.match(/^(\S*?):(\d+)$/);
      if (!bm) return raw;
      const [, host, port] = bm;
      let newAddr = addr;
      if (enabled.has('bind_port')) newAddr = newAddr.replace(port, '{{bind_port}}');
      if (enabled.has('bind_host') && host) newAddr = newAddr.replace(host, '{{bind_host}}');
      let newTail = tail;
      if (enabled.has('crt_path')) {
        newTail = newTail.replace(/(\bcrt(-list)?\s+)(\S+)/i, (all, pre, kind, path) => pre + '{{crt_path}}');
      }
      return `${indent}bind ${newAddr}${newTail}`;
    }

    if ((lower === 'crt' || lower === 'crt-list') && enabled.has('crt_path')) {
      const m = code.match(/^crt(-list)?\s+(\S+)(.*)$/);
      if (!m) return raw;
      return `${indent}${m[1]} {{crt_path}}${m[3]}`;
    }

    return raw;
  });

  return out.join('\n');
}

/**
 * 从参数化后的模板中提取「本机应填的实际值」，
 * 用于自动填充服务器变量（vars）。
 */
function extractVars(content, suggestions) {
  const enabled = new Set((suggestions || []).map(s => s.group || s));
  const vals = {};
  if (!enabled.size) return vals;
  const { stats } = parseConfig(content);
  for (const s of stats.backendServers) {
    const addr = s.addr.replace(/^\[|\]$/g, '');
    const idx = addr.lastIndexOf(':');
    const host = idx > 0 ? addr.slice(0, idx) : addr;
    const port = idx > 0 ? addr.slice(idx + 1) : '';
    if (enabled.has('backend_host') && host) vals.backend_host = host;
    if (enabled.has('backend_port') && port) vals.backend_port = Number(port) || port;
    if (enabled.has('server_name') && s.name) vals.server_name = s.name;
  }
  for (const b of stats.binds) {
    const first = (b.text.replace(/^bind\s+/i, '').split(/\s+/)[0] || '');
    const m = first.match(/^(\S*?):(\d+)$/);
    if (!m) continue;
    if (enabled.has('bind_port')) vals.bind_port = Number(m[2]) || m[2];
    if (enabled.has('bind_host') && m[1]) vals.bind_host = m[1];
  }
  for (const c of stats.crtList) {
    if (!enabled.has('crt_path')) continue;
    const p = c.path || c.text.replace(/^crt(-list)?\s+/i, '').split(/\s+/)[0];
    if (p) vals.crt_path = p;
  }
  return vals;
}

module.exports = { parseConfig, summarize, suggestVars, parameterize, extractVars };