/**
 * HAProxy 转发规则：解析（配置文本 -> 规则表）与生成（规则表 -> 配置文本）
 *
 * 支持的匹配方式：
 *   TCP/SNI  : acl sni_xxx req.ssl_sni -i example.com   + use_backend be_xxx if sni_xxx
 *   HTTP/Host: acl host_xxx hdr(host) -i example.com     + use_backend be_xxx if host_xxx
 *
 * 规则字段：
 *   id           规则唯一标识（frontend#aclName）
 *   frontend     所属 frontend
 *   mode         tcp | http
 *   domain       域名（空格分隔可多个）
 *   backend      后端名
 *   host / port  后端服务器地址
 *   enabled      false 时以注释形式保留在配置中（禁用但可恢复）
 *   serverOptions server 行上除地址外的参数
 *
 * 生成策略「外科手术式」：只重写与规则相关的 acl / use_backend / server 行，
 * 其余（global / defaults / bind / ssl / resolvers / 其它 backend ...）原样保留，
 * 规则顺序与 acl 命名也尽量保持不变。
 */

const SECTION_KEYWORDS = new Set([
  'global', 'defaults', 'frontend', 'backend', 'listen', 'resolvers', 'peers', 'userlist',
  'program', 'cache', 'ring', 'mail-lb', 'traces', 'http-errors', 'acme', 'log-forward',
  'fcgi-app', 'fcgi',
]);

/** 去掉行尾注释（忽略引号内内容） */
function stripComment(line) {
  let inS = false, inD = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (c === "'" && !inD) inS = !inS;
    else if (c === '"' && !inS) inD = !inD;
    else if (c === '#' && !inS && !inD) return line.slice(0, i);
  }
  return line;
}

/**
 * 把配置文本切成若干「条目」：
 *   raw       原始行
 *   code      去掉注释标记后的指令文本
 *   commented 该行是否被注释掉（# 开头）
 *   indent    原始缩进
 */
function splitEntries(content) {
  const lines = String(content == null ? '' : content).replace(/\r\n/g, '\n').split('\n');
  return lines.map((raw) => {
    const trimmed = raw.trim();
    const commented = trimmed.startsWith('#');
    const code = commented ? trimmed.replace(/^#+\s*/, '') : stripComment(raw).trim();
    const indent = (raw.match(/^[ \t]*/) || [''])[0];
    return { raw, code, commented, indent };
  });
}

function detectIndent(entries) {
  for (const e of entries) {
    if (e.commented) continue;
    if (e.code && e.indent) return e.indent;
  }
  return '    ';
}

function parseSections(entries) {
  const secs = [];
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (!e.code) continue;
    if (/^[ \t]/.test(e.raw)) continue;            // 顶格才是 section 头
    const m = e.code.match(/^([A-Za-z][A-Za-z0-9_-]*)\s*(.*)$/);
    if (!m) continue;
    const kw = m[1].toLowerCase();
    if (!SECTION_KEYWORDS.has(kw)) continue;
    secs.push({ keyword: kw, name: (m[2] || '').trim(), start: i, end: entries.length, commented: e.commented });
  }
  secs.forEach((s, idx) => { s.end = idx + 1 < secs.length ? secs[idx + 1].start : entries.length; });
  return secs;
}

function modeOf(sec, entries) {
  for (let i = sec.start + 1; i < sec.end; i++) {
    const e = entries[i];
    if (e.commented) continue;
    const m = e.code.match(/^mode\s+(\S+)/i);
    if (m) return m[1].toLowerCase();
  }
  return null;
}

function parseServerLine(code) {
  const m = code.match(/^server\s+(\S+)\s+(\S+)\s*(.*)$/i);
  if (!m) return null;
  const name = m[1];
  const addr = m[2];
  const options = (m[3] || '').trim();
  let host = addr, port = '';
  if (addr.startsWith('[')) {
    const idx = addr.indexOf(']');
    if (idx > 0) { host = addr.slice(1, idx); port = addr.slice(idx + 2); }
  } else {
    const i = addr.lastIndexOf(':');
    if (i > 0 && /^\d+$/.test(addr.slice(i + 1))) { host = addr.slice(0, i); port = addr.slice(i + 1); }
  }
  return { name, host, port, options, raw: code };
}

/** 从 acl 参数里取出域名列表 */
function aclDomains(args) {
  const toks = String(args || '').trim().split(/\s+/).filter(Boolean);
  const out = [];
  let started = false;
  for (const t of toks) {
    if (!started) {
      if (t === '-i' || t === '-m' || t === '-f') started = (t === '-i');
      continue;
    }
    if (t.startsWith('-')) break;
    out.push(t);
  }
  return out;
}

function aclCriterion(args) {
  const a = String(args || '');
  if (/req\.ssl_sni/i.test(a)) return 'sni';
  if (/hdr(_dom)?\s*\(\s*host/i.test(a)) return 'host';
  return 'other';
}

function slug(domain) {
  return String(domain || '')
    .replace(/^\*\./, '')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase() || 'rule';
}

function defaultServerName(backendName) {
  const base = String(backendName || '').replace(/^be[_-]?/, '') || 'rule';
  return 'srv_' + base.replace(/[^A-Za-z0-9_]/g, '_');
}

function defaultBackendName(domain) {
  return 'be_' + slug(String(domain || '').split(/\s+/)[0]);
}

function defaultServerOptions(mode, hasResolvers) {
  if (mode === 'http') return 'check inter 5s fall 3 rise 2';
  if (hasResolvers) return 'check resolvers dns_resolver resolve-prefer ipv4 init-addr last,libc,none inter 5s fall 3 rise 2';
  return 'check inter 5s fall 3 rise 2';
}

/**
 * 解析配置文本
 */
function parse(content) {
  const entries = splitEntries(content);
  const secs = parseSections(entries);
  const warnings = [];
  const hasResolvers = secs.some((s) => s.keyword === 'resolvers');
  const indent = detectIndent(entries);

  const backends = new Map();
  for (const s of secs) {
    if (s.keyword !== 'backend') continue;
    const servers = [];
    for (let i = s.start + 1; i < s.end; i++) {
      const e = entries[i];
      if (e.commented) continue;
      if (/^server\s+/i.test(e.code)) {
        const sv = parseServerLine(e.code);
        if (sv) servers.push(Object.assign({ line: i }, sv));
      }
    }
    backends.set(s.name, { name: s.name, section: s, servers, mode: modeOf(s, entries) || 'tcp' });
  }

  const frontends = [];
  const rules = [];
  const defaults = [];

  for (const s of secs) {
    if (s.keyword !== 'frontend') continue;
    const fmode = modeOf(s, entries) || 'http';
    const acls = new Map();
    const aclList = [];
    const uses = [];
    let defaultBackend = null;
    let defaultLine = null;
    let defaultCommented = false;

    for (let i = s.start + 1; i < s.end; i++) {
      const e = entries[i];
      if (!e.code) continue;
      let m = e.code.match(/^acl\s+(\S+)\s+(.+)$/i);
      if (m) {
        const item = { name: m[1], args: m[2], line: i, commented: e.commented };
        acls.set(item.name, item);
        aclList.push(item);
        continue;
      }
      m = e.code.match(/^use_backend\s+(\S+)(?:\s+if\s+(\S+))?/i);
      if (m) { uses.push({ backend: m[1], aclName: m[2], line: i, commented: e.commented }); continue; }
      m = e.code.match(/^default_backend\s+(\S+)/i);
      if (m) { defaultBackend = m[1]; defaultLine = i; defaultCommented = e.commented; }
    }

    frontends.push({
      name: s.name,
      mode: fmode,
      section: s,
      default_backend: defaultBackend,
      default_backend_line: defaultLine,
      acl_names: aclList.map((a) => a.name),
    });

    // 默认回源（default_backend）—— 也作为一条可视化条目
    if (defaultBackend) {
      const dbe = backends.get(defaultBackend);
      defaults.push({
        id: s.name + '#default',
        frontend: s.name,
        backend: defaultBackend,
        backendHeaderLine: dbe ? dbe.section.start : null,
        mode: dbe ? dbe.mode : fmode,
        defaultLine: defaultLine,
        enabled: !defaultCommented,
        servers: (dbe ? dbe.servers : []).map((sv) => ({
          name: sv.name, host: sv.host, port: sv.port,
          options: sv.options, line: sv.line,
        })),
      });
    }

    const usedAcl = new Set();
    for (const u of uses) {
      if (!u.aclName) continue;
      const acl = acls.get(u.aclName);
      if (!acl) {
        warnings.push('frontend ' + s.name + ': use_backend ' + u.backend + ' 引用的 acl ' + u.aclName + ' 未找到');
        continue;
      }
      usedAcl.add(acl.name);
      const crit = aclCriterion(acl.args);
      const domains = aclDomains(acl.args);
      const be = backends.get(u.backend);
      if (!be) warnings.push('frontend ' + s.name + ': backend ' + u.backend + ' 未找到');
      const sv = be && be.servers.length ? be.servers[0] : null;
      rules.push({
        id: s.name + '#' + acl.name,
        frontend: s.name,
        mode: crit === 'sni' ? 'tcp' : (crit === 'host' ? 'http' : fmode),
        criterion: crit,
        domain: domains.join(' '),
        domains,
        backend: u.backend,
        aclName: acl.name,
        aclLine: acl.line,
        useLine: u.line,
        serverLine: sv ? sv.line : null,
        serverName: sv ? sv.name : null,
        serverOptions: sv ? sv.options : '',
        host: sv ? sv.host : '',
        port: sv ? sv.port : '',
        enabled: !(u.commented || acl.commented),
      });
    }

    for (const acl of aclList) {
      if (!usedAcl.has(acl.name)) {
        warnings.push('frontend ' + s.name + ': acl ' + acl.name + ' 没有对应的 use_backend');
      }
    }
  }

  return { entries, secs, backends, frontends, rules, defaults, warnings, hasResolvers, indent, lines: entries.map((e) => e.raw) };
}

/**
 * 由规则表生成配置文本。
 * @param {string} content 原配置文本
 * @param {Array}  rules   规则表
 */
function render(content, rules, defaults) {
  const p = parse(content);
  const entries = p.entries;
  const indent = p.indent;
  const newRules = Array.isArray(rules) ? rules : [];
  const newDefaults = Array.isArray(defaults) ? defaults : null;

  // ---- 1. 把新规则与已有规则对应起来 ----
  const existing = p.rules.slice();
  const usedExisting = new Set();
  const plan = newRules.map((r) => {
    let ex = null;
    if (r.id) {
      const i = existing.findIndex((e, k) => !usedExisting.has(k) && e.id === r.id);
      if (i >= 0) { ex = existing[i]; usedExisting.add(i); }
    }
    if (!ex) {
      const i = existing.findIndex((e, k) => !usedExisting.has(k) && e.frontend === r.frontend && e.domain === r.domain);
      if (i >= 0) { ex = existing[i]; usedExisting.add(i); }
    }
    return { rule: r, ex };
  });

  const deleted = existing.filter((e, i) => !usedExisting.has(i));

  // ---- 2. 收集要改写 / 删除 / 插入的行 ----
  const edits = new Map();        // lineIndex -> 新文本（null = 删除该行）
  const aclInserts = new Map();   // afterIndex -> [文本]
  const useInserts = new Map();   // afterIndex -> [文本]
  const blockInserts = new Map(); // afterIndex -> [文本]

  // 统计各 frontend 里现有的 acl / use_backend / default_backend 位置
  const feInfo = new Map();
  for (const fe of p.frontends) {
    let lastAcl = null, lastUse = null, defLine = null;
    for (let i = fe.section.start + 1; i < fe.section.end; i++) {
      const e = entries[i];
      if (!e.code) continue;
      if (/^acl\s+/i.test(e.code)) lastAcl = i;
      else if (/^use_backend\s+/i.test(e.code)) lastUse = i;
      else if (/^default_backend\s+/i.test(e.code)) defLine = i;
    }
    feInfo.set(fe.name, { fe, lastAcl, lastUse, defLine, usedNames: new Set(fe.acl_names) });
  }

  // 剩余（未被删除的）use_backend 引用的 backend
  const droppedUseLines = new Set(deleted.map((d) => d.useLine));
  const referencedBackends = new Set();
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (!e.code) continue;
    if (droppedUseLines.has(i)) continue;
    let m = e.code.match(/^use_backend\s+(\S+)/i);
    if (m) { referencedBackends.add(m[1]); continue; }
    m = e.code.match(/^default_backend\s+(\S+)/i);
    if (m) referencedBackends.add(m[1]);
  }

  const newBlocks = [];

  for (const { rule, ex } of plan) {
    const feName = rule.frontend || (ex && ex.frontend);
    const info = feInfo.get(feName);
    if (!info) continue;

    const mode = rule.mode || (ex && ex.mode) || info.fe.mode || 'tcp';
    const domain = String(rule.domain == null ? (ex ? ex.domain : '') : rule.domain).trim();
    if (!domain) continue;
    const enabled = rule.enabled !== false;
    const cm = enabled ? '' : '#';   // 注释标记放在缩进之前

    let aclName = ex ? ex.aclName : null;
    if (!aclName) {
      const base = (mode === 'tcp' ? 'sni_' : 'host_') + slug(domain.split(/\s+/)[0]);
      aclName = base;
      let n = 1;
      while (info.usedNames.has(aclName)) aclName = base + '_' + (++n);
    }
    info.usedNames.add(aclName);

    const crit = mode === 'tcp' ? 'req.ssl_sni' : 'hdr(host)';
    const backend = ex ? ex.backend : (rule.backend || defaultBackendName(domain));
    const host = String(rule.host == null ? (ex ? ex.host : '') : rule.host).trim();
    const port = String(rule.port == null ? (ex ? ex.port : '') : rule.port).trim();
    if (!host) continue;

    const opts = (rule.serverOptions !== undefined && rule.serverOptions !== null && rule.serverOptions !== '')
      ? rule.serverOptions
      : (ex && ex.serverOptions ? ex.serverOptions : defaultServerOptions(mode, p.hasResolvers));
    const serverName = (ex && ex.serverName) || rule.serverName || defaultServerName(backend);
    const addr = port ? host + ':' + port : host;
    const serverText = cm + indent + 'server ' + serverName + ' ' + addr + (opts ? ' ' + opts : '');

    const aclText = cm + indent + 'acl ' + aclName + ' ' + crit + ' -i ' + domain;
    const useText = cm + indent + 'use_backend ' + backend + ' if ' + aclName;

    if (ex) {
      edits.set(ex.aclLine, aclText);
      edits.set(ex.useLine, useText);
    } else {
      const aclAnchor = info.lastAcl !== null ? info.lastAcl
        : (info.lastUse !== null ? info.lastUse - 1
          : (info.defLine !== null ? info.defLine - 1 : info.fe.section.end - 1));
      const useAnchor = info.lastUse !== null ? info.lastUse : aclAnchor;
      (aclInserts.get(aclAnchor) || aclInserts.set(aclAnchor, []).get(aclAnchor)).push(aclText);
      (useInserts.get(useAnchor) || useInserts.set(useAnchor, []).get(useAnchor)).push(useText);
      info.lastAcl = aclAnchor;
      info.lastUse = useAnchor;
    }

    // ---- server 行 ----
    const be = p.backends.get(backend);
    if (ex && ex.serverLine !== null && ex.serverLine !== undefined) {
      edits.set(ex.serverLine, serverText);
    } else if (be) {
      // backend 已存在：追加一条 server
      const at = be.section.end - 1;
      (blockInserts.get(at) || blockInserts.set(at, []).get(at)).push(cm + indent + serverText.trim());
    } else {
      const block = [];
      block.push(cm + 'backend ' + backend);
      block.push(cm + indent + 'mode ' + mode);
      if (mode === 'tcp') block.push(cm + indent + 'option tcpka');
      block.push(serverText);
      newBlocks.push({ backend, block });
    }
  }

  // ---- 3. 删除被移除的规则及其独占 backend ----
  for (const d of deleted) {
    edits.set(d.aclLine, null);
    edits.set(d.useLine, null);
    if (d.serverLine !== null && d.serverLine !== undefined) edits.set(d.serverLine, null);
  }
  for (const d of deleted) {
    if (referencedBackends.has(d.backend)) continue;
    const be = p.backends.get(d.backend);
    if (!be) continue;
    let end = be.section.end;
    while (end > be.section.start + 1 && !entries[end - 1].code) end--;
    for (let i = be.section.start; i < end; i++) edits.set(i, null);
  }

  // ---- 3.5 默认回源（default_backend）改写 ----
  if (newDefaults) {
    // 用户在界面上删掉了某个默认回源 -> 移除对应 default_backend 行
    for (const ex of p.defaults) {
      if (!newDefaults.some((d) => d.id === ex.id)) {
        if (ex.defaultLine !== null && ex.defaultLine !== undefined) {
          edits.set(ex.defaultLine, null);
        }
      }
    }
    for (const d of newDefaults) {
      const existing = p.defaults.find((x) => x.id === d.id) || null;
      const feName = d.frontend || (existing ? existing.frontend : null);
      const fe = p.frontends.find((f) => f.name === feName);
      if (!fe) continue;

      const enabled = d.enabled !== false;
      const cm = enabled ? '' : '#';
      const backend = String(d.backend || (existing ? existing.backend : '') || 'be_default').trim();
      if (!backend) continue;

      // ---- default_backend 行 ----
      const defLine = existing ? existing.defaultLine : null;
      const defText = cm + indent + 'default_backend ' + backend;
      if (defLine !== null && defLine !== undefined) {
        edits.set(defLine, defText);
      } else {
        const anchor = fe.section.end - 1;
        (useInserts.get(anchor) || useInserts.set(anchor, []).get(anchor)).push(defText);
      }

      // ---- backend 块 ----
      let be = p.backends.get(backend);
      if (!be && existing) {
        // 改了 backend 名：把原 backend 块整体改名
        const oldBe = p.backends.get(existing.backend);
        if (oldBe) {
          edits.set(oldBe.section.start, 'backend ' + backend);
          be = oldBe;
          // backend 块内其它 server 行不受影响
        }
      }
      if (!be) {
        // 新建 backend 块
        const block = [];
        block.push('backend ' + backend);
        block.push(indent + 'mode ' + (d.mode || fe.mode || 'tcp'));
        if ((d.mode || fe.mode) === 'tcp') block.push(indent + 'option tcpka');
        const dl = d.servers || [];
        for (const sv of dl) {
          const addr = sv.port ? sv.host + ':' + sv.port : sv.host;
          block.push(indent + 'server ' + sv.name + ' ' + addr + (sv.options ? ' ' + sv.options : ''));
        }
        newBlocks.push({ backend, block });
        continue;
      }

      // ---- server 行改写 ----
      const want = Array.isArray(d.servers) ? d.servers : [];
      if (!want.length) continue;
      const cur = be.servers;
      const usedCur = new Set();
      const anchorAt = be.section.end - 1;

      for (const sv of want) {
        const idx = cur.findIndex((c, i) => !usedCur.has(i) && c.name === sv.name);
        let target = null;
        if (idx >= 0) { usedCur.add(idx); target = cur[idx]; }
        const addr = sv.port ? sv.host + ':' + sv.port : sv.host;
        const text = cm + indent + 'server ' + sv.name + ' ' + addr + (sv.options ? ' ' + sv.options : '');
        if (target) {
          edits.set(target.line, text);
        } else {
          (blockInserts.get(anchorAt) || blockInserts.set(anchorAt, []).get(anchorAt)).push(text);
        }
      }
      // 被移除的 server 行
      for (let i = 0; i < cur.length; i++) {
        if (!usedCur.has(i)) edits.set(cur[i].line, null);
      }
    }
  }

  // ---- 4. 输出 ----
  const out = [];
  for (let i = 0; i < entries.length; i++) {
    if (edits.has(i)) {
      const t = edits.get(i);
      if (t !== null && t !== undefined) out.push(t);
    } else {
      out.push(entries[i].raw);
    }
    if (aclInserts.has(i)) for (const l of aclInserts.get(i)) out.push(l);
    if (useInserts.has(i)) for (const l of useInserts.get(i)) out.push(l);
    if (blockInserts.has(i)) for (const l of blockInserts.get(i)) out.push(l);
  }

  // 全新 backend 块追加到文件末尾
  for (const nb of newBlocks) {
    out.push('');
    for (const l of nb.block) out.push(l);
  }

  // 末尾多余空行清理
  while (out.length && out[out.length - 1].trim() === '') out.pop();

  const eol = content.includes('\r\n') ? '\r\n' : '\n';
  return out.join(eol) + eol;
}

/** 概要信息（给前端下拉框用） */
function summarize(content) {
  const p = parse(content);
  return {
    frontends: p.frontends.map((f) => ({ name: f.name, mode: f.mode, default_backend: f.default_backend })),
    backends: Array.from(p.backends.values()).map((b) => ({ name: b.name, mode: b.mode, servers: b.servers.length })),
    defaults: p.defaults.map((d) => ({
      id: d.id, frontend: d.frontend, backend: d.backend, enabled: d.enabled,
      mode: d.mode, serverCount: d.servers.length,
    })),
    warnings: p.warnings,
    has_resolvers: p.hasResolvers,
  };
}

// 只返回 443 统计中出现的名称和域名，不向统计接口传递 server 参数或配置原文。
function qualityDomains(content, stats) {
  if (!content || !stats?.backend_names?.length || !Array.isArray(stats.backends)) return [];
  const { backends, rules, defaults } = parse(content);
  const scope = new Set(stats.backend_names);
  const frontends = new Set(String(stats.frontend_name || '').split(', '));
  const domain = host => typeof host === 'string' && host.length <= 254 &&
    /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}\.?$/i.test(host);
  const names = new Map();
  for (const r of rules) {
    if (!r.enabled || r.criterion !== 'sni' || !frontends.has(r.frontend) || !scope.has(r.backend)) continue;
    if (!names.has(r.backend)) names.set(r.backend, new Set());
    for (const d of r.domains) if (domain(d.replace(/^\*\./, ''))) names.get(r.backend).add(d);
  }
  const fallback = new Set(defaults.filter(d => d.enabled && frontends.has(d.frontend)).map(d => d.backend));
  return stats.backends.filter(b => scope.has(b.name)).map(b => {
    const config = backends.get(b.name);
    const origins = [];
    if (config && !config.section.commented) {
      const servers = new Map(config.servers.map(s => [s.name, s]));
      for (const sv of b.servers || []) {
        const s = servers.get(sv.name);
        if (s && domain(s.host)) origins.push([sv.name, s.host]);
      }
    }
    return { backend:b.name, sni:[...(names.get(b.name) || [])], fallback:fallback.has(b.name), origins };
  });
}

module.exports = {
  parse, render, summarize, slug, qualityDomains,
  defaultServerName, defaultBackendName, defaultServerOptions,
};
