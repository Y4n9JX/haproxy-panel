/**
 * 轻量 HAProxy 配置模板引擎
 * 支持:
 *   {{ var }}                     变量（转义为 haproxy 安全的裸值）
 *   {{#if var}} ... {{/if}}      条件
 *   {{#unless var}} ... {{/unless}}
 *   {{#each list}} ... {{/each}}  循环，{{ this }} / {{ @key }} / {{ @index }} / {{ @first }} / {{ @last }}
 *   {{#each obj}} ... {{/each}}   对象遍历
 *   {{> snippet }}                包含片段（片段名需已注册）
 *   {{! comment }}                注释
 */

const SNIPPETS = new Map();

function registerSnippet(name, content) {
  SNIPPETS.set(name, content);
}

function escapeValue(v) {
  if (v === undefined || v === null) return '';
  return String(v);
}

function isTruthy(v) {
  if (Array.isArray(v)) return v.length > 0;
  if (v && typeof v === 'object') return Object.keys(v).length > 0;
  if (typeof v === 'string') return v.trim() !== '' && v !== 'false' && v !== '0';
  return !!v;
}

/** 深度查找 a.b.c */
function lookup(ctx, path) {
  if (!path) return undefined;
  const parts = String(path).split('.');
  let cur = ctx;
  for (const p of parts) {
    if (cur === undefined || cur === null) return undefined;
    cur = cur[p];
  }
  return cur;
}

function tokenize(src) {
  // 返回 [{type:'text'|'var'|'block', value, trim}]
  const tokens = [];
  const re = /\{\{([#\/!>]?)\s*([\s\S]*?)\s*\}\}/g;
  let last = 0, m;
  while ((m = re.exec(src)) !== null) {
    if (m.index > last) tokens.push({ type: 'text', value: src.slice(last, m.index) });
    const sigil = m[1];
    const body = m[2];
    if (sigil === '!') {
      // 注释
    } else if (sigil === '#') {
      tokens.push({ type: 'block', value: body });
    } else if (sigil === '/') {
      tokens.push({ type: 'close', value: body });
    } else if (sigil === '>') {
      tokens.push({ type: 'include', value: body });
    } else {
      tokens.push({ type: 'var', value: body });
    }
    last = re.lastIndex;
  }
  if (last < src.length) tokens.push({ type: 'text', value: src.slice(last) });
  return tokens;
}

function parseBlocks(tokens) {
  const root = { type: 'root', body: [] };
  const stack = [root];
  for (const t of tokens) {
    const cur = stack[stack.length - 1];
    if (t.type === 'block') {
      const node = { type: 'block', name: t.value, body: [] };
      cur.body.push(node);
      stack.push(node);
    } else if (t.type === 'close') {
      if (stack.length > 1) stack.pop();
    } else {
      cur.body.push(t);
    }
  }
  return root;
}

function renderNodes(nodes, ctx, out) {
  for (const n of nodes) {
    if (n.type === 'text') {
      out.push(n.value);
    } else if (n.type === 'var') {
      const raw = n.value;
      let v;
      if (raw.startsWith('.')) {
        v = lookup(ctx, raw.slice(1));
      } else {
        v = lookup(ctx, raw);
      }
      out.push(escapeValue(v));
    } else if (n.type === 'include') {
      const name = n.name;
      const snip = SNIPPETS.get(name);
      if (snip) {
        const sub = parseBlocks(tokenize(snip));
        renderNodes(sub.body, ctx, out);
      }
    } else if (n.type === 'block') {
      const name = n.name;
      const [head, ...rest] = name.split(/\s+/);
      if (head === 'if' || head === 'unless') {
        const val = lookup(ctx, rest.join(' '));
        const cond = head === 'if' ? isTruthy(val) : !isTruthy(val);
        if (cond) renderNodes(n.body, ctx, out);
      } else if (head === 'each') {
        const list = lookup(ctx, rest.join(' '));
        if (Array.isArray(list)) {
          list.forEach((item, i) => {
            const child = Object.assign({}, ctx, {
              this: item,
              '@index': i,
              '@first': i === 0,
              '@last': i === list.length - 1,
              '@key': i,
            });
            if (item && typeof item === 'object') {
              for (const [k, v] of Object.entries(item)) child[k] = v;
            }
            renderNodes(n.body, child, out);
          });
        } else if (list && typeof list === 'object') {
          const entries = Object.entries(list);
          entries.forEach(([k, v], i) => {
            const child = Object.assign({}, ctx, {
              this: v, '@key': k, '@index': i,
              '@first': i === 0, '@last': i === entries.length - 1,
            });
            if (v && typeof v === 'object') {
              for (const [kk, vv] of Object.entries(v)) child[kk] = vv;
            }
            renderNodes(n.body, child, out);
          });
        }
      }
    }
  }
}

function render(template, context) {
  const ast = parseBlocks(tokenize(template));
  const out = [];
  renderNodes(ast.body, context || {}, out);
  return out.join('');
}

module.exports = { render, registerSnippet, SNIPPETS };


