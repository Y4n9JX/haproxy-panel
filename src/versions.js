/**
 * 配置版本历史 + 独立模板管理
 *
 * 版本历史：每次同步/导入都存一版，可查看、对比、一键回滚。
 * 模板：把配置模板从「分组内嵌文本」抽成独立实体，多个分组可引用同一模板。
 */
'use strict';

const { db, uid, now, parseJson } = require('./db');

// ---------------- 配置版本历史 ----------------
const MAX_VERSIONS_PER_SERVER = 50;

/** 保存一个配置版本（内容去重：与上一版相同则跳过） */
function saveVersion(serverId, content, opts = {}) {
  if (!serverId || typeof content !== 'string' || !content.trim()) return null;
  const s = db.prepare('SELECT id,name,group_id FROM servers WHERE id = ?').get(serverId);
  if (!s) return null;
  const last = db.prepare('SELECT content FROM config_versions WHERE server_id = ? ORDER BY id DESC LIMIT 1').get(serverId);
  // force=true 时不跳过重复内容：回滚等「动作」必须留痕，即使内容与上一版相同。
  if (!opts.force && last && last.content === content) return null; // 内容未变，不记新版本

  db.prepare(`INSERT INTO config_versions (server_id,server_name,group_id,content,source,message,created_at)
              VALUES (?,?,?,?,?,?,?)`)
    .run(serverId, s.name, s.group_id || '', content, opts.source || 'sync', opts.message || '', now());
  // 保留最近 N 版，超出的删除
  db.prepare(`DELETE FROM config_versions WHERE server_id = ? AND id NOT IN
              (SELECT id FROM config_versions WHERE server_id = ? ORDER BY id DESC LIMIT ?)`)
    .run(serverId, serverId, MAX_VERSIONS_PER_SERVER);
  return db.prepare('SELECT * FROM config_versions WHERE server_id = ? ORDER BY id DESC LIMIT 1').get(serverId);
}

function listVersions(serverId, limit = 30) {
  const lim = Math.min(Number(limit) || 30, 100);
  const rows = db.prepare('SELECT id,server_id,server_name,group_id,source,message,created_at,LENGTH(content) AS size FROM config_versions WHERE server_id = ? ORDER BY id DESC LIMIT ?')
    .all(serverId, lim);
  return rows;
}

function getVersion(versionId) {
  return db.prepare('SELECT * FROM config_versions WHERE id = ?').get(versionId);
}

function deleteVersion(versionId) {
  db.prepare('DELETE FROM config_versions WHERE id = ?').run(versionId);
  return { ok: true };
}

/** 某服务器是否已有版本历史 */
function hasHistory(serverId) {
  const r = db.prepare('SELECT COUNT(*) c FROM config_versions WHERE server_id = ?').get(serverId);
  return r.c > 0;
}

// ---------------- 独立模板 ----------------
function listTemplates() {
  return db.prepare('SELECT id,name,description,created_at,updated_at,LENGTH(content) AS size FROM templates ORDER BY name').all();
}

function getTemplate(id) {
  return db.prepare('SELECT * FROM templates WHERE id = ?').get(id);
}

function getTemplateByName(name) {
  return db.prepare('SELECT * FROM templates WHERE name = ?').get(String(name || ''));
}

function createTemplate({ name, description, content }) {
  const n = String(name || '').trim();
  if (!n) throw new Error('模板名称不能为空');
  if (getTemplateByName(n)) {
    const e = new Error('模板名称已存在：' + n);
    e.status = 409;
    throw e;
  }
  const id = uid();
  db.prepare('INSERT INTO templates (id,name,description,content,created_at,updated_at) VALUES (?,?,?,?,?,?)')
    .run(id, n, String(description || ''), String(content || ''), now(), now());
  return getTemplate(id);
}

function updateTemplate(id, patch) {
  const t = getTemplate(id);
  if (!t) {
    const e = new Error('template not found');
    e.status = 404;
    throw e;
  }
  if (patch.name !== undefined) {
    const n = String(patch.name || '').trim();
    if (!n) throw new Error('模板名称不能为空');
    const dup = getTemplateByName(n);
    if (dup && dup.id !== id) {
      const e = new Error('模板名称已存在：' + n);
      e.status = 409;
      throw e;
    }
  }
  db.prepare('UPDATE templates SET name=?,description=?,content=?,updated_at=? WHERE id=?')
    .run(patch.name !== undefined ? String(patch.name).trim() : t.name,
      patch.description !== undefined ? String(patch.description) : t.description,
      patch.content !== undefined ? String(patch.content) : t.content,
      now(), id);
  return getTemplate(id);
}

function deleteTemplate(id) {
  // 引用该模板的分组回落到「不引用」（template 清空，保留自身 template 文本）
  db.prepare('UPDATE groups SET template_id = ? WHERE template_id = ?').run('', id);
  db.prepare('DELETE FROM templates WHERE id = ?').run(id);
  return { ok: true };
}

/** 分组引用的模板内容（优先 template_id，其次内嵌 template 文本） */
function resolveGroupTemplate(group) {
  if (!group) return '';
  if (group.template_id) {
    const t = getTemplate(group.template_id);
    if (t && String(t.content || '').trim()) return t.content;
  }
  return String(group.template || '');
}

module.exports = {
  saveVersion, listVersions, getVersion, deleteVersion, hasHistory,
  listTemplates, getTemplate, getTemplateByName, createTemplate, updateTemplate, deleteTemplate,
  resolveGroupTemplate, MAX_VERSIONS_PER_SERVER,
};