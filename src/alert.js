/**
 * 审计日志 + 告警模块
 *
 * 审计：记录敏感操作（登录、增删改、模板变更、批量操作等）。
 * 告警：探针离线 / 后端异常 / 同步失败，通过 Webhook 主动推送。
 */
'use strict';

const { db, now, getSetting, setSetting, logAudit } = require('./db');

// ---------------- 审计 ----------------
function audit(req, action, extra = {}) {
  let username = '', userId = '';
  try {
    const u = extra.user || null;
    if (u) { username = u.username || ''; userId = u.id || ''; }
  } catch { /* ignore */ }
  let ip = '';
  try {
    ip = (req && req.socket && req.socket.remoteAddress) || '';
    if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  } catch { /* ignore */ }
  try {
    logAudit({
      userId, username, action,
      targetType: extra.targetType || '',
      targetId: extra.targetId || '',
      targetName: extra.targetName || '',
      detail: extra.detail || '',
      ip,
    });
  } catch (e) {
    console.error('[audit] 写入失败:', e.message);
  }
}

// ---------------- 告警 ----------------
const ALERT_KEYS = {
  webhook: 'alert_webhook',
  enabled: 'alert_enabled',
  offline: 'alert_offline_enabled',
  offlineMinutes: 'alert_offline_minutes',
  backend: 'alert_backend_enabled',
  syncFail: 'alert_sync_fail_enabled',
  debounce: 'alert_debounce_minutes',
  cooldown: 'alert_cooldown_minutes',
};

// 探针离线告警阈值（分钟）——超过该时长未收到心跳即告警
const OFFLINE_MINUTES = Number(process.env.ALERT_OFFLINE_MINUTES || 10);

function alertSettings() {
  return {
    enabled: getSetting(ALERT_KEYS.enabled, '1') === '1',
    webhook: getSetting(ALERT_KEYS.webhook, ''),
    offline: getSetting(ALERT_KEYS.offline, '1') === '1',
    offline_minutes: Number(getSetting(ALERT_KEYS.offlineMinutes,String(OFFLINE_MINUTES))) || 10,
    backend: getSetting(ALERT_KEYS.backend, '1') === '1',
    syncFail: getSetting(ALERT_KEYS.syncFail, '1') === '1',
    debounce: Number(getSetting(ALERT_KEYS.debounce, '5')) || 5,
    cooldown: Number(getSetting(ALERT_KEYS.cooldown, '30')) || 30,
  };
}

function saveAlertSettings(obj) {
  const s = alertSettings();
  // 兼容前端/外部调用的多种字段命名（snake_case 与 camelCase 都接受）
  const pick = (...names) => {
    for (const n of names) if (obj[n] !== undefined) return obj[n];
    return undefined;
  };
  const offlineVal = pick('offline');
  const syncFailVal = pick('syncFail', 'sync_fail');
  const cooldownVal = pick('cooldown', 'cooldown_minutes');
  const minutes = Number(pick('offline_minutes','offlineMinutes') ?? s.offline_minutes);
  if (!Number.isSafeInteger(minutes) || minutes<1) throw Error('离线阈值须为正整数分钟');
  const next = {
    offline_minutes:minutes,
    enabled: pick('enabled') === undefined ? s.enabled : !!pick('enabled'),
    webhook: pick('webhook') === undefined ? s.webhook : String(pick('webhook') || '').trim(),
    offline: offlineVal === undefined ? s.offline : !!offlineVal,
    backend: pick('backend') === undefined ? s.backend : !!pick('backend'),
    syncFail: syncFailVal === undefined ? s.syncFail : !!syncFailVal,
    debounce: pick('debounce') === undefined ? s.debounce : Math.max(0, Number(pick('debounce')) || 0),
    cooldown: cooldownVal === undefined ? s.cooldown : Math.max(0, Number(cooldownVal) || 0),
  };
  setSetting(ALERT_KEYS.enabled, next.enabled ? '1' : '0');
  setSetting(ALERT_KEYS.webhook, next.webhook);
  setSetting(ALERT_KEYS.offlineMinutes,String(next.offline_minutes));
  setSetting(ALERT_KEYS.offline, next.offline ? '1' : '0');
  setSetting(ALERT_KEYS.backend, next.backend ? '1' : '0');
  setSetting(ALERT_KEYS.syncFail, next.syncFail ? '1' : '0');
  setSetting(ALERT_KEYS.debounce, String(next.debounce));
  setSetting(ALERT_KEYS.cooldown, String(next.cooldown));
  return next;
}

/** 记录一条告警事件（落库 + 可选 webhook 推送） */
function raiseAlert({ type, level = 'warning', serverId = '', serverName = '', groupId = '', message, detail = '' }) {
  const msg = String(message || '').trim();
  if (!msg) return null;
  const row = {
    id: 0, type, level, server_id: serverId, server_name: serverName,
    group_id: groupId, message: msg, detail: detail ? String(detail).slice(0, 4000) : '',
    created_at: now(),
  };
  db.prepare(`INSERT INTO alert_events (type,level,server_id,server_name,group_id,message,detail,created_at)
              VALUES (?,?,?,?,?,?,?,?)`)
    .run(row.type, row.level, row.server_id, row.server_name, row.group_id, row.message, row.detail, row.created_at);
  try {
    sendWebhook(row);
  } catch (e) {
    console.error('[alert] webhook 推送失败:', e.message);
  }
  return row;
}

function listAlerts(limit = 100) {
  const lim = Math.min(Number(limit) || 100, 500);
  return db.prepare('SELECT * FROM alert_events ORDER BY id DESC LIMIT ?').all(lim);
}

function clearAlerts() {
  db.prepare('DELETE FROM alert_events').run();
}

/** 简单的 webhook 推送（钉钉/飞书/Telegram/Slack 通用 JSON） */
function sendWebhook(row) {
  const cfg = alertSettings();
  if (!cfg.enabled || !cfg.webhook) return false;
  const text = `[HAProxy 面板] ${row.level === 'critical' ? '严重' : '警告'}: ${row.message}`
    + (row.server_name ? `\n服务器: ${row.server_name}` : '')
    + (row.detail ? `\n详情: ${row.detail}` : '');
  const body = JSON.stringify({
    msg_type: 'text',
    text: { content: text },
    content: text,
    message: text,
  });
  // 同步 HTTP（超时不阻塞主流程）
  try {
    const u = new URL(cfg.webhook);
    const mod = u.protocol === 'https:' ? require('node:https') : require('node:http');
    const req = mod.request({
      hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search, method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) },
      timeout: 8000,
    }, res => { res.resume(); });
    req.on('error', () => {});
    req.on('timeout', () => req.destroy());
    req.write(body);
    req.end();
    return true;
  } catch (e) {
    console.error('[alert] webhook 请求构造失败:', e.message);
    return false;
  }
}

/**
 * 告警去重与冷却：同一服务器同一类型在冷却期内不重复推送。
 * 冷却期默认 30 分钟，避免离线机器每分钟推一次。
 */
const alertState = new Map();
function shouldRaise(key, cooldownMin) {
  const cd = (Number(cooldownMin) || 30) * 60 * 1000;
  const last = alertState.get(key);
  if (last && Date.now() - last < cd) return false;
  alertState.set(key, Date.now());
  return true;
}

function syncFailure(server,message,automatic=false) {
  const cfg=alertSettings();
  if(!cfg.enabled || !cfg.syncFail || !shouldRaise('sync:'+server.id,cfg.cooldown)) return;
  raiseAlert({type:automatic?'auto_sync_partial':'sync_failed',serverId:server.id,serverName:server.name,
    groupId:server.group_id,message:(automatic?'自动同步失败':'同步失败')+' · '+server.name,
    detail:String(message || '执行失败').slice(0,500)});
}

module.exports = { syncFailure, audit, alertSettings, saveAlertSettings, raiseAlert, listAlerts, clearAlerts, shouldRaise, ALERT_KEYS };