/**
 * 面板侧调度器
 *
 *  1. 分组自动同步：消费 groups.auto_sync / groups.sync_interval（此前是死字段，没有调度器）
 *  2. 后端健康去抖：连续 N 个采集周期异常才标记为异常，避免瞬时抖动误报
 *  3. 告警巡检：探针离线 / 后端异常 / 同步失败 主动推送 webhook
 */
'use strict';

const { db, now, parseJson, isProbeOnline, OFFLINE_AFTER_MS } = require('./db');
const alert = require('./alert');
const log = require('./log');

const TICK_MS = Math.max(1000, Number(process.env.SCHEDULER_TICK_MS || 60 * 1000));
// 后端健康去抖：连续多少个采集周期异常才判定为异常
const DOWN_STREAK_THRESHOLD = Number(process.env.HEALTH_DOWN_STREAK || 2);
// 上游恢复同样需要连续 N 个周期，避免"抖一下就好"反复横跳
const UP_STREAK_THRESHOLD = Number(process.env.HEALTH_UP_STREAK || 2);

// 分组自动同步的下次执行时间（内存态，面板重启后重算）
const groupNextRun = new Map();

/** 计算某分组的自动同步间隔（分钟），0 表示不自动同步 */
function groupIntervalMinutes(group) {
  if (!group || !group.auto_sync) return 0;
  let mins = Number(group.sync_interval) || 0;
  if (mins <= 0) mins = 15; // 打开了自动同步但没设间隔 -> 默认 15 分钟
  return Math.max(1, mins);
}

/** 首次调度时给分组安排下次执行时间（错开各组，避免同时打满） */
function ensureScheduled(group) {
  const id = group.id;
  if (groupNextRun.has(id)) return groupNextRun.get(id);
  const mins = groupIntervalMinutes(group);
  if (!mins) return 0;
  // 错峰：在 0~mins 分钟内随机偏移
  const offset = Math.floor(Math.random() * mins * 60 * 1000);
  const at = Date.now() + offset;
  groupNextRun.set(id, at);
  return at;
}

/**
 * 分组自动同步调度。syncGroup 在循环顶部 require，避免与 sync.js 的循环依赖。
 */
async function runAutoSync() {
  const sync = require('./sync');
  const groups = db.prepare('SELECT * FROM groups WHERE auto_sync = 1').all();
  const nowTs = Date.now();
  for (const g of groups) {
    const at = ensureScheduled(g);
    if (!at) continue;
    if (nowTs < at) continue;
    // 重新安排下一次（无论本次成功与否）
    const mins = groupIntervalMinutes(g);
    groupNextRun.set(g.id, nowTs + mins * 60 * 1000);
    const servers = db.prepare('SELECT COUNT(*) c FROM servers WHERE group_id = ? AND enabled = 1').get(g.id).c;
    if (!servers) continue;
    try {
      const r = await sync.syncGroup(g.id, { skipUnchanged: true, reload: true });
      const failed = (r.results || []).filter(x => !x.ok);
      if (failed.length) {
        alert.raiseAlert({
          type: 'auto_sync_partial', level: 'warning',
          serverName: '', groupId: g.id,
          message: `分组「${g.name}」自动同步部分失败（${failed.length}/${(r.results || []).length} 台）`,
          detail: failed.map(x => `${x.server}: ${x.error || '未知错误'}`).join('\n').slice(0, 2000),
        });
      }
    } catch (e) {
      console.error('[scheduler] 分组自动同步异常:', e.name, e.message);
    }
  }
}

/**
 * 后端健康去抖。
 *
 * 每次采集到 stats 后调用：
 *   - down_streak 累加；达到阈值才标记 debounced_down = 1
 *   - up_streak 累加；达到阈值才标记 debounced_up = 1
 * 返回去抖后的健康状态，供前端展示。
 */
function updateHealth(serverId, srvUp, srvDown, srvTotal) {
  const down = Number(srvDown) || 0;
  const up = Number(srvUp) || 0;
  const total = Number(srvTotal) || 0;
  let st = db.prepare('SELECT * FROM health_state WHERE server_id = ?').get(serverId);
  if (!st) {
    db.prepare('INSERT INTO health_state (server_id) VALUES (?)').run(serverId);
    st = db.prepare('SELECT * FROM health_state WHERE server_id = ?').get(serverId);
  }
  let downStreak = Number(st.down_streak || 0);
  let upStreak = Number(st.up_streak || 0);
  let debouncedDown = Number(st.debounced_down || 0);
  let debouncedUp = Number(st.debounced_up || 0);

  const hasDown = down > 0;
  const hasUp = total > 0 && up > 0;

  if (hasDown) { downStreak++; upStreak = 0; }
  else if (hasUp) { upStreak++; downStreak = 0; }

  if (!debouncedDown && downStreak >= DOWN_STREAK_THRESHOLD) debouncedDown = 1;
  if (debouncedDown && upStreak >= UP_STREAK_THRESHOLD) debouncedDown = 0;
  debouncedUp = debouncedDown ? 0 : (total > 0 && up > 0 ? 1 : 0);

  db.prepare(`UPDATE health_state SET down_streak=?, up_streak=?, debounced_down=?, debounced_up=?,
              last_down_count=?, updated_at=? WHERE server_id=?`)
    .run(downStreak, upStreak, debouncedDown, debouncedUp, down, now(), serverId);

  return {
    down_streak: downStreak,
    up_streak: upStreak,
    debounced_down: debouncedDown,
    debounced_up: debouncedUp,
    threshold: DOWN_STREAK_THRESHOLD,
  };
}

/** 读取某服务器的去抖健康状态 */
function getHealth(serverId) {
  const st = db.prepare('SELECT * FROM health_state WHERE server_id = ?').get(serverId);
  if (!st) {
    return { down_streak: 0, up_streak: 0, debounced_down: 0, debounced_up: 0, threshold: DOWN_STREAK_THRESHOLD };
  }
  return {
    down_streak: Number(st.down_streak || 0),
    up_streak: Number(st.up_streak || 0),
    debounced_down: Number(st.debounced_down || 0),
    debounced_up: Number(st.debounced_up || 0),
    last_down_count: Number(st.last_down_count || 0),
    threshold: DOWN_STREAK_THRESHOLD,
  };
}

/**
 * 告警巡检：检查探针离线。
 * 由定时器周期调用（agent 心跳 5s，离线判定 3 分钟）。
 */
function checkOfflineAlerts() {
  const cfg = alert.alertSettings();
  if (!cfg.enabled || !cfg.offline) return 0;
  const thresholdMs = Math.max(1, Number(cfg.offline_minutes) || 10) * 60 * 1000;
  const servers = db.prepare('SELECT * FROM servers WHERE enabled = 1').all();
  let raised = 0;
  for (const s of servers) {
    if (s.management_mode === 'ssh') continue; // SSH 模式没有心跳概念
    // 离线判定：优先使用心跳新鲜度，阈值取用户配置（分钟）
    const lastSeen = s.last_seen ? new Date(s.last_seen).getTime() : 0;
    const offline = lastSeen ? (Date.now() - lastSeen > thresholdMs) : true;
    if (offline) {
      const key = 'offline:' + s.id;
      if (alert.shouldRaise(key, cfg.cooldown)) {
        const seen = s.last_seen ? new Date(s.last_seen).toLocaleString('zh-CN', { hour12: false }) : '从未上线';
        alert.raiseAlert({
          type: 'probe_offline', level: 'critical',
          serverId: s.id, serverName: s.name, groupId: s.group_id,
          message: `探针离线：${s.name}（${s.host || '未知 IP'}），最后心跳 ${seen}`,
          detail: `离线判定阈值 ${Math.round(thresholdMs / 1000)} 秒（约 ${cfg.offline_minutes} 分钟无心跳）`,
        });
        raised++;
      }
    }
  }
  return raised;
}

/**
 * 后端异常告警：基于去抖后的状态，避免抖动误报。
 */
function checkBackendAlerts() {
  const cfg = alert.alertSettings();
  if (!cfg.enabled || !cfg.backend) return 0;
  const servers = db.prepare('SELECT * FROM servers WHERE enabled = 1').all();
  let raised = 0;
  for (const s of servers) {
    const h = getHealth(s.id);
    if (!h.debounced_down) continue;
    const st = parseJson(s.stats_json, null);
    const down = st ? Number(st.srv_down || 0) : 0;
    const total = st ? Number(st.srv_total || 0) : 0;
    const key = 'backend:' + s.id;
    if (alert.shouldRaise(key, cfg.cooldown)) {
      alert.raiseAlert({
        type: 'backend_down', level: 'warning',
        serverId: s.id, serverName: s.name, groupId: s.group_id,
        message: `后端异常：${s.name} 有 ${down}/${total} 个后端不可用（连续 ${h.down_streak} 次采集确认）`,
        detail: `判定阈值：连续 ${h.threshold} 个采集周期异常`,
      });
      raised++;
    }
  }
  return raised;
}

/**
 * 强制让某分组的自动同步计划立即到期（测试 / 手动触发用）。
 */
function forceDue(groupId) {
  const g = db.prepare('SELECT * FROM groups WHERE id = ?').get(groupId);
  if (!g) return false;
  if (!groupIntervalMinutes(g)) return false;
  groupNextRun.set(groupId, Date.now() - 1);
  return true;
}

/** 定时器主入口 */
function tick() {
  try { checkOfflineAlerts(); } catch (e) { console.error('[scheduler] 离线告警异常:', e.message); }
  try { checkBackendAlerts(); } catch (e) { console.error('[scheduler] 后端告警异常:', e.message); }
  runAutoSync().catch(e => console.error('[scheduler] 自动同步异常:', e.message));
}

function start() {
  // 启动时先安排分组计划
  try {
    for (const g of db.prepare('SELECT * FROM groups WHERE auto_sync = 1').all()) ensureScheduled(g);
  } catch (e) { /* ignore */ }
  setInterval(tick, TICK_MS).unref();
  console.log('[scheduler] 已启动：分组自动同步 / 健康去抖 / 告警巡检');
}

module.exports = {
  start, tick, runAutoSync, updateHealth, getHealth, forceDue, TICK_MS,
  checkOfflineAlerts, checkBackendAlerts, groupIntervalMinutes,
  DOWN_STREAK_THRESHOLD, UP_STREAK_THRESHOLD,
};