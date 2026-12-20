/**
 * 面板侧调度器
 *
 *  1. 分组自动同步：消费 groups.auto_sync / groups.sync_interval（此前是死字段，没有调度器）
 *  2. 后端健康去抖：连续 N 个采集周期异常才标记为异常，避免瞬时抖动误报
 *  3. 告警巡检：探针离线 / 后端异常 / 同步失败 主动推送 webhook
 */
'use strict';

const { db, DATA_DIR, now, parseJson, isProbeOnline, OFFLINE_AFTER_MS } = require('./db');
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

/**
 * 首次调度时给分组安排下次执行时间。
 *
 * 关键点：首次不能随机错峰整个间隔，否则「刚打开自动同步」的分组
 * 最长要等满一个间隔才会跑第一次，用户会以为功能没生效。
 * 这里首次固定在 5~30 秒内触发；错峰改由后续轮次的「相位偏移」实现。
 */
const FIRST_DELAY_MIN_MS = 5000;
const FIRST_DELAY_MAX_MS = 30000;

/**
 * 分组相位：把 [0, span) 均分成 N 个槽位，用哈希把分组稳定地映射到某个槽位。
 * 槽位比纯取模更均匀，不同组不会挤在一起。
 */
function groupPhaseOffset(groupId, span) {
  if (!span || span <= 0) return 0;
  const SLOTS = 60; // 最多 60 个槽位，超过 15 分钟间隔也能保证 15 秒以上间隔
  let h = 2166136261;
  const s = String(groupId);
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  const slot = h % SLOTS;
  return Math.floor((slot / SLOTS) * span);
}

/**
 * 下一次执行时间：周期严格等于 mins 分钟。
 * 做法：把时间轴按 span 对齐成「槽位边界」，
 * 每个分组在同一组边界里再偏移自己的相位槽，从而既周期精确又彼此错开。
 */
function nextRunAt(groupId, mins, fromTs) {
  const span = Math.max(1000, Math.round(mins * 60 * 1000));
  const phase = groupPhaseOffset(groupId, span);
  let k = Math.floor((fromTs - phase) / span) + 1;
  let at = phase + k * span;
  // 保证严格大于 fromTs（浮点取整可能落到边界上）
  while (at <= fromTs) { k++; at = phase + k * span; }
  return at;
}

function ensureScheduled(group) {
  const id = group.id;
  if (groupNextRun.has(id)) return groupNextRun.get(id);
  const mins = groupIntervalMinutes(group);
  if (!mins) return 0;
  // 首次尽快触发（5~30 秒内）：不能让刚打开自动同步的分组干等一个完整周期
  const at = Date.now() + FIRST_DELAY_MIN_MS + Math.floor(Math.random() * (FIRST_DELAY_MAX_MS - FIRST_DELAY_MIN_MS));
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
    // 重新安排下一次（无论本次成功与否）：间隔 + 该组的稳定相位偏移，避免所有组同时打满
    const mins = groupIntervalMinutes(g);
    groupNextRun.set(g.id, nextRunAt(g.id, mins, nowTs));
    const servers = db.prepare('SELECT COUNT(*) c FROM servers WHERE group_id = ? AND enabled = 1 AND sync_enabled = 1').get(g.id).c;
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
function freshStats(ts,at=Date.now()) {
  const age=at-Date.parse(ts);
  return age>=-5000 && age<=60000;
}
function getHealth(serverId,server=db.prepare('SELECT stats_at,management_mode,last_seen,agent_status FROM servers WHERE id=?').get(serverId)) {
  const fresh=freshStats(server?.stats_at) && (server?.management_mode==='ssh'||isProbeOnline(server));
  if (!fresh) return {stale:true,down_streak:0,up_streak:0,debounced_down:0,debounced_up:0,threshold:DOWN_STREAK_THRESHOLD};
  const st = db.prepare('SELECT * FROM health_state WHERE server_id = ?').get(serverId);
  if (!st) {
    return { stale:false, down_streak: 0, up_streak: 0, debounced_down: 0, debounced_up: 0, threshold: DOWN_STREAK_THRESHOLD };
  }
  return {
    stale:false, down_streak: Number(st.down_streak || 0),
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
    if (s.management_mode !== 'ssh' && !isProbeOnline(s)) continue;
    const h = getHealth(s.id,s);
    if (h.stale) {
      if (s.stats_at && parseJson(s.stats_json,null)?.srv_total>0 && alert.shouldRaise('stale:'+s.id,cfg.cooldown)) {
        alert.raiseAlert({type:'sample_stale',serverId:s.id,serverName:s.name,groupId:s.group_id,
          message:'后端采样已过期，最后采样时间 '+s.stats_at});
        raised++;
      }
      continue;
    }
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

function diskUsage(){
  const {blocks,bfree,bavail,bsize}=require('node:fs').statfsSync(DATA_DIR);
  const used=blocks-bfree;
  if (used+bavail<=0) return null;
  return {percent:Math.ceil(100*used/(used+bavail)),available:bavail*bsize};
}
function checkDisk(){
  const disk=diskUsage();
  const cfg=alert.alertSettings();
  if (disk && disk.percent>=90 && cfg.enabled && alert.shouldRaise('disk',cfg.cooldown)) {
    alert.raiseAlert({type:'disk_usage',level:disk.percent>=95?'critical':'warning',
      message:'面板数据分区已用 '+disk.percent+'%，剩余 '+(disk.available/1073741824).toFixed(1)+' GiB'});
  }
}

// 按批清理过期记录，保留活跃任务、配置版本和全部流量统计。
function pruneHistory(at=Date.now()){
  const policy=[
    ['probe_tasks','updated_at','TASK_RETENTION_DAYS',30,"AND status IN ('ok','error','skipped','timeout')"],
    ['sync_logs','created_at','LOG_RETENTION_DAYS',90,''],
    ['alert_events','created_at','LOG_RETENTION_DAYS',90,''],
    ['audit_log','created_at','AUDIT_RETENTION_DAYS',180,'']
  ];
  const counts={};
  for(const [table,column,key,fallback,filter] of policy) {
    const days=Number(process.env[key]??fallback);
    if (days===0) continue;
    const keep=Number.isInteger(days)&&days>=1&&days<=36500?days:fallback;
    counts[table]=db.prepare(`DELETE FROM ${table} WHERE rowid IN
      (SELECT rowid FROM ${table} WHERE ${column}<? ${filter} LIMIT 1000)`)
      .run(new Date(at-keep*86400000).toISOString()).changes;
  }
  return counts;
}

/** 定时器主入口 */
function tick() {
  try { checkDisk(); } catch(e){ console.error('[disk]',e.message); }
  try { checkOfflineAlerts(); } catch (e) { console.error('[scheduler] 离线告警异常:', e.message); }
  try { checkBackendAlerts(); } catch (e) { console.error('[scheduler] 后端告警异常:', e.message); }
  runAutoSync().catch(e => console.error('[scheduler] 自动同步异常:', e.message));
}

function start() {
  // 启动时先安排分组计划
  try {
    for (const g of db.prepare('SELECT * FROM groups WHERE auto_sync = 1').all()) ensureScheduled(g);
  } catch (e) { /* ignore */ }
  function cleanup(){
    try { pruneHistory(); } catch(e){ console.error('[retention]',e.message); }
  }
  cleanup();
  setInterval(cleanup,3600000).unref();
  setInterval(tick, TICK_MS).unref();
  console.log('[scheduler] 已启动：分组自动同步 / 健康去抖 / 告警巡检');
}

module.exports = { freshStats, diskUsage, pruneHistory, checkDisk,
  nextRunAt, groupPhaseOffset, start, tick, runAutoSync, updateHealth, getHealth, forceDue, TICK_MS,
  checkOfflineAlerts, checkBackendAlerts, groupIntervalMinutes,
  DOWN_STREAK_THRESHOLD, UP_STREAK_THRESHOLD,
};