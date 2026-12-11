/**
 * 同步日志落库（被 sync.js 与 probe.js 共用，避免循环依赖）。
 */
const { db, now } = require('./db');

function logSync({ serverId, serverName, groupId, groupName, action, status, message, changes }) {
  db.prepare(`
    INSERT INTO sync_logs (server_id, server_name, group_id, group_name, action, status, message, changes, created_at)
    VALUES (?,?,?,?,?,?,?,?,?)
  `).run(serverId || null, serverName || null, groupId || null, groupName || null,
    action, status, message || '', JSON.stringify(changes || {}), now());
}

module.exports = { logSync };
