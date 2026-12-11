#!/usr/bin/env bash
# HAProxy 探针 Agent 一键安装脚本（幂等）
#
# 用法：
#   curl -fsSL https://raw.githubusercontent.com/Y4n9JX/haproxy-panel/main/agent/install.sh \
#     | bash -s -- --panel http://PANEL_HOST:8787 --token INSTALL_TOKEN
#
#   # 批量装机（同一分组的任意多台机器执行同一条命令，自动建档）
#   curl -fsSL https://raw.githubusercontent.com/Y4n9JX/haproxy-panel/main/agent/install.sh \
#     | bash -s -- --panel http://PANEL_HOST:8787 --group-token GROUP_TOKEN
#
# 参数：
#   --panel <url>     面板地址，如 http://82.152.167.195:8787   （必填）
#   --token <token>   面板生成的一次性安装 Token（绑定单台服务器）    （与 --group-token 二选一）
#   --group-token <t> 面板分组页生成的组安装 Token（组内可多台复用） （与 --token 二选一）
#   --key <key>       直接使用已有 probe_key（与 --token 二选一）
#   --state <dir>     Agent 状态目录，默认 /etc/haproxy-panel
#   --config-path <p> 指定 haproxy 配置文件路径（默认自动探测）
#   --service-name <n> reload 时的 haproxy 服务名，默认由 Agent 自动探测
#   --force           覆盖已安装版本
#
# 说明：
#   - 只安装探针本体与 systemd unit，不修改 haproxy 配置；
#   - 不触碰 MySQL/MariaDB、/etc/my.cnf、Xboard Docker、宝塔组件；
#   - 首次启动会自动读取本机现有 haproxy 配置并回传面板。
#
# 重要：
#   - 一次性安装 Token 与「面板上的那台服务器」绑定，不能跨服务器复用；
#   - 组安装 Token 可在同一分组的任意多台服务器上复用，每台机器会自动建档（以 hostname 命名）；
#   - 装完后请在面板「服务器」页确认状态为「在线」。
set -euo pipefail

PANEL_URL=""
INSTALL_TOKEN=""
GROUP_TOKEN=""
PROBE_KEY=""
STATE_DIR="/etc/haproxy-panel"
INSTALL_DIR="/opt/haproxy-panel"
SERVICE_NAME="haproxy-panel-agent"
HAPROXY_SERVICE=""
CONFIG_PATH=""
FORCE=0
AGENT_URL="https://raw.githubusercontent.com/Y4n9JX/haproxy-panel/main/agent/haproxy-agent.js"
# 加时间戳避免 CDN 缓存拿到旧版本 agent
AGENT_URL="${AGENT_URL}?v=$(date +%s)"

while [ $# -gt 0 ]; do
  case "$1" in
    --panel) PANEL_URL="${2:-}"; shift 2 ;;
    --token) INSTALL_TOKEN="${2:-}"; shift 2 ;;
    --group-token) GROUP_TOKEN="${2:-}"; shift 2 ;;
    --key) PROBE_KEY="${2:-}"; shift 2 ;;
    --state) STATE_DIR="${2:-}"; shift 2 ;;
    --config-path) CONFIG_PATH="${2:-}"; shift 2 ;;
    --service-name) HAPROXY_SERVICE="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    -h|--help)
      grep -E '^#' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$PANEL_URL" ]; then
  echo "[install] 错误：缺少 --panel <面板地址>" >&2
  exit 2
fi
if [ -z "$INSTALL_TOKEN" ] && [ -z "$GROUP_TOKEN" ] && [ -z "$PROBE_KEY" ]; then
  echo "[install] 错误：缺少 --token <安装Token>、--group-token <组安装Token> 或 --key <probe_key>" >&2
  exit 2
fi
if [ -n "$INSTALL_TOKEN" ] && [ -n "$GROUP_TOKEN" ]; then
  echo "[install] 错误：--token 与 --group-token 只能二选一" >&2
  exit 2
fi

log() { echo "[install] $*"; }

# ---- 依赖检查 ----
if ! command -v node >/dev/null 2>&1; then
  echo "[install] 检测到未安装 Node.js，正在安装..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y nodejs ca-certificates >/dev/null 2>&1 || {
      echo "[install] Node.js 安装失败，请手动安装 Node.js >= 18 后重试" >&2; exit 1; }
  elif command -v yum >/dev/null 2>&1; then
    yum install -y nodejs >/dev/null 2>&1 || { echo "[install] Node.js 安装失败" >&2; exit 1; }
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache nodejs >/dev/null 2>&1 || { echo "[install] Node.js 安装失败" >&2; exit 1; }
  else
    echo "[install] 无法自动安装 Node.js，请手动安装 Node.js >= 18" >&2
    exit 1
  fi
fi

NODE_VER="$(node -v 2>/dev/null || echo v0)"
NODE_MAJOR="$(printf '%s' "$NODE_VER" | sed 's/^v//' | cut -d. -f1)"
if [ "$NODE_MAJOR" -lt 18 ] 2>/dev/null; then
  echo "[install] Node.js 版本过低（$NODE_VER），需要 >= 18" >&2
  exit 1
fi
log "Node.js: $NODE_VER"

# ---- 下载 agent ----
mkdir -p "$INSTALL_DIR" "$STATE_DIR"
chmod 700 "$STATE_DIR"
# 始终拉取最新版本，避免旧 agent 不认识新增参数（如 --group-token）
if [ "$FORCE" -eq 1 ] || [ ! -f "$INSTALL_DIR/haproxy-agent.js" ] || ! grep -q "group-token" "$INSTALL_DIR/haproxy-agent.js" 2>/dev/null; then
  log "下载 agent 到 $INSTALL_DIR/haproxy-agent.js"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$AGENT_URL" -o "$INSTALL_DIR/haproxy-agent.js"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$INSTALL_DIR/haproxy-agent.js" "$AGENT_URL"
  else
    echo "[install] 需要 curl 或 wget" >&2; exit 1
  fi
else
  log "agent 已是最新，跳过下载（--force 可覆盖）"
fi
chmod 755 "$INSTALL_DIR/haproxy-agent.js"

if [ -n "$GROUP_TOKEN" ]; then
  CRED_ARG="--group-token $GROUP_TOKEN"
elif [ -n "$INSTALL_TOKEN" ]; then
  CRED_ARG="--token $INSTALL_TOKEN"
else
  CRED_ARG="--key $PROBE_KEY"
fi
if [ -n "$CONFIG_PATH" ]; then
  CRED_ARG="$CRED_ARG --config-path $CONFIG_PATH"
fi
if [ -n "$HAPROXY_SERVICE" ]; then
  CRED_ARG="$CRED_ARG --service-name $HAPROXY_SERVICE"
fi

# ---- systemd unit ----
if command -v systemctl >/dev/null 2>&1; then
  log "写入 systemd unit: $SERVICE_NAME"
  cat > "/etc/systemd/system/$SERVICE_NAME.service" <<UNIT
[Unit]
Description=HAProxy Panel Agent (probe mode)
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
ExecStart=/usr/bin/env node $INSTALL_DIR/haproxy-agent.js --panel $PANEL_URL --state $STATE_DIR $CRED_ARG
Restart=on-failure
RestartSec=15
User=root
NoNewPrivileges=yes
PrivateTmp=yes
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
  systemctl reset-failed "$SERVICE_NAME" >/dev/null 2>&1 || true
  systemctl restart "$SERVICE_NAME"
  # agent 注册需要一两秒，轮询等待而不是固定 sleep 2
  ACTIVE=0
  for i in $(seq 1 15); do
    if systemctl is-active --quiet "$SERVICE_NAME"; then ACTIVE=1; break; fi
    sleep 1
  done
  if [ "$ACTIVE" -eq 1 ]; then
    log "服务已启动: $SERVICE_NAME"
  else
    if [ -n "$GROUP_TOKEN" ]; then
      echo "[install] 服务启动失败。常见原因：组安装 Token 无效/已过期，请在面板「分组」页重新生成组安装命令。" >&2
    else
      echo "[install] 服务启动失败。常见原因：安装 Token 已被使用或已过期（每台服务器必须使用面板上属于它自己的那条安装命令）。" >&2
    fi
    echo "[install] 请查看日志: journalctl -u $SERVICE_NAME -n 50 --no-pager" >&2
    exit 1
  fi
  log "查看日志: journalctl -u $SERVICE_NAME -f"
else
  log "未检测到 systemd，请手动运行："
  echo "  nohup node $INSTALL_DIR/haproxy-agent.js --panel $PANEL_URL --state $STATE_DIR $CRED_ARG >/var/log/haproxy-panel-agent.log 2>&1 &"
fi

log "安装完成。"