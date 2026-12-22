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
#   --agent-version <tag|sha>
#                        锁定 agent 版本（如 1.12.0 的 tag 或 commit sha）；
#                        不填则拉 main 最新版本。批量装机时建议锁定，保证版本一致。
#   --force           覆盖已安装版本
#   --install-haproxy  强制安装 haproxy（默认：未检测到时询问是否安装）
#   --skip-haproxy     跳过 haproxy 安装引导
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
# haproxy 安装策略：auto（未安装时询问）/ yes / no
HAPROXY_INSTALL="auto"
AGENT_REPO="Y4n9JX/haproxy-panel"
AGENT_PATH="agent/haproxy-agent.js"
HAP_PATH="agent/hap.js"
# raw.githubusercontent 对 main 分支有 CDN 缓存，可能返回旧版本。
# 先通过 GitHub API 拿到 main 的最新 commit sha，再按 sha 下载（sha 路径不会被缓存）。
AGENT_SHA=""
AGENT_URL=""
# 脚本自身的可下载地址。
# 关键：在 "curl -fsSL <url> | bash -s -- ..." 这种管道场景下，$0 是 "bash" 而不是脚本 URL，
# 直接 echo "$0" 会打印出 "curl -fsSL bash | ..." 这种坏命令，用户照抄必然失败。
# 因此这里用固定的 raw 地址；只有在用户显式指定了本地文件时才回退到 $0。
# 可选：锁定 agent 版本（tag 或 commit sha）。为空则始终拉 main 最新版本。
# 用途：批量装机时统一版本，避免 CDN 缓存导致不同机器装到不同版本。
AGENT_PIN="${AGENT_PIN:-}"
SELF_URL="https://raw.githubusercontent.com/$AGENT_REPO/main/agent/install.sh"
case "${BASH_SOURCE[0]:-$0}" in
  /*|./*|../*) SELF_URL="${BASH_SOURCE[0]:-$0}" ;;
esac

while [ $# -gt 0 ]; do
  case "$1" in
    --panel) PANEL_URL="${2:-}"; shift 2 ;;
    --token) INSTALL_TOKEN="${2:-}"; shift 2 ;;
    --group-token) GROUP_TOKEN="${2:-}"; shift 2 ;;
    --key) PROBE_KEY="${2:-}"; shift 2 ;;
    --state) STATE_DIR="${2:-}"; shift 2 ;;
    --config-path) CONFIG_PATH="${2:-}"; shift 2 ;;
    --service-name) HAPROXY_SERVICE="${2:-}"; shift 2 ;;
    --agent-version) AGENT_PIN="${2:-}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --install-haproxy) HAPROXY_INSTALL="yes"; shift ;;
    --skip-haproxy) HAPROXY_INSTALL="no"; shift ;;
    -h|--help)
      sed -n '2,32p' "$SELF_URL" 2>/dev/null || grep -E '^#' "${BASH_SOURCE[0]:-$0}" | sed 's/^# \{0,1\}//'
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

# ---- 检测 haproxy 是否已安装 ----
HAPROXY_BIN="$(command -v haproxy 2>/dev/null || true)"
HAPROXY_INSTALLED=0
if [ -n "$HAPROXY_BIN" ]; then
  HAPROXY_INSTALLED=1
  log "已检测到 haproxy: $("$HAPROXY_BIN" -v 2>/dev/null | head -n1)"
else
  log "未检测到 haproxy"
fi

install_haproxy() {
  echo "[install] 正在安装 haproxy…"
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y haproxy >/dev/null 2>&1 || {
      echo "[install] haproxy 安装失败，请手动安装后重试" >&2; return 1; }
  elif command -v yum >/dev/null 2>&1; then
    yum install -y haproxy >/dev/null 2>&1 || {
      echo "[install] haproxy 安装失败" >&2; return 1; }
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y haproxy >/dev/null 2>&1 || {
      echo "[install] haproxy 安装失败" >&2; return 1; }
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache haproxy >/dev/null 2>&1 || {
      echo "[install] haproxy 安装失败" >&2; return 1; }
  else
    echo "[install] 无法自动安装 haproxy，请手动安装" >&2
    return 1
  fi
  log "haproxy 安装完成: $(haproxy -v 2>/dev/null | head -n1)"
}

if [ "$HAPROXY_INSTALLED" -eq 0 ]; then
  DO_INSTALL=0
  case "$HAPROXY_INSTALL" in
    yes) DO_INSTALL=1 ;;
    no)  DO_INSTALL=0 ;;
    *)
      # 自动询问：优先交互式提问；无 TTY（curl | bash 自动化场景）时默认不安装，
      # 但打印明确指引，用户可用 --install-haproxy 重跑。
      if [ -t 0 ]; then
        printf "[install] 本机未安装 haproxy，现在安装吗？[y/N] "
        read -r ans || ans=""
        case "$ans" in
          y|Y|yes|YES) DO_INSTALL=1 ;;
        esac
      fi
      ;;
  esac
  if [ "$DO_INSTALL" -eq 1 ]; then
    install_haproxy || echo "[install] haproxy 安装失败，agent 仍会安装（无 haproxy 时只能上报状态）" >&2
    HAPROXY_INSTALLED=1
  else
    # 构造"补装 haproxy"的完整可执行命令：
    # 必须带上凭据参数，否则用户复制后脚本会因缺少 --token/--key 直接报错退出。
    # 优先复用本机已有 probe_key（agent 装好后落在 state 里），其次回显原令牌。
    HAP_CMD_CRED=""
    _st="${STATE_DIR:-/etc/haproxy-panel}/agent.json"
    if [ -f "$_st" ]; then
      _k=""
      if command -v node >/dev/null 2>&1; then
        _k="$(node -e "try{process.stdout.write(String(require('$_st').probe_key||''))}catch(e){}" 2>/dev/null || true)"
      fi
      if [ -z "$_k" ]; then
        _k="$(grep -o '"probe_key"[[:space:]]*:[[:space:]]*"[^"]*"' "$_st" 2>/dev/null | head -n1 | sed 's/.*:[[:space:]]*"\([^"\]*\)".*/\1/' || true)"
      fi
      [ -n "$_k" ] && HAP_CMD_CRED="--key $_k"
    fi
    [ -z "$HAP_CMD_CRED" ] && [ -n "$GROUP_TOKEN" ] && HAP_CMD_CRED="--group-token $GROUP_TOKEN"
    [ -z "$HAP_CMD_CRED" ] && [ -n "$INSTALL_TOKEN" ] && HAP_CMD_CRED="--token $INSTALL_TOKEN"
    [ -z "$HAP_CMD_CRED" ] && HAP_CMD_CRED="<在面板点【安装命令】重新获取>"
    echo "[install] 跳过 haproxy 安装。你可以这样补装：" >&2
    echo "        1) 推荐：在面板「服务器」页点该机的【HAProxy】按钮 -> 【安装 haproxy】" >&2
    echo "           —— 走面板任务通道，不用重装 agent、也不用在本机留任何凭据。" >&2
    echo "        2) 或者在本机重跑安装脚本：会先装 haproxy，然后【重新安装一遍 agent】" >&2
    echo "           （覆盖现有 unit 与 state，仅在你确实要重装 agent 时使用；只想补 haproxy 请用方法 1）" >&2
    echo "           curl -fsSL $SELF_URL | bash -s -- --install-haproxy --panel $PANEL_URL $HAP_CMD_CRED" >&2
  fi
fi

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
log "流量采集使用 Node.js 内置 Unix/TCP socket，无需安装 socat 或 netcat"

# 安装时给出 HAProxy 统计接口提示。Agent 会在运行时自动探测 Unix socket
# 和常见 TCP stats 端口，缺少接口时只影响流量采集，不阻止 Agent 注册。
if command -v haproxy >/dev/null 2>&1; then
  if [ -S /run/haproxy/admin.sock ] || [ -S /var/run/haproxy/admin.sock ] || \
     { command -v ss >/dev/null 2>&1 && ss -ltnH 2>/dev/null | grep -Eq '[.:]1999[[:space:]]|[.:]9999[[:space:]]'; }; then
    log "已发现 HAProxy stats 接口"
  else
    log "提示：未发现 HAProxy stats socket，Agent 注册后会显示无流量数据，请在配置中启用 stats socket 或 stats bind" >&2
  fi
fi

# ---- 下载 agent ----
mkdir -p "$INSTALL_DIR" "$STATE_DIR"
chmod 700 "$STATE_DIR"
# 始终拉取最新版本，避免旧 agent 不认识新增参数（如 --group-token）
REMOTE_VER=""
# 注意：不要用 "curl | grep -m1"。grep 提前退出会让 curl 收到 SIGPIPE，
# 在 set -o pipefail 下整条管道返回非零，脚本被 set -e 静默中断。
# 统一改为先落临时文件再解析。
fetch_remote_ver() {
  local u="$1" tmp v=""
  tmp="$(mktemp)"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --max-time 15 -o "$tmp" "$u" >/dev/null 2>&1 || true
  else
    wget -qO "$tmp" --timeout=15 "$u" >/dev/null 2>&1 || true
  fi
  if [ -s "$tmp" ]; then
    v="$(grep -m1 AGENT_VERSION "$tmp" 2>/dev/null | sed "s/.*AGENT_VERSION[^0-9]*\([0-9][0-9.]*\).*/\1/" || true)"
  fi
  rm -f "$tmp"
  printf "%s" "$v"
}
fetch_agent_sha() {
  local tmp sha=""
  tmp="$(mktemp)"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --max-time 15 -H "Accept: application/vnd.github+json" -o "$tmp" \
      "https://api.github.com/repos/$AGENT_REPO/commits?path=$AGENT_PATH&per_page=1" >/dev/null 2>&1 || true
  else
    wget -qO "$tmp" --timeout=15 \
      "https://api.github.com/repos/$AGENT_REPO/commits?path=$AGENT_PATH&per_page=1" >/dev/null 2>&1 || true
  fi
  if [ -s "$tmp" ]; then
    sha="$(grep -m1 '"sha"' "$tmp" 2>/dev/null | sed "s/.*\"sha\": *\"\([0-9a-f]*\)\".*/\1/" || true)"
  fi
  rm -f "$tmp"
  printf "%s" "$sha"
}
LOCAL_VER=""
if [ -f "$INSTALL_DIR/haproxy-agent.js" ]; then
  LOCAL_VER=$(grep -m1 -o "AGENT_VERSION = '[^']*'" "$INSTALL_DIR/haproxy-agent.js" 2>/dev/null | sed "s/AGENT_VERSION = '//;s/'//")
fi
# 解析下载用的 ref：AGENT_PIN 锁定优先，其次 main 最新 commit sha（绕过 CDN 缓存）
if [ -n "$AGENT_PIN" ]; then
  AGENT_REF="$AGENT_PIN"
  log "已锁定 agent 版本: $AGENT_PIN"
else
  AGENT_REF="${AGENT_SHA_PRE:-main}"
fi
AGENT_SHA_PRE=""
if command -v curl >/dev/null 2>&1; then
  AGENT_SHA_PRE="$(fetch_agent_sha)"
fi
if [ -n "$AGENT_SHA_PRE" ]; then
  REMOTE_VER=$(fetch_remote_ver "https://raw.githubusercontent.com/$AGENT_REPO/$AGENT_REF/$AGENT_PATH")
fi
if [ -z "$REMOTE_VER" ]; then
  REMOTE_VER=$(fetch_remote_ver "https://raw.githubusercontent.com/$AGENT_REPO/main/$AGENT_PATH")
fi
NEED_DOWNLOAD=0
if [ "$FORCE" -eq 1 ] || [ ! -f "$INSTALL_DIR/haproxy-agent.js" ]; then
  NEED_DOWNLOAD=1
elif ! grep -q "group-token" "$INSTALL_DIR/haproxy-agent.js" 2>/dev/null; then
  NEED_DOWNLOAD=1
elif ! grep -q "ensure_haproxy" "$INSTALL_DIR/haproxy-agent.js" 2>/dev/null; then
  NEED_DOWNLOAD=1
elif [ -n "$REMOTE_VER" ] && [ -n "$LOCAL_VER" ]; then
  LOWEST=$(printf '%s\n%s\n' "$LOCAL_VER" "$REMOTE_VER" | sort -V | head -n1)
  if [ "$LOWEST" != "$REMOTE_VER" ]; then
    NEED_DOWNLOAD=1
  fi
fi
if [ "$NEED_DOWNLOAD" -eq 1 ]; then
  log "下载 agent 到 $INSTALL_DIR/haproxy-agent.js (本地 ${LOCAL_VER:-无} -> 远端 ${REMOTE_VER:-未知})"
  fetch_agent() {
    local url="$1"
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL "$url" -o "$INSTALL_DIR/haproxy-agent.js"
    elif command -v wget >/dev/null 2>&1; then
      wget -qO "$INSTALL_DIR/haproxy-agent.js" "$url"
    else
      return 127
    fi
  }
  # 1) 优先解析 main 分支最新 commit sha（走 api.github.com，无 CDN 缓存）
  if [ -n "$AGENT_PIN" ]; then
    AGENT_SHA="$AGENT_PIN"
  elif command -v curl >/dev/null 2>&1; then
    AGENT_SHA="$(fetch_agent_sha)"
  fi
  ok=0
  if [ -n "$AGENT_SHA" ]; then
    if fetch_agent "https://raw.githubusercontent.com/$AGENT_REPO/$AGENT_SHA/$AGENT_PATH"; then
      ok=1
      log "agent commit: $AGENT_SHA"
    fi
  fi
  # 2) 兜底：按 main 分支下载（带时间戳破缓存）
  if [ "$ok" -ne 1 ]; then
    fetch_agent "https://raw.githubusercontent.com/$AGENT_REPO/main/$AGENT_PATH?v=$(date +%s)" || {
      echo "[install] agent 下载失败" >&2; exit 1
    }
  fi
  # 3) 最后兜底：jsDelivr CDN
  if ! grep -q "AGENT_VERSION" "$INSTALL_DIR/haproxy-agent.js" 2>/dev/null; then
    fetch_agent "https://cdn.jsdelivr.net/gh/$AGENT_REPO@main/$AGENT_PATH" || {
      echo "[install] agent 下载失败" >&2; exit 1
    }
  fi
else
  log "agent 已是最新版本 ($LOCAL_VER)，跳过下载"
fi
chmod 755 "$INSTALL_DIR/haproxy-agent.js"
# ---- 下载 hap 管理命令（hap.js）并安装 /usr/local/bin/hap ----
fetch_hap() {
  local url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$url" -o "$INSTALL_DIR/hap.js"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$INSTALL_DIR/hap.js" "$url"
  else
    return 127
  fi
}
if [ -n "$AGENT_SHA" ]; then
  fetch_hap "https://raw.githubusercontent.com/$AGENT_REPO/$AGENT_SHA/$HAP_PATH" || true
fi
if ! grep -q "hap-cli" "$INSTALL_DIR/hap.js" 2>/dev/null; then
  fetch_hap "https://raw.githubusercontent.com/$AGENT_REPO/main/$HAP_PATH?v=$(date +%s)" || true
fi
if ! grep -q "hap-cli" "$INSTALL_DIR/hap.js" 2>/dev/null; then
  fetch_hap "https://cdn.jsdelivr.net/gh/$AGENT_REPO@main/$HAP_PATH" || true
fi
if grep -q "hap-cli" "$INSTALL_DIR/hap.js" 2>/dev/null; then
  chmod 755 "$INSTALL_DIR/hap.js"
  cat > /usr/local/bin/hap <<'HAPWRAP'
#!/bin/sh
# HAProxy Panel Agent 管理命令
exec /usr/bin/env node __HAP_JS__ "$@"
HAPWRAP
  sed -i "s#__HAP_JS__#$INSTALL_DIR/hap.js#" /usr/local/bin/hap
  chmod 755 /usr/local/bin/hap
  log "已安装管理命令: hap (status | update | uninstall)"
else
  log "警告: hap.js 下载失败，跳过 hap 命令安装"
fi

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
