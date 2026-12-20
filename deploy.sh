set -e
APP="/opt/haproxy-control"
REAL_APP="/opt/haproxy control"
# 确保软链存在，路径含空格时 systemd 处理不便
if [ ! -e "$APP" ]; then ln -sfn "$REAL_APP" "$APP"; fi
ENV=/etc/haproxy-panel.env

if ! id hapanel >/dev/null 2>&1; then
  useradd --system --user-group --home-dir "$APP/data" --no-create-home --shell /usr/sbin/nologin hapanel
fi
echo "=== 1/7 systemd unit ==="
cat > /etc/systemd/system/haproxy-panel.service <<'EOF'
[Unit]
Description=HAProxy Multi-Server Management Panel
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=hapanel
Group=hapanel
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
WorkingDirectory=/opt/haproxy-control
EnvironmentFile=/etc/haproxy-panel.env
ExecStart=/usr/bin/node "/opt/haproxy-control/src/server.js"
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=haproxy-panel
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

echo "=== 2/7 env file ==="
umask 077
if [ ! -f "$ENV" ]; then
  TOKEN=$(head -c 32 /dev/urandom | base64 | tr -d '/+=' | head -c 40)
  cat > "$ENV" <<EOF
API_TOKEN=$TOKEN
PORT=8787
HOST=0.0.0.0
DATA_DIR="$APP/data"
LOG_DIR="$APP/logs"
EOF
fi
# 幂等补齐变量
set_env() {
  local k="$1" v="$2"
  if grep -q "^${k}=" "$ENV"; then
    sed -i "s|^${k}=.*|${k}=${v}|" "$ENV"
  else
    printf '%s=%s\n' "$k" "$v" >> "$ENV"
  fi
}
set_env ADMIN_USER "${PANEL_ADMIN_USER:-admin}"
# 仅在显式提供时覆盖，避免误清空已有管理员密码
if [ -n "${PANEL_ADMIN_PASSWORD:-}" ]; then set_env ADMIN_PASSWORD "$PANEL_ADMIN_PASSWORD"; fi
set_env SESSION_TTL_HOURS "12"
set_env PORT "8787"
set_env HOST "0.0.0.0"
set_env DATA_DIR "\"$APP/data\""
set_env LOG_DIR "\"$APP/logs\""
chmod 600 "$ENV"

echo "=== 3/7 extract app ==="
mkdir -p "$REAL_APP/data" "$REAL_APP/logs"
if [ -f /tmp/haproxy-panel.tgz ]; then
  tar -xzf /tmp/haproxy-panel.tgz -C "$APP"
else
  echo "ERROR: /tmp/haproxy-panel.tgz missing"; exit 1
fi

echo "=== 4/7 node deps ==="
cd "$APP"
if [ -f package.json ] && [ -f package-lock.json ]; then npm ci --omit=dev || npm install --omit=dev; fi

echo "=== 5/7 seed ==="
cd "$APP"
ADMIN_USER="${PANEL_ADMIN_USER:-admin}" ADMIN_PASSWORD="${PANEL_ADMIN_PASSWORD}" \
SEED_SSH_PASSWORD="${SEED_SSH_PASSWORD:-}" node "$APP/src/seed.js"

find "$REAL_APP" -path "$REAL_APP/data" -prune -o -type d -exec chmod go-w {} +
find "$REAL_APP" -path "$REAL_APP/data" -prune -o -type f -exec chmod go-w {} +
chown root:hapanel "$REAL_APP"
chmod 750 "$REAL_APP"
chown -R hapanel:hapanel "$REAL_APP/data"
chmod 700 "$REAL_APP/data"
find "$REAL_APP/data" -type f -exec chmod 600 {} +
echo "=== 6/7 start ==="
systemctl daemon-reload
systemctl enable haproxy-panel >/dev/null 2>&1 || true
systemctl restart haproxy-panel
sleep 3
if ! systemctl is-active --quiet haproxy-panel; then
  journalctl -u haproxy-panel -n 40 --no-pager; exit 1
fi

echo "=== 7/7 verify ==="
systemctl is-active haproxy-panel
ss -lntp | grep 8787 || echo "WARN: 8787 not listening"
code=$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8787/)
echo "root_http=$code"
me=$(curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8787/api/auth/me)
echo "me_unauth_http=$me"
echo "DEPLOY_OK"
