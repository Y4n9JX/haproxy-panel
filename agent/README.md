# HAProxy 探针 Agent

用于配合中心面板（[haproxy-panel](https://github.com/Y4n9JX/haproxy-panel)）管理**其他服务器**上的 HAProxy 配置。

探针模式的核心特征：**Agent 主动向中心面板发起出站连接**（长轮询），中心面板不需要能直连被管服务器，因此被管服务器无需开放额外端口、无需 SSH 授权给面板。

- 零 npm 依赖，仅需 Node.js >= 18
- 流量采集直接使用 Node.js 内置 Unix/TCP socket，不依赖 `socat` 或 `netcat`
- 不修改 MySQL / MariaDB / `/etc/my.cnf` / `/etc/mysql/conf.d` / `/www/server/data`
- 不触碰 Docker 容器、宝塔组件与已有服务
- 未经中心面板下发任务，绝不修改本机 haproxy 配置

---

## 1. 一键安装

在**被管理的 HAProxy 服务器**上执行（命令由面板「添加服务器」弹窗生成，含一次性 Token）：

```bash
curl -fsSL https://raw.githubusercontent.com/Y4n9JX/haproxy-panel/main/agent/install.sh \
  | bash -s -- --panel http://PANEL_HOST:8787 --token INSTALL_TOKEN
```

安装脚本是幂等的：重复执行不会损坏现有安装。

安装位置：

| 路径 | 说明 |
| --- | --- |
| `/opt/haproxy-panel/haproxy-agent.js` | Agent 主程序 |
| `/etc/haproxy-panel/agent.json` | 状态文件（保存正式 `probe_key`，权限 700） |
| `/etc/systemd/system/haproxy-panel-agent.service` | systemd unit |

常用运维命令：

```bash
systemctl status haproxy-panel-agent
systemctl restart haproxy-panel-agent
journalctl -u haproxy-panel-agent -f
```

---

## 2. 命令行参数

| 参数 | 简写 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `--panel <url>` | `-p` | 必填 | 中心面板地址，如 `http://82.152.167.195:8787` |
| `--token <token>` | `-t` | — | 面板生成的**一次性安装 Token**，首次注册时消费 |
| `--key <key>` | `-k` | — | 直接使用已有 `probe_key`（与 `--token` 二选一） |
| `--state <dir>` | — | `/etc/haproxy-panel` | 状态目录 |
| `--config-path <path>` | `-c` | 自动探测 | 指定 haproxy 配置文件路径，跳过自动探测 |
| `--service-name <name>` | `-s` | — | 覆盖 systemd 服务名（多实例场景） |
| `--version` | `-v` | — | 打印版本 |
| `--help` | `-h` | — | 打印帮助 |

环境变量等价项：`PANEL_URL`、`AGENT_STATE_DIR`。

手动前台运行（调试用）：

```bash
node /opt/haproxy-panel/haproxy-agent.js --panel http://PANEL_HOST:8787 --key <PROBE_KEY>
```

---

## 3. 配置路径自动探测

Agent 启动时按下列顺序探测本机现有 haproxy 配置文件（取第一个存在且可读的文件）：

```
/etc/haproxy/haproxy.cfg
/usr/local/etc/haproxy/haproxy.cfg
/usr/local/etc/haproxy.cfg
/opt/haproxy/conf/haproxy.cfg
/etc/haproxy/haproxy.conf
```

若都不存在，可用 `--config-path` 显式指定。配置文件路径会以**标记形式**上报面板；配置文件**全文**在注册成功后通过 `read_config` 任务通道单独回传。

---

## 4. 注册与「自动读取现成配置」

首次启动流程：

1. 用 `--token` 调用 `POST /api/probe/register` 上报主机名、IP、Agent 版本、探测到的配置路径；
2. 面板校验一次性 Token（30 分钟有效、仅可消费一次、面板侧只存 sha256），
   返回正式 `probe_key`；
3. Agent 将 `probe_key` 写入 `/etc/haproxy-panel/agent.json`（权限 700），日志与 stdout **永不打印**该密钥；
4. Agent 主动发起一次 `read_config` 任务，把本机 haproxy 配置**全文**回传面板并入库。

所以：**Agent 安装并注册成功后，面板会自动读取并保存该服务器现成的 HAProxy 配置**，无需人工粘贴。

> 提示：在面板上「添加服务器」只是登记一条记录，此时还没有配置可读；
> 只有当目标服务器上的 Agent 完成注册后，现有配置才会被自动读取。

注册成功日志示例：

```
[agent] 注册成功。已读取现有配置：/etc/haproxy/haproxy.cfg（1024 字节）
```

---

## 5. 任务协议（面板 → Agent）

Agent 以长轮询方式 `POST /api/probe/poll` 领取任务，任务类型如下。

### 5.1 `read_config`

- 用途：读取本机当前 haproxy 配置全文
- 触发场景：面板点击「读取远端配置」、生成 diff、同步前快照
- 返回：`{ content, path, bytes, check: { ok, output } }`
- 失败：返回 `error` 字段与原因，面板侧展示为任务失败

### 5.2 `apply_config`

- 用途：下发新配置
- 执行流程（严格顺序）：
  1. 读取当前配置，生成带时间戳的备份（`.bak.<timestamp>`）到配置同目录；
  2. 写入新配置；
  3. 执行 `haproxy -c -f <config>` 语法校验；
  4. **校验失败 → 立即回滚**到备份内容，并把任务标记为失败、返回校验输出；
  5. 校验通过 → 触发 reload（优先 `systemctl reload haproxy`，
     其次 `haproxy -sf`，兜底 `service haproxy reload`），成功后回报新配置哈希。

reload 命令可用 `--service-name` 覆盖服务名；reload 失败同样会回滚。

### 5.3 `ping`

- 用途：心跳保活与延迟探测
- 返回：`{ pong, ts }`

任务完成统一通过 `POST /api/probe/task/:id/complete` 回传：

```json
{ "ok": true, "result": { "...": "..." } }
```

或失败：

```json
{ "ok": false, "error": "配置语法校验失败，已回滚。校验输出: ..." }
```

---

## 6. 安全约定

- `probe_key` 与安装 Token **永不出现在日志、stdout、面板明文展示**中（`--token`/`--key`/`token=`/`secret=` 等模式会被自动脱敏为 `***`）。
- 面板侧安装 Token 只保存 SHA-256 摘要，不可逆推原文；一次性消费，30 分钟过期。
- Agent 只在收到面板任务时才写配置文件；无任务时仅有读操作与心跳。
- 每次 `apply_config` 都会先备份，校验失败自动回滚，不会留下半成品配置。
- Agent 以 root 运行是因为需要读取 `/etc/haproxy` 与执行 reload；
  如需降权，请自行确认服务账号对 haproxy 配置目录与 reload 命令具备所需权限。

---

## 7. `hap` 管理命令

安装 Agent 后，脚本会在 `/usr/local/bin/hap` 创建一个管理命令（零依赖，Node 实现）：

```bash
hap status      # 查看 Agent 版本、systemd 运行状态、haproxy 是否安装及版本、探针密钥状态
hap update      # 手动更新 Agent：GitHub sha -> main -> jsDelivr 三级兜底下载，备份 .bak.<ts>，有新版本时重启 Agent
hap uninstall   # 卸载 Agent（交互输入 yes 并回车确认）：删除 systemd unit、/opt/haproxy-panel、/etc/haproxy-panel、/usr/local/bin/hap
hap version
hap help
```

要点：

- `hap update` 会同时刷新 `hap.js` 和 `/usr/local/bin/hap`，同版本也可以修复命令
- `hap uninstall` 直接回车或输入其他内容会取消。非交互环境需要显式传入 `--yes` 或 `-y`，该选项会跳过确认。停止或禁用服务失败时保留文件并报错。
- `hap uninstall` **不会**删除或修改 `haproxy.cfg`，**不会**停止 `haproxy.service`，**不会**碰 MySQL/MariaDB
- Agent 自身的自动更新（每 30 分钟）仍照常工作，`hap update` 是手动立即更新的入口

---

## 8. 常见问题

**面板上服务器一直显示「未安装 / 离线」**
Agent 未安装或未运行。在目标服务器执行安装命令，然后看
`journalctl -u haproxy-panel-agent -n 50 --no-pager`。

**注册报 Token 无效**
Token 已被使用过或超过 30 分钟有效期。回到面板该服务器详情页，重新点击「安装命令」生成新的 Token 再安装。

**读取配置报找不到文件**
自动探测路径未命中，用 `--config-path /实际路径/haproxy.cfg` 重新安装。

**apply_config 报 `haproxy: command not found`**
目标机 haproxy 未安装或不在 PATH 中；面板会显示校验失败并自动回滚，配置文件不会被破坏。

**面板无法连接 Agent**
面板无需连接 Agent，是 Agent 主动连面板。检查目标机的出站网络与面板端口（默认 8787）可达性。

**服务器在线但流量显示“无数据”**
Agent 会自动探测 `/run/haproxy/admin.sock`、`/var/run/haproxy/admin.sock`，以及 `127.0.0.1:1999`、`127.0.0.1:9999`。HAProxy 需要启用 `stats socket` 或 `stats bind`。新版 Agent 不需要额外安装 `socat` 或 `netcat`。
