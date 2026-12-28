# haproxy-panel

多服务器 **HAProxy 配置分组管理与同步面板**（探针 / Agent 模式）。

- 中心面板：分组管理多台服务器的 HAProxy 配置，支持预览、diff、同步、校验、reload、批量同步与审计日志
- 探针 Agent：部署在被管服务器上，**主动连接**中心面板，中心面板无需直连被管机
- 添加服务器并安装 Agent 后，**Agent 注册即自动读取该服务器现有的 HAProxy 配置**并入库
- 零 npm 依赖：仅使用 Node.js 内置 `node:http` / `node:sqlite`
- 独立 SQLite 数据库，不依赖也不修改 MySQL / MariaDB

---

## 快速开始

```bash
# 需要 Node.js >= 22.5.0（内置 node:sqlite）
node src/server.js
```

默认监听 `0.0.0.0:8787`，数据落在 `data/haproxy-panel.db`。

首次启动会创建管理员账号，初始密码写在日志中，请立即修改：

```
ADMIN_USER=admin
ADMIN_PASSWORD=<随机生成的强密码>
```

常用环境变量：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` | `8787` | 监听端口 |
| `HOST` | `0.0.0.0` | 监听地址 |
| `PUBLIC_PANEL_URL` | `http://<host>:<port>` | 对外地址，生成 Agent 安装命令时使用 |
| `DATA_DIR` | `./data` | SQLite 数据目录 |
| `SESSION_HOURS` | `12` | 登录会话有效期（小时） |
| `SCHEDULER_TICK_MS` | `60000` | 调度器 tick 间隔（毫秒），默认 1 分钟 |
| `HEALTH_DOWN_STREAK` | `2` | 后端连续异常多少次才判定为异常（去抖） |
| `HEALTH_UP_STREAK` | `2` | 后端连续正常多少次才判定为恢复 |
| `ALERT_OFFLINE_MINUTES` | `10` | 探针离线告警默认阈值（分钟） |

---

## 目录结构

```
src/
  server.js    HTTP 服务与路由
  db.js        SQLite 结构与数据访问
  probe.js     探针注册 / 轮询 / 任务分发 / 安装 Token
  sync.js      diff、校验、备份、回滚、reload、同步日志
  inspect.js   只读巡检（SSH 模式）
  ssh.js       SSH 连接封装
  template.js  分组模板
  scheduler.js 调度器（分组自动同步 / 健康去抖 / 告警巡检）
  versions.js  配置版本历史 + 独立模板 CRUD
  alert.js     告警设置、Webhook 推送、冷却去重
  log.js       审计日志
  seed.js      初始管理员
public/        前端页面（原生 JS，无框架）
agent/         探针 Agent（独立发布，见 agent/README.md）
tests/         冒烟测试 + 端到端测试
```

---

## 两种管理模式

| 模式 | 说明 |
| --- | --- |
| **探针模式（probe）** | 推荐。被管机装 Agent，Agent 主动连面板，添加后自动读取现成配置 |
| **SSH 模式（ssh）** | 面板用 SSH 直连被管机读取/下发配置，需要账号密码 |

---

## 可视化编辑（分组模板）

分组里的「HAProxy 配置模板」有两种编辑方式，同一份内容可来回切换：

| 模式 | 说明 |
| --- | --- |
| **代码编辑** | 直接改 HAProxy 模板文本，支持 Mustache 占位符（`{{ var }}`、`{{#if x}}…{{/if}}`、`{{#each list}}…{{/each}}`） |
| **可视化编辑** | 以表格形式逐条管理转发规则，无需手写 acl / use_backend / backend |

可视化编辑表格列：启用 · 域名 · 匹配（TCP/SNI 或 HTTP/Host）· 前端 · 后端地址 · 端口 · 顺序。

- 切到「可视化编辑」时自动解析模板，识别出 `acl <name> req.ssl_sni -i <域名>` / `acl <name> hdr(host) -i <域名>` + `use_backend <be> if <acl>` 的配对规则
- 「＋ 新增规则」新增一行，填域名 + 后端 IP/域名 + 端口即可；自动生成 backend 块与 server 行
- 取消勾选「启用」→ 该规则以注释形式保留在配置里，不删配置
- 「↑ ↓」可调整规则顺序，顺序即 `use_backend` 的匹配优先级
- 切回「代码编辑」时把表格改动回写到模板文本

### 默认回源（default_backend）

当一个 frontend 上挂了多条域名规则（SNI / Host），没有一条匹配上时，请求会落到该 frontend 的 `default_backend`——也就是「兜底回源」。面板会把它单独解析成一条**默认回源**条目，显示在可视化编辑里：

- 位置：可视化编辑面板中「转发规则（域名 → 回源）」下方的「默认回源（default_backend · 未匹配到域名时的兜底）」区块
- 可编辑内容：启用开关 · backend 名 · 回源 server（name / host / port / options）
- 「＋ 新增默认回源」可添加多个 frontend 的兜底后端
- 「＋ 加回源」可给同一个 default backend 加多条 server 行
- 取消勾选「启用」→ `default_backend` 行以注释形式保留在配置里
- 删掉该条目 → 删除配置里的 `default_backend` 行（对应的 backend 块保留）

例：

```haproxy
frontend fe_tls_443
  bind *:443
  default_backend be_tls_443_fallback     # 没匹配到 SNI 的请求走这里

backend be_tls_443_fallback
  mode tcp
  server real_tencent qq.com:443 check
```

改动始终作用在**分组模板**上；保存分组后再同步到各服务器（可先看 diff 预览）。

相关 API：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/rules/parse` | 解析配置文本 → 规则表 + 前端/后端概要 |
| POST | `/api/rules/render` | 规则表 + 原文本 → 新配置文本 |

---

## API 摘要

免登录：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/auth/login` | 登录（Cookie `hap_session`） |
| POST | `/api/probe/register` | Agent 注册（一次性安装 Token） |
| POST | `/api/probe/poll` | Agent 领取任务 |
| POST | `/api/probe/task/:id/complete` | Agent 回传任务结果 |

管理员（Cookie 或 `Authorization: Bearer <token>` / `?token=`）：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/servers` | 服务器列表 |
| POST | `/api/servers` | 新增服务器（探针模式会返回安装 Token） |
| POST | `/api/servers/:id/install-token` | 生成新的安装 Token / 安装命令 |
| GET | `/api/servers/:id/probe-key` | 取该服务器的 probe_key |
| GET | `/api/servers/:id/remote-config` | 读取远端当前配置 |
| GET | `/api/servers/:id/preview` | 预览待下发配置 |
| GET | `/api/servers/:id/diff` | 与远端配置做 diff |
| POST | `/api/servers/:id/sync` | 同步到单台服务器 |
| POST | `/api/groups/:id/sync` | 同步整个分组 |
| POST | `/api/sync-all` | 全量同步 |
| POST | `/api/servers/inspect` | 只读巡检（SSH 模式） |
| GET | `/api/servers/:id/health` | 后端健康去抖状态（瞬时值 + 确认值） |
| POST | `/api/servers/batch` | 批量操作：移动分组 / 启停 / 同步 / 升级 Agent / 重命名 / 删除 |
| GET | `/api/servers/:id/versions` | 该服务器配置版本历史列表 |
| GET | `/api/versions/:vid` | 查看某个配置版本 |
| GET | `/api/servers/:id/versions/:vid/diff` | 版本与当前配置的差异对比 |
| POST | `/api/servers/:id/versions/:vid/rollback` | 一键回滚到指定版本 |
| DELETE | `/api/versions/:vid` | 删除配置版本 |
| GET/POST/PUT/DELETE | `/api/templates[/:id]` | 独立模板 CRUD（分组可引用） |
| GET/PUT | `/api/alerts/settings` | 告警设置（开关 / webhook / 阈值 / 冷却） |
| GET/DELETE | `/api/alerts` | 告警记录 |
| POST | `/api/alerts/test` | 发送测试告警 |
| GET/DELETE | `/api/audit` | 审计日志（`{total, items}`） |
| GET | `/api/daily-stats?group_id=&days=` | 每日流量汇总 |

---

## 安全约定

- 面板使用账号密码登录，会话 Cookie 为 `HttpOnly` + `SameSite=Strict`
- Agent 安装 Token 一次性、30 分钟过期，面板侧只存 SHA-256 摘要
- `probe_key` / Token / 密码永不出现在日志与前端明文中
- Agent 只在收到面板任务时写配置，先用 `haproxy -c` 校验同目录候选文件，通过后备份并原子替换。重载失败时恢复原配置
- **不修改** MySQL / MariaDB、`/etc/my.cnf`、`/etc/mysql/conf.d`、`/www/server/data`
- **不操作** 既有 Docker 容器 / 镜像 / 卷 / 网络、宝塔组件与已有服务

---

## 部署

见仓库根目录 `outputs/deploy.sh`，或按 systemd unit + 独立数据目录的方式自行部署。
面板与 Agent 均建议以独立目录 / 独立服务名运行，避免与既有服务冲突。

---

## 测试

```bash
# 完整测试需 Python 3 标准库提供伪终端，运行面板和 Agent 无需 Python
npm test
# 或
node tests/test-smoke.js
node tests/test-e2e.js
```

---

## Agent 版本与新特性（1.10.x）

| 能力 | 说明 |
|---|---|
| 自动更新 | Agent 启动后 30 秒、以及每 30 分钟检查 GitHub 最新提交并自更新（systemd `Restart=on-failure` 拉起新版） |
| 环境变量开关 | `HAPROXY_AGENT_AUTO_UPDATE=0` 关闭自动更新；`HAPROXY_AGENT_AUTO_UPDATE_INTERVAL_MS` 调间隔；`AGENT_REPO` 换仓库 |
| haproxy 检测与安装 | 安装 Agent 时检测本机 haproxy，未安装则询问是否安装（`--install-haproxy` / `--skip-haproxy`）；面板「同步」前也会自动检查并补装 |
| 面板下发升级 | 探针模式下服务器列表的「升级」按钮，调用 `POST /api/servers/:id/upgrade-agent` 远程升级 Agent |
| 回源地址上报 | Agent 上报 haproxy stats 中的 `addr` 字段，流量统计弹窗新增「转发到」列，显示实际回源 IP:端口 |
| 版本强制检测 | 重跑安装命令时，若本地 Agent 缺少 `ensure_haproxy` 特性会自动强制下载新版 |

> 旧版 Agent（1.9.x）不认识 `upgrade` / `ensure_haproxy` 任务，需重新执行安装命令升级。

---

## 新特性（1.12.x）

### 分组自动同步（不再是死开关）

分组上新增「自动同步」开关与「同步间隔（分钟）」：

- 面板调度器每 60 秒 tick 一次（`SCHEDULER_TICK_MS` 可调）
- 到达间隔的分组会被自动同步一次，各组之间**随机错峰**，避免同时打满
- 同步使用「跳过无变化」模式，未变更的服务器不会被写入
- 某台失败时分组整体记为 `partial`，并触发告警

### 告警（Webhook）

「告警」页可配置一个 Webhook 地址（钉钉 / 飞书 / Telegram / 自建均可），触发场景：

| 类型 | 级别 | 触发条件 |
| --- | --- | --- |
| `probe_offline` | critical | 探针超过阈值（默认 10 分钟）无心跳 |
| `backend_down` | warning | 后端连续 N 个采集周期异常（去抖后） |
| `sync_fail` | warning | 同步失败 / 分组自动同步部分失败 |

- 同类型告警有**冷却时间**（默认 45 分钟），冷却期内不重复推送
- 未配置 webhook 时不会发送，只在面板内记录

### 配置版本历史 / 差异对比 / 一键回滚

- 每次同步成功都会自动存一份配置版本
- 「历史版本」可查看任意版本内容、与当前配置做真 diff（基于 LCS，行级增删）
- SSH 和 Agent 回滚都会先读取远端文件。内容与目标版本完全相同时，面板记录跳过原因，保留上次同步状态，不写文件、不重载。若要让已手动修改的文件生效，请单独执行重载。
- SSH 回滚会先校验候选配置，再比对初次读取的内容、备份和正式文件。检测到改动时会取消操作，请重新读取配置再决定是否回滚。原文件不存在时只允许新建。重载失败时只在正式文件仍和本次下发内容相同时尝试恢复，需另行核实运行状态。
- SSH 回滚面向 Linux，使用 `sha256sum`、`cmp` 和 GNU coreutils 的文件操作选项。面板锁仅覆盖同一面板进程中的 SSH 写操作，最后一次比对和替换之间仍有短暂间隔，请避免同时在服务器上直接编辑配置。

### 独立模板

在「配置模板」里查看或编辑已保存的正文。可切换到「可视化编辑」修改 SNI 转发规则和默认回源。空模板可确认创建 TCP 443 入口。分组选择「引用独立模板」后，后续同步会优先使用该模板，名称或内容相同的内嵌模板不会自动关联。

- 模板从分组里抽离为独立实体，多个分组可共用同一套模板
- 分组通过 `template_id` 引用模板，并可用分组变量覆盖渲染

### 审计日志

- 登录 / 登出 / 改密 / 服务器增删改 / 分组增删改 / 模板增删改 / 同步动作全部留痕
- 记录操作者、动作、目标对象、IP、时间

### 批量操作

服务器列表支持复选框全选，批量：移动分组、启用/停用、同步、升级 Agent、重命名、删除。

### 后端健康去抖

- `srv_down` 是 `haproxy show stat` 的瞬时快照，偶发抖动会误报
- 现在连续 N 个采集周期异常才标记为「异常」，连续 N 个正常才恢复
- 面板同时展示瞬时值与确认值，未达阈值的显示为「待确认」

### 每日流量汇总

- 明细仍保留最近 2000 条，另新增按天汇总表
- 「流量统计」页展示每日流量卡片、趋势折线与分组条形图

### Agent 管理命令 `hap`

被管机上安装 Agent 后，会得到 `/usr/local/bin/hap` 命令：

```bash
hap status      # 查看 Agent 版本、运行状态、haproxy 状态
hap update      # 手动更新 Agent（GitHub sha -> main -> jsDelivr 三级兜底，自动备份并重启）
hap uninstall   # 卸载 Agent（删 systemd unit 与 Agent 目录，不动 haproxy.cfg、不停 haproxy）
hap version
hap help
```

> `hap uninstall` 只移除 Agent 自身，**不会**删除或修改 `haproxy.cfg`，**不会**停止 `haproxy.service`。

---

## License

MIT


## 查看服务器 IPv6 地址

Agent 1.13.1 起，注册和心跳会自动上报本机网卡上的 IPv6 全局单播地址（2000::/3）。服务器列表的地址栏逐行显示这些地址，保留原有主地址和主机名。无需开启 443 流量统计。离线节点显示上次上报的地址。地址列表不代表公网可达性或 HAProxy 监听状态。

## 按服务器入口 IP 查看 443 流量

面板在生成配置时自动处理所有分组的 443 入口统计，无需勾选开关。已有完整规则会复用，新入口会补齐规则。没有 443 监听的配置保持原样。使用 Agent 1.13.0 或更高版本，先预览差异，确认后再同步。

- 服务器 → 详情显示当天 IPv4、IPv6 及各后端的上传、下载和双向合计。流量统计页按所选天数汇总，支持 7、30、90、365 天。
- Agent 通过现有 HAProxy stats socket 每 15 秒读取一次（Agent 1.15.0 起）。第一份有效样本作为基准。旧的总流量无法追溯拆分。重载、掉线或长期连接可能使数据与总量存在差异。
- 仅统计显式绑定 443 或包含 443 的端口区间的 frontend、listen。双栈共用端口也能区分。NAT 后多个公网地址映射到同一内网 IP 时，只能看到转换后的目标地址。这里不记录客户端地址。
- 同一份配置共用一张 hp_panel_dst443 计数表，默认容量为 4096 个地址。每个 443 入口需要一个连接跟踪槽位。表名冲突、计数器不兼容、同一入口有重复规则或没有可用槽位时，面板会指出原因并停止生成配置。

## 443 入口与 SNI 后端

Agent 1.14.1 根据 HAProxy 绑定和静态分流规则选择计数。服务器列表按香港时间展示当日增量。443 按目标地址族统计用户上传和下载。每个后端分别统计发往后端的上传、从后端返回的下载和双向合计。前后两段用于核对，不相加。旧版按地址保存的下载量在分组和上传量能核对时补回。旧版后端只有双向合计，保留为历史未拆分。流量统计页合并同一分组内多台服务器上同名的 backend，单机详情可看各自的明细。共享同一后端的多条 SNI 规则只计算一次，包含默认回源。独立 listen 的内置后端也参与统计。

混合端口和跨端口共享后端无法从整行计数中精确拆分，跳过这些计数。动态后端名无法直接解析。切换时重新建立基准，旧版历史仅供参考。网卡采集与套餐估算已停用，已有网卡记录保留。


### 15 秒采样与补报（Agent 1.15.0 起）

- 开启 443 地址统计的 frontend / listen 自动加入 `option contstats`。保留已有的显式设置。面板发起重载时，Agent 会在操作前、操作后及约 2.5 秒后采样。旧进程继续服务的连接在切换后仍可能有尾量未计入。
- Agent 每 15 秒将带时间戳的计数和增量压缩写入状态目录，保留最多 11,520 条（常规约 48 小时）。面板恢复后按顺序补报，正常按香港时间的采样结束日入账。若跨日漏采（间隔超过 25 秒）且计数连续，按各日占用的时间比例分摊增量，并标记为估算。计数重置时不向前分摊。面板用累计快照复算增量，事务提交后确认序号，重复补报不会重复计入。超过容量会淘汰最早的样本。
- 核对最近 4 个采样间隔内 IP 明细合计、443 入口和 SNI 后端三方的上行、下行增量，分别取差值绝对值后相加，除以各方向两端较大值之和。任一方向或双向差额至少 1 MiB 且对应比例超过 5% 时在流量统计页提示。重载、计数回退、范围变化或长时间断采后重新建立基线。
- 历史数据按升级时服务器所属分组迁移，新数据按接收时分组入账。分组筛选同时影响 443 双向流量、后端和每日合计。

### 运行维护（Agent 1.17.0）

- 同步需要环境检查明确成功。Agent 和 SSH 均校验同目录候选文件，通过后备份并原子替换正式配置。校验失败不会重载。
- 后端采样超过 60 秒视为过期，排除出实时健康汇总。在线心跳独立显示。总览显示面板数据所在分区的使用率和可用空间。开启告警后，使用率达到 90% 触发磁盘告警。
- 面板启动时和每小时清理过期记录，每张表每轮最多 1000 条。`TASK_RETENTION_DAYS` 默认保留已结束任务 30 天，`LOG_RETENTION_DAYS` 默认保留同步及告警日志 90 天，`AUDIT_RETENTION_DAYS` 默认保留审计日志 180 天。设置为 0 可关闭对应清理。活跃任务、配置版本和流量历史不在此次清理范围内。


### Agent 1.18.0 与面板更新

- 修改服务器和导入分组模板一起保存。同步前再次检查分组。移组或停用时取消排队中的配置任务，已开始写入时需要等任务结束才能移动。
- 批量同步、重载和管理 HAProxy 跳过停用或关闭配置同步的节点。只监控的节点仍能升级 Agent。批量结果分别统计完成、跳过和失败。
- 离线告警阈值按分钟保存。手动和自动同步失败共用告警开关，按服务器应用重复告警冷却时间。
- 删除服务器或分组后，流量统计页仍保留历史入口、IP 和后端流量，服务器列表只统计现有节点。更新前已经丢失的明细无法由本次升级还原。
- IP 表暂时读取失败时，先保存可以确认的 443 入口增量。同一进程恢复后按 IP 差值补齐。期间发生重载时，旧进程已采到但不能区分地址族的上传和下载计入入口合计，标为“未分 IP”，当日核对保留缺口提示。最后一次采样之后、旧进程退出之前的流量仍可能缺失。

### SNI 后端连接质量

在「服务器 → 后端健康 → 详情」查看该入口到每个 SNI 后端的原生统计。点服务器名可展开最大建连时间、平均排队、检查结果和运行累计。今日流量与每日流量分别放在另外两个页签。

- Agent 1.20.0 复用每 15 秒的 `show stat` 采样，不额外发起探测。平均建连来自 HAProxy 的 `ctime`，检查耗时来自 `check_duration`。没有业务样本或字段不可用时显示「—」。若平均及最大建连都没有正值且未收到后端回传，无法确认成功建连，建连时间也显示「—」。其余 0 ms 为 HAProxy 毫秒精度读数。
- 近期连接错误与重试分别取 `econ` 和 `wretr` 的增量。按入口、HAProxy 进程、后端、服务器及地址区分，显示最近 5 分钟内实际覆盖的时长。Agent 重启、进程更换、计数回退或采样中断超过 60 秒时重新建立基线。重试次数不能用来计算网络丢包率。
- 未启用健康检查的后端仍可显示业务连接数据。旧 Agent 保留原有统计，升级后新指标随采样出现。质量数据展示当前快照，运行累计可能随 HAProxy 重载归零。
- 后端分组显示入口 SNI 或「默认回源」。每台后端服务器的回源域名来自面板最近保存的该节点配置，按后端名和服务器名匹配。下方 IP 和端口来自 HAProxy 运行时采样。配置使用 IP 或无法匹配时只展示采样地址。

- 服务器列表提供单机「启动」按钮。Agent 或 SSH 会先执行 HAProxy 配置语法校验，再启用并启动服务，启动失败会报告错误。
