# Tesen

Tesen 是一个轻量、独立的 Docker 管理器：单个 Go 二进制 + 内嵌网页界面，无外部数据库，移动端优先。面向单机管理，也可通过 Agent 节点管理远程主机。

源码带中文注解：每个文件头说明模块职责，主要函数/类型上方有一行中文注释说明用途。

## 功能

- **容器管理**：列表实时显示 CPU/内存/流量/磁盘 IO，启动/停止/重启、结构化日志（级别过滤、搜索高亮、一键复制/清空）、容器终端、详情（密钥脱敏）、删除、批量操作；有更新时卡片显示「更新」按钮，点「有更新」统计卡自动定位到对应容器
- **镜像管理**：更新检查、拉取并按原参数重建（失败自动回滚）、无标签/未使用镜像清理（勾选才删）
- **Compose 项目**：列表/查看编辑（保存自动备份）/整组启动停止重启；文件管理限制在栈目录内，防路径逃逸
- **主界面**：系统总览仪表盘（内存/磁盘/CPU 上限环形图）+ 导航卡（每容器一张、端口折叠）
- **Agent 节点**：远程主机跑同一镜像的 Agent 模式即可纳入管理；节点可填到期时间、续费周期、费用，显示剩余天数与入/出站流量累计和速率，临期自动提醒
- **Telegram 指令控制**：独立 bot，指令菜单与 Dockter 一致（`/dockter` `/lets_update` `/check_update_all` `/docker` `/search` `/get_userid` `/get_version` `/logs` `/restart`），更新检查带按钮一键更新；资源告警与健康巡检经 TG/webhook 通知
- **其他**：端口一览、磁盘占用排行、数据卷/网络列表、自动更新定时任务、备份导出（设置+compose 打包）
- 管理员密码门控（首次打开设置），深/浅色主题，移动端紧凑卡片

## 快速开始

镜像发布在 GHCR（`latest` 与版本标签，如 `0.7.38`，支持 linux/amd64、linux/arm64）：

```bash
docker pull ghcr.io/cpx8906115/tesen:latest
cp docker-compose.example.yml docker-compose.yml
# 按你的主机改卷路径，然后：
docker compose up -d
```

更新到最新版：`docker compose pull && docker compose up -d`。

打开 `http://<主机>:8420/`，首次打开设置管理员密码。

> ⚠️ Tesen 挂载 `/var/run/docker.sock`，等于拥有宿主机完整 Docker 控制权。网页有管理员密码门控，但仍建议只在可信网络暴露，或放在带 TLS 的反向代理之后。

## Agent 模式（远程节点）

远程主机以 Agent 模式运行：设置 `AGENT_MODE=1` 和一串长令牌 `AGENT_TOKEN`，再到主机的「Agent 节点」页添加。节点页可自动生成令牌和可直接复制的安装命令，二选一：

- **二进制一键安装（免 Docker）**：目标机 root 执行 `curl -fsSL http://主节点:8420/agent-bin/install.sh | sh -s -- <令牌>`，自动下载对应架构（amd64/arm64）二进制并装为 systemd 服务。有 Docker 时自动启用完整容器管理；无 Docker 时为系统节点（CPU/内存/磁盘/负载/流量/到期）。命令末尾加 `docker` 参数可顺带安装 Docker，装好后自动启用容器管理。
- **Docker 运行**：目标机已有镜像时用节点页给出的 `docker run` 命令。

Agent 只开放令牌鉴权接口，没有管理员密码面；建议只在内网/VPN 暴露 Agent 端口。

**Agent 自动更新**（默认开，节点编辑里可关）：主节点升级后自动把新版推送给版本落后的 Agent（SHA256 校验、旧版备份、失败自动回滚、令牌/配置保留）；Agent 也会自检主节点版本。旧版 Agent 需先在目标机重跑一次安装命令，之后自动更新。主节点回连地址可用 `AGENT_UPDATE_BASE` 覆盖。

## 配置

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `AGENT_MODE` | 未设置 | `1` 时只运行令牌鉴权的 Agent 接口 |
| `AGENT_TOKEN` | 未设置 | Agent 令牌（Agent 模式必填） |
| `SELF_NAME` | `tesen` | 自身容器名（自身操作警告用） |
| `TZ` | 系统时区 | 日志显示时区 |

数据（管理员凭据、设置、Telegram 配置、节点信息）存容器内 `/data`，挂卷持久化。

## 源码结构

| 文件 | 说明 |
| --- | --- |
| `main.go` | 入口、认证、容器/日志/镜像/更新/清理接口 |
| `update.go` | 远程 Agent 自动更新（推送+自检、校验、回滚） |
| `agent.go` | Agent 节点、到期/续费/费用、流量统计、批量/终端/端口/磁盘、告警巡检 |
| `features.go` | 导航总览、Compose、文件管理、卷/网络、设置、备份导出 |
| `tg.go` | Telegram Bot 指令控制 |
| `index.html` | 内嵌前端（单文件，样式+脚本分区带中文注释） |

## 许可证

MIT
