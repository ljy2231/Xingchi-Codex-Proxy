# Xingchi Codex Proxy

一个本地反向代理，用于抓包审计并把 DeepSeek Harness（DSH）的 Responses API 请求
适配成 Codex Desktop 的请求形态，再转发到星驰上游。

> 仅用于个人研究与已获授权的 API 使用。请遵守上游服务条款。

## 它做什么

- 监听 `127.0.0.1:8000/v1`，转发所有 `/v1/*` 方法到上游
- 完整记录请求/响应日志到 `capture_logs/`（敏感字段自动脱敏）
- 检测到 DeepSeek Harness 的请求时，重写请求头与请求体，使其符合
  Codex Desktop 的请求格式后再转发
- 其他客户端的请求原样转发，不做任何改动
- 透传 SSE 流式响应

## 架构

```mermaid
flowchart LR
    DSH["DeepSeek Harness<br/>(本机)"] -->|POST /v1/responses| Proxy

    subgraph Proxy["Xingchi Codex Proxy · 127.0.0.1:8000"]
        direction TB
        A["抓包日志（脱敏）"]
        B["识别 DSH 请求"]
        C["头/体改写为 Codex 形态"]
    end

    Proxy -->|重写后的请求| Upstream["api.xingchiapi.com"]
```

可选地，代理前面可以再挂一层多账号分发（如 sub2api）或你自己的后端服务，
见下文「集成与部署」。

text

可选地，代理前面可以再挂一层多账号分发（如 sub2api）或你自己的后端服务，
见下文「集成与部署」。

## 功能特性

- 请求与响应抓包，日志按时间戳命名，便于回溯
- 脱敏处理：`authorization`、`x-api-key`、`cookie` 等敏感头与字段
- Codex 请求头重写：UA、`originator`、`x-codex-*` 系列、`x-codex-turn-metadata`
- Codex 请求体规范化：`input` 消息补全、`reasoning`/`include`/`text` 等字段补齐
- 保留 DSH 的 `tools` 定义（`type: "function"`），确保工具调用结果能被 DSH 正确解析
- 上游错误响应原样返回并记录
- 连接失败返回 502，带错误详情
- 全部伪装行为可通过顶部常量开关

## 快速开始

### 环境要求

- Python 3.10+
- 依赖：`fastapi`、`uvicorn`、`httpx`

### 安装

```bash
git clone https://github.com/<you>/xingchi-codex-proxy.git
cd xingchi-codex-proxy

python -m venv .venv
# Windows
.venv\Scripts\pip install fastapi uvicorn httpx
# macOS / Linux
.venv/bin/pip install fastapi uvicorn httpx
