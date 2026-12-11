# GPT 2FA Porter

> 纯协议并发版 ChatGPT 账号控制台：专注 **进货导入 → 批量换绑 2FA / 拿 Session → 筛选管理与防重导出**，零浏览器依赖（无需 Playwright / Chromium）。

## 核心功能

- **多格式批量导入**：兼容 `email----password----totp`（3 段）及 `email----password----totp----取码链接`（4 段），自动过滤说明文本；支持「导入后一键换 2FA 拿 Session」或「仅拿 Session」，再次导入已换绑账号会自动保护新 2FA 密钥不被旧文本覆盖。
- **纯协议高并发获取 & 1s 刷 Cookie**：
  - 基于 TLS 指纹仿真（`curl_cffi`）+ 内置 Sentinel Proof-of-Work / Turnstile 协议挑战；
  - 首次登录同时捕获完整网页 Session（`accessToken`）与 `__Secure-next-auth.session-token` Cookie，后续支持 **1 秒极速免密刷新**；
  - 自动识别账号套餐（`PLUS` / `FREE`）与有效期倒计时。
- **全流程换绑 2FA**：
  - 支持单个或并发批量执行「纯协议换绑新 2FA → 清空对话记录 → 踢出全部设备登录态 → 用新 2FA 自动重登获取新 Session」；
  - 每次激活新 2FA 后零延迟落盘数据库并同步留档 `data/2fa_change_history.log`。
- **库存筛选与防重导出管理**：
  - 支持按 `全部库存` / `待换 2FA` / `Plus 账号` / `Free 账号` / `未导出库` / `已换 2FA` / `已换无Sess` / `有 Session` / `异常` 快速切换；
  - 主导出栏默认开启「仅已换 2FA + 仅未导出」联动过滤，支持按数量提取（1 / 3 / 5 / 10 / 全部）、出货备注、导出次数计数 +1、一键纯文本复制，以及 `email----pass----2fa`（全量 / 仅 Plus / 仅 Free / 仅已换 2FA）、`账密 2FA + 套餐`、原始完整素材、`accessToken`、`session-token`、JSON 与对账单 CSV 导出；
  - 内置实时 6 位 2FA 验证码查看弹窗与运行中队列动态追加（任务运行中点单号或勾选项自动插队排队）。
- **代理池 & 内置二跳链式代理**：
  - 自动故障切换与坏 IP 冷却，支持一键并发探活（自动踢除 Cloudflare 403 脏节点）；
  - 内置单进程多线程二跳转发链（本地第一跳代理 → 上游住宅代理）。

## 快速开始

### 1. 安装依赖

要求 Python **3.10+**：

```bash
git clone https://github.com/maile456/gpt-2fa-porter.git
cd gpt-2fa-porter
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```

### 2. 配置环境变量（可选）

```bash
cp .env.example .env
```

按需编辑 `.env`：
- `HOST` / `PORT`：监听地址与端口（默认 `127.0.0.1:5020`；若监听 `0.0.0.0` 对外开放，强烈建议设置 `WEBUI_PASSWORD`）
- `WEBUI_PASSWORD`：Web 控制台登录密码（留空则免密）
- `API_TOKEN`：可选 `/api/v1/*` 接口 Bearer Token
- `PROXY_POOL`：代理池列表（也可直接在 WebUI「代理与配置」中填写或启动内置二跳链）

### 3. 启动服务

```bash
python app.py
# 或指定端口：
python app.py --host 127.0.0.1 --port 5020
```

浏览器打开 `http://127.0.0.1:5020` 即可使用。

## REST API 概览

若设置了 `API_TOKEN`，请求头携带 `Authorization: Bearer <API_TOKEN>` 或 `X-API-Key: <API_TOKEN>`：

| 方法与路径 | 说明 |
| --- | --- |
| `POST /api/v1/fetch` | 传入 `line` 或账密 + 2FA，协议登录并返回完整 Session |
| `POST /api/v1/refresh` | 使用已保存 Cookie 或直传 `session_token` 1 秒刷新 |
| `GET /api/v1/session/<email>` | 查询已缓存的账号 Session |
| `POST /api/v1/rebind-2fa` | 纯协议换绑 2FA、清对话与全设备登出 |
| `POST /api/v1/ops` | 单号运维（`plan` / `mfa_info` / `sessions` / `conversations` / `clear_conversations` / `logout_all` / `rebind_mfa`） |

## 运行测试

```bash
python -m pytest -q tests/
```

## 免责声明与开源协议

本项目仅用于技术学习与自动化测试研究，请遵守服务条款与当地法律法规。遵循 [MIT License](LICENSE) 开源。
