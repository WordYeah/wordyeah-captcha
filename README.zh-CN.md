# WordYeah Captcha（无言验证）

[English](./README.md) | [API 参考](./docs/API.md) | [架构设计](./docs/ARCHITECTURE.md) | [组件与 SDK 指南](./docs/WIDGET-AND-SDK.md) | [Turnstile 迁移指南](./docs/MIGRATION-FROM-TURNSTILE.md) | [llms.txt](./llms.txt)

自托管、隐私优先的工作量证明（Proof-of-Work）人机验证与边缘防护服务，包含 Go 静态单二进制服务端、Go 原生 Edge Shield、AI Agent Passport / RFC 9421 验签器、**`5.7 KB (gzip)` / `12.1 KB (minified)`** 浏览器验证组件（`web/wordyeah-challenge.min.js`: `12,354 B raw`, `5,818 B gzip`）以及 8 套官方 SDK 与 2 套原生集成。兼容 `wordyeah-pow-v2`、ALTCHA（`altcha-sha256-v1`）、Cap.js（`cap-sha256-v1`）、IETF Privacy Pass（RFC 9576 / RFC 9578）及 Cloudflare Turnstile `POST /v1/siteverify`。

> **原创归属与仓库声明**：本项目原创真源托管于 **FeiCode（`https://feicode.com/wordyeah/wordyeah-captcha`）**，**GitHub `WordYeah` 组织（`https://github.com/WordYeah/wordyeah-captcha`）** 为官方只读同步镜像。

## 核心特性

- **同源零外链或双节点高可用**：可完全同源托管 `/v1/public/widget.js`、`/v1/public/challenge/issue` 与 `/v1/public/challenge/degrade`（或经 `/_challenge/*` 反代挂载至自有域名 `https://your-site.org`），亦可直接接入官方大陆边缘（`https://captcha.wenpai.net`）与全球边缘（`https://captcha.wuyan.org`）实现自动主备容灾。
- **默认隐私保护**：前端组件零 `document.cookie`、零 WebAssembly、零浏览器指纹采集；服务端仅以进程级随机盐保存单向散列或掩码截断后的 IPv4 `/24`、IPv6 `/64` 子网前缀，不持久化访客明文 IP。
- **单二进制轻量部署（`v0.9.4`）**：零 CGo 纯静态编译，默认采用本地持久化防重放账本，多副本集群可按需开启 Redis 原子防重放。
- **Go 原生 Edge Shield 与 AI Agent 开放标准**：内置标准 Nginx `auth_request` / Caddy `forward_auth` 边缘验证路由（`/v1/edge/*`）、子网风险负反馈（`/internal/v1/risk/feedback`）、Ed25519 Agent Passport、RFC 9421 HTTP 消息签名、RFC 9457 `application/problem+json` 与 RFC 9576/9578 匿名令牌。
- **Turnstile 无缝兼容与 HTTP 202 可控降级**：`POST /v1/siteverify` 同时支持 `application/json` 与 `application/x-www-form-urlencoded`；弱网或受限终端上报 `/v1/public/challenge/degrade`（返回 HTTP `202`）即可保留用户已填表单内容并转入待审队列。

## 快速上手（`v0.9.4`）

请根据部署场景选择以下任一启动方式：

### 方式一：10 秒单文件极速安装（`install.sh`）

一键安装纯静态零依赖单二进制（`v0.9.4`），自动探测国内 FeiCode 源并支持回退至 GitHub / `wuyan.org` 镜像源，全程强制校验 `SHA256SUMS.txt`：

```sh
curl -fsSL https://wuyan.org/install.sh | sh
wordyeah-captcha -quickstart
```

生产环境生成 `0600` 权限随机密钥配置并校验启动：

```sh
wordyeah-captcha -init
wordyeah-captcha -check-config -config wordyeah-captcha.yaml
wordyeah-captcha -config wordyeah-captcha.yaml
```

同时安装 `wordyeah-captcha` 与内嵌管理界面的 `wordyeah-console`，或执行原子升级与回滚：

```sh
curl -fsSL https://wuyan.org/install.sh | sh -s -- --component all
curl -fsSL https://wuyan.org/install.sh | sh -s -- --upgrade
curl -fsSL https://wuyan.org/install.sh | sh -s -- --rollback
```

### 方式二：15 秒全栈联动 Docker Compose（`deploy/quickstart`）

自动生成 `0600` 权限 CSPRNG 密钥并联动启动 `wordyeah-captcha`（`:8080`）与 `wordyeah-console`（`:8081`，内嵌 SPA 界面 + 本地 PBKDF2 管理员登录）：

```bash
cd deploy/quickstart && bash init-env.sh && docker compose up -d
# 多副本集群按需启用 Redis 防重放：
# docker compose --profile redis up -d
```

### 方式三：仓库根目录单服务 `docker-compose.yml`

仓库根目录的 `docker-compose.yml` 仅独立运行 `wordyeah-captcha`（`:8080`），启动前**必须预先设置 `WORDYEAH_HMAC_SECRET`**（未设置时容器将拒绝启动）：

```bash
export WORDYEAH_HMAC_SECRET="$(openssl rand -hex 32)"
docker compose up -d
```

### 内网 / 离线环境部署

从 [FeiCode Releases](https://feicode.com/wordyeah/wordyeah-captcha/releases/tag/v0.9.4) 或 [GitHub Releases](https://github.com/WordYeah/wordyeah-captcha/releases) 下载 `wordyeah-captcha-v0.9.4-linux-amd64.tar.gz`（或 `arm64`）与 `SHA256SUMS.txt` 拷入内网主机，零外网访问即可完成安装与 systemd 托管：

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
sh install.sh --from-file ./wordyeah-captcha-v0.9.4-linux-amd64.tar.gz --systemd
```

### CLI 参数速查

| 参数 | 说明 |
| :--- | :--- |
| `-version` | 输出版本号（`v0.9.4`）、`GOOS/GOARCH` 与内置协议标准清单 |
| `-quickstart` | 零配置启动本地内存体验节点并打印随机 sitekey 与联调命令（支持 `-quickstart-bind`） |
| `-init` | 生成 `0600` 权限初始 YAML 配置与 32 字节 CSPRNG 密钥（支持 `-init-out`、`-force`） |
| `-check-config` | 不绑端口离线校验配置语法、密钥熵值、有效 sitekey 与防重放日志目录可写性 |
| `-healthcheck` | 探测 `/healthz` 接口（用于 `FROM scratch` 极简容器原生健康检查） |
| `-config <path>` | 指定 YAML 或 JSON 配置文件路径 |

## 前端嵌入与 CSS 变量定制

前端脚本自动扫描带有 **`data-wordyeah-challenge`** 属性的容器完成挂载（仅写 CSS class 而缺少 `data-wordyeah-challenge` 不会自动初始化），并在验证完成后将令牌写入默认隐藏表单域 **`wordyeah-token`**（可通过 `data-input-name` 覆写）：

```html
<style>
  [data-wordyeah-challenge] {
    --wy-accent: #3858e9;
    --wy-radius: 8px;
  }
</style>
<form method="POST" action="/submit">
  <div
    data-wordyeah-challenge
    data-sitekey="wy_pk_your_sitekey"
    data-action="comment"
    data-lang="zh"
    data-brand=""
    data-nonce="YOUR_CSP_NONCE"
  ></div>
  <button type="submit">提交</button>
</form>
<script src="https://captcha.wenpai.net/v1/public/widget.js" defer></script>
```

- 自托管或同源部署可直接加载 `<script src="/v1/public/widget.js" defer></script>`（默认挑战签发路径为 `/v1/public/challenge/issue`，可通过 `data-endpoint` 覆写）。
- 业务服务端读取表单字段 `wordyeah-token`，并调用 `POST /v1/siteverify` 提交 `{ secret, response, remoteip, action }` 完成一次性核销。
- `data-brand="人机校验"` 可自定义右侧角标文案；设置 `data-brand=""` 或 `data-whitelabel="true"` 可隐藏角标实现白标集成。
- `data-nonce` 自动附加到注入的 `<style>` 标签以适配严格 CSP；原生支持深色模式（`prefers-color-scheme: dark`）与高对比度模式（`forced-colors: active`）。

## Go 原生 Edge Shield 与子网风险负反馈

除表单级组件外，`wordyeah-captcha`（`v0.9.4`）内置免额外守护进程的风险驱动网关防护，可直接配合标准 Nginx `auth_request`（`deploy/proxy/nginx-edge-shield.conf`）或 Caddy 2 `forward_auth`（`deploy/proxy/caddy-edge-shield.Caddyfile`）使用：

- **`WORDYEAH_TRUSTED_PROXIES` 可信代理边界**：所有 `/v1/edge/*` 端点强制校验直连 TCP 对端 IP 是否命中 `WORDYEAH_TRUSTED_PROXIES`（默认 `127.0.0.1,::1`），未命中一律返回 HTTP `403`（`{"error":"trusted_proxy_required"}`）；`X-SSL-JA4` 与 `X-WordYeah-ASN-Risk` 仅在来自可信代理对端时才被采信。
- **`GET` / `HEAD /v1/edge/check`**：网关鉴权子请求；静态资源、已验签 AI Agent（Passport / RFC 9421）、有效 Host 绑定 `wy_edge_clearance` Cookie、官方搜索引擎爬虫 CIDR 或低风险访客返回 `200 OK`，高风险请求返回 `401 Unauthorized`。
- **`GET` / `HEAD /v1/edge/challenge`**：浏览器 `GET`/`HEAD` 页面导航返回 `202 Accepted` 自包含双语 PoW 拦截页；非安全方法（`POST`/`PUT` 等）或 AJAX/JSON 请求返回 `403 Forbidden`（`{"error":"edge_challenge_required","reload_required":true}`）。
- **`POST /v1/edge/pass`**：核验算力解并单次消费防重放随机数后，签发 `HttpOnly` 且绑定当前 `Host` 的 `wy_edge_clearance` 通行 Cookie。
- **`ANY /v1/edge/honeypot`**：返回干净的 `404 Not Found`（`X-Robots-Tag: noindex, nofollow`），并对来源 IPv4 `/24` 或 IPv6 `/64` 掩码子网施加 `+45` 风险分（持续 30 分钟，官方搜索引擎爬虫自动豁免）。
- **`POST /internal/v1/risk/feedback`**：需携带 HMAC 请求头 `X-WordYeah-Signature`，接收业务风控回传的 IPv4 `/24` 或 IPv6 `/64` 子网前缀与严重级别（`low=15`、`medium=30`、`high=45`），返回 `202 Accepted`。

## 官方 SDK（8 套）与原生集成（2 套）

### 8 套官方 SDK（`sdk/`）

| 目录 | 包名 / 模块 | 适用运行时与职责 |
| :--- | :--- | :--- |
| [`sdk/go`](./sdk/go) | `github.com/wordyeah/wordyeah-captcha/sdk/go` | Go 1.22+ 纯标准库服务端核验与 Turnstile 双模迁移 SDK |
| [`sdk/php`](./sdk/php) | `wordyeah/captcha-sdk` | PHP 7.4+ / 8.4 零依赖服务端核验 SDK |
| [`sdk/python`](./sdk/python) | `wordyeah-captcha` | Python 3.9+ 纯标准库（`urllib.request`）服务端核验 SDK |
| [`sdk/typescript`](./sdk/typescript) | `@wordyeah/captcha-sdk` | Node.js 18+ / TypeScript ESM 服务端核验 SDK |
| [`sdk/react`](./sdk/react) | `@wordyeah/captcha-react` | React 18/19 组件、`useWordYeahCaptcha` Hook 与双节点脚本加载器 |
| [`sdk/vue`](./sdk/vue) | `@wordyeah/captcha-vue` | Vue 3 组件（支持 `v-model`）、组合式函数与双节点脚本加载器 |
| [`sdk/agent-fetch`](./sdk/agent-fetch) | `@wordyeah/agent-fetch` | Node.js 18+ AI Agent 客户端（Agent Passport、RFC 9421 Ed25519 签名、RFC 9457 自动算力重试） |
| [`sdk/python-agent`](./sdk/python-agent) | `wordyeah_agent.py` | Python AI Agent 客户端（Agent Passport、可选 RFC 9421 Ed25519 签名、本地 PoW 求解） |

### 2 套原生集成（`integrations/`）

- **[`integrations/discourse-wordyeah-captcha`](./integrations/discourse-wordyeah-captcha)**：零额外 Gem 的原生 Discourse 插件，专用于保护 **`POST /u` 新用户注册**（`UsersController#create`），内置 `captcha.wenpai.net` / `captcha.wuyan.org` 双节点自动切换与 3 秒 Fail-Open 容灾保护。
- **[`integrations/openresty-edge-shield`](./integrations/openresty-edge-shield)**：高性能 OpenResty Lua 边缘网关套件（`wordyeah_edge_shield.lua` `v0.2.0`），提供**纯 Lua JA4 / JA4H 指纹提取**（`wordyeah_ja4.lua`）、**主流搜索引擎官方 IPv4/IPv6 CIDR 与可选缓存 rDNS 校验**（`wordyeah_bot_verify.lua`）以及隐形蜜罐子网负反馈（`wordyeah_honeypot.lua`）。

## 反向代理与 Kubernetes 部署模板

建议将 `wordyeah-captcha` 绑定在内网或回环地址（如 `127.0.0.1:18765`），由自有域名（如 `https://your-site.org`）反向代理对外暴露公开验证路由，并对公网屏蔽 `/metrics` 与 `/internal/*`（返回 `404`）：

- 全栈快速启动 Compose：[`deploy/quickstart/docker-compose.yml`](./deploy/quickstart/docker-compose.yml)
- Nginx 与 Go 原生 Edge Shield：[`deploy/proxy/nginx.conf`](./deploy/proxy/nginx.conf)、[`deploy/proxy/nginx-edge-shield.conf`](./deploy/proxy/nginx-edge-shield.conf)
- OpenResty：[`deploy/proxy/openresty.conf`](./deploy/proxy/openresty.conf)
- Caddy 2 与 Go 原生 Edge Shield：[`deploy/proxy/caddy.Caddyfile`](./deploy/proxy/caddy.Caddyfile)、[`deploy/proxy/caddy-edge-shield.Caddyfile`](./deploy/proxy/caddy-edge-shield.Caddyfile)
- 最小权限 Systemd：[`deploy/systemd/wordyeah-captcha.service`](./deploy/systemd/wordyeah-captcha.service)
- Kubernetes 快速部署：[`deploy/k8s/quickstart.yaml`](./deploy/k8s/quickstart.yaml)

## 方案对比

| 能力项 | WordYeah Captcha（`v0.9.4`） | Cloudflare Turnstile | ALTCHA（开源版） | Cap.js |
| :--- | :--- | :--- | :--- | :--- |
| 部署形态 | 自托管 Go 单二进制（MIT）或官方边缘节点 | 云端托管 SaaS | 自托管库 / Sentinel | 自托管 Node / 独立服务 |
| 运行时外部域名 | 自托管同源模式下为零外部域名 | `challenges.cloudflare.com` | 无 | 无 |
| 前端组件体积 | **`5.7 KB (gzip)` / `12.1 KB (minified)`** | 外部托管脚本 | ~20 KB+（Web Component） | ~15 KB+（含 WASM） |
| 是否依赖 WASM | 否（Web Crypto + 纯 JS SHA-256 兜底） | 专有检测逻辑 | 否 | 是 |
| 前端 Cookie 与指纹采集 | 无 | 含风控遥测与 Cookie | 无 | 无 |
| Turnstile `/v1/siteverify` 兼容 | 支持 | 原生 | 不支持 | 部分兼容 |
| AI Agent Passport 与 RFC 9421 / 9576 | 内置 | 企业版 Bot Auth | 无 | 无 |
| 内置 Go / Lua 边缘防护 | 支持（`/v1/edge/*` + OpenResty JA4/JA4H） | 仅绑定 Cloudflare WAF | Sentinel 版提供 | 无 |
| HTTP 202 降级保护策略 | 内置 | 无 | 无 | 无 |

## 交互体验台与压测工具

无需启动 Go 服务端即可离线预览完整流程：

```bash
node demo/server.mjs --mock
# 浏览器访问 http://127.0.0.1:18780
```

运行前端无障碍/隐私门禁与可复现基准测试：

```bash
node web/verify-widget.mjs
node bench/benchmark.mjs --offline-pow
node bench/benchmark.mjs --url http://127.0.0.1:18765 --sitekey demo-sitekey --secret demo-secret
```

## 文档导航

- [架构与协议说明](./docs/ARCHITECTURE.md)
- [HTTP API 与 Edge Shield 参考](./docs/API.md)
- [前端组件、8 套官方 SDK 与原生集成指南](./docs/WIDGET-AND-SDK.md)
- [生产部署与反代指南](./docs/DEPLOYMENT.md)
- [Cloudflare Turnstile 5 分钟迁移指南](./docs/MIGRATION-FROM-TURNSTILE.md)
- [基准测试与复现说明](./docs/BENCHMARK.md)
- [PIPL / DSL / GDPR 零 Cookie 合规白皮书](./docs/compliance/privacy-zero-cookie.md)
- [WCAG 2.2 AA 无障碍自评报告（VPAT 2.4）](./docs/compliance/wcag-2.2-aa-vpat.md)
- [更新日志](./CHANGELOG.md)、[安全策略](./SECURITY.md) 与 [隐私说明](./PRIVACY.md)

## 开源许可

MIT License，详见 [LICENSE](./LICENSE) 与 [NOTICE](./NOTICE)。
