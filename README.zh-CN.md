# WordYeah Captcha（无言验证）

[English](./README.md) | [API 参考](./docs/API.md) | [架构设计](./docs/ARCHITECTURE.md) | [Turnstile 迁移指南](./docs/MIGRATION-FROM-TURNSTILE.md) | [llms.txt](./llms.txt)

轻量、自托管、零外部域名的工作量证明（Proof-of-Work）人机验证服务，包含 Go 单二进制服务端、`<= 8KB` 前端组件与四语言服务端 SDK。兼容 ALTCHA（`altcha-sha256-v1`）、Cap.js（`cap-sha256-v1`）及 Cloudflare Turnstile `/v1/siteverify` 接口。

> **原创归属与仓库声明**：本项目原创真源托管于 **FeiCode（`https://feicode.com/wordyeah/wordyeah-captcha`）**，**GitHub `WordYeah` 组织（`https://github.com/WordYeah/wordyeah-captcha`）** 为官方只读同步镜像。

## 核心特性

- **零外部运行时域名**：前端通过同源反代直接加载 `/_challenge/widget.js` 并请求 `/_challenge/issue` 与 `/_challenge/degrade`，不依赖任何第三方 CDN 或外部域名，适用于内网、弱网与严格 CSP 站点。
- **默认隐私保护**：不读写 `document.cookie`，不加载 WebAssembly，不采集浏览器指纹，服务端仅使用进程级随机盐保存 IP 与网段哈希，不存储明文 IP。
- **单二进制轻量部署**：纯 Go 静态编译，默认使用本地持久化防重放日志，多副本部署可按需启用 Redis 原子防重放。
- **兼容 Turnstile 核验接口**：`POST /v1/siteverify` 同时接受 `application/x-www-form-urlencoded` 与 `application/json`，返回标准 `success`、`challenge_ts`、`hostname` 与 `error-codes`。
- **可控降级保护**：弱性能设备或网络超时可上报 `/_challenge/degrade`（返回 HTTP `202`），保留用户表单内容并转入人工审核队列。

## 30 秒 Docker 快速启动

```bash
export WORDYEAH_HMAC_SECRET="$(openssl rand -hex 32)"
docker compose -f deploy/proxy/docker-compose.yml up -d
curl -sS http://127.0.0.1:18765/healthz
```

多副本集群启用 Redis 防重放：

```bash
export WORDYEAH_HMAC_SECRET="$(openssl rand -hex 32)"
export WORDYEAH_REDIS_ADDR="redis:6379"
docker compose -f deploy/proxy/docker-compose.yml --profile redis up -d
```

## 同源反向代理配置

服务端建议仅监听回环地址 `127.0.0.1:18765`，在站点 HTTPS 域名（如 `captcha.wordyeah.org`）下仅开放 `/_challenge/widget.js`、`/_challenge/issue` 与 `/_challenge/degrade`。公网入口必须对 `/_challenge/verify`、`/v1/siteverify`、`/v1/public/challenge/verify` 与 `/metrics` 返回 `404`。

现成部署模板：
- Nginx：[`deploy/proxy/nginx.conf`](./deploy/proxy/nginx.conf)
- OpenResty：[`deploy/proxy/openresty.conf`](./deploy/proxy/openresty.conf)
- Caddy 2：[`deploy/proxy/caddy.Caddyfile`](./deploy/proxy/caddy.Caddyfile)
- Systemd：[`deploy/systemd/wordyeah-captcha.service`](./deploy/systemd/wordyeah-captcha.service)

## 前端嵌入与 CSS 变量定制

```html
<style>
  .wordyeah-challenge {
    --wy-accent: #3858e9;
    --wy-radius: 8px;
  }
</style>
<div
  class="wordyeah-challenge"
  data-sitekey="demo-sitekey"
  data-endpoint="/_challenge/issue"
  data-lang="zh"
  data-brand=""
  data-nonce="YOUR_CSP_NONCE"
></div>
<script src="/_challenge/widget.js" async defer></script>
```

- `data-brand="人机校验"` 可自定义右侧标识文字；设置 `data-brand=""` 可完全隐藏右侧标识，实现白标集成。
- `data-nonce` 会自动附加到动态注入的 `<style id="wy-s">` 标签，满足严格 CSP 要求。
- 自动响应 `@media (prefers-color-scheme: dark)`，同时支持覆写 `--wy-bg`、`--wy-border`、`--wy-fg`。

## 方案对比

| 能力项 | WordYeah Captcha | Cloudflare Turnstile | ALTCHA（开源版） | Cap.js |
| :--- | :--- | :--- | :--- | :--- |
| 部署形态 | 自托管 Go 单二进制 | 云端托管 SaaS | 自托管库 / Sentinel | 自托管 Node / 独立服务 |
| 运行时外部域名 | 无（纯同源） | `challenges.cloudflare.com` | 无 | 无 |
| 前端组件体积 | `<= 8KB` 原始（`<= 3KB` gzip） | 外部托管脚本 | ~20KB+（Web Component） | ~15KB+（含 WASM） |
| 是否依赖 WASM | 否（Web Crypto SHA-256） | 专有检测逻辑 | 否 | 是 |
| Cookie 与指纹采集 | 无 | 含风控遥测与 Cookie | 无 | 无 |
| Turnstile `/v1/siteverify` 兼容 | 支持 | 原生 | 不支持 | 部分兼容 |
| `/24` 与 `/64` 网段自适应升级 | 内置（三档） | 云端风控评分 | Sentinel 版提供 | 需自行实现 |
| HTTP 202 降级保护策略 | 内置 | 无 | 无 | 无 |

## 安全边界与多层防护建议

工作量证明验证码通过提高单次请求的计算成本来抑制批量垃圾提交与撞库脚本，同时避免追踪真实访客。对于投入专用算力的定向攻击，仅靠 PoW 无法完全阻断，生产环境建议采用三层组合策略：

1. **第一层（静默表单信号）**：调用 `sdk/{php,typescript,python,go}` 内置的 `checkHoneypotAndTiming`，在校验前直接拦截蜜罐字段被填写或提交过快的脚本请求。
2. **第二层（WordYeah Captcha PoW）**：同源 SHA-256 挑战，结合单 IP、IPv4 `/24` 与 IPv6 `/64` 网段、全局 sitekey 三级动态难度升级与一次性防重放消费。
3. **第三层（应用层与边缘风控）**：按账号与路由配置频率限制、WAF 规则，并对触发 HTTP `202` 降级的提交启用人工审核队列。

## 交互体验台与压测工具

无需启动 Go 服务端即可离线预览完整流程（内置本地 HMAC-SHA256 签发与防重放核验）：

```bash
node demo/server.mjs --mock
# 浏览器访问 http://127.0.0.1:18780
```

连接运行在 `127.0.0.1:18765` 的真实服务端：

```bash
node demo/server.mjs --upstream http://127.0.0.1:18765 --sitekey demo-sitekey --secret demo-secret
```

运行可复现压测脚本：

```bash
# 本地离线 SHA-256 求解延迟测试（50k / 200k / 500k）
node bench/benchmark.mjs --offline-pow

# 针对运行中服务端的 QPS、P50/P95 与重放拒收测试
node bench/benchmark.mjs --url http://127.0.0.1:18765 --sitekey demo-sitekey --secret demo-secret
```

## 文档导航

- [架构与协议说明](./docs/ARCHITECTURE.md)
- [HTTP API 参考](./docs/API.md)
- [前端组件与四语言 SDK 指南](./docs/WIDGET-AND-SDK.md)
- [生产部署与反代指南](./docs/DEPLOYMENT.md)
- [Cloudflare Turnstile 5 分钟迁移指南](./docs/MIGRATION-FROM-TURNSTILE.md)
- [基准测试与复现说明](./docs/BENCHMARK.md)
- [更新日志](./CHANGELOG.md)
- [安全策略](./SECURITY.md) 与 [隐私说明](./PRIVACY.md)

## 开源许可

MIT License，详见 [LICENSE](./LICENSE) 与 [NOTICE](./NOTICE)。
