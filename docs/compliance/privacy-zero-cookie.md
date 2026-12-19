# WordYeah Captcha（无言验证）v0.9.4 零 Cookie 与数据保护合规白皮书（PIPL / DSL / GDPR）

## 1. 概述与默认隐私设计原则

本文件面向企业法务顾问、数据保护官（DPO）、个人信息保护负责人及信息安全评审团队，基于 WordYeah Captcha v0.9.4 真实工程代码，说明前端挑战组件、边缘验证节点、Go 原生边缘防护（Edge Shield）、零指纹临时行为微信号、控制面用量上报以及 IETF Privacy Pass 匿名令牌机制的数据处理边界。

传统商业验证码服务通常依赖跨站第三方 Cookie、浏览器持久化存储标识、Canvas/WebGL/音频硬件指纹采集以及集中式行为遥测来评估访问者风险。此类机制在中国《个人信息保护法》（PIPL）、《数据安全法》（DSL）及欧盟《通用数据保护条例》（GDPR）与《电子隐私指令》（ePrivacy Directive）框架下，普遍触发告知同意弹窗、跨境传输安全评估与第三方数据处理协议（DPA）审查负担。

WordYeah Captcha 从密码学协议与存储结构源头采用默认最小化设计（Privacy by Design and by Default）：以纯算力工作量证明（SHA-256 Proof-of-Work）与不可关联单次匿名令牌替代用户身份画像，仅验证一次性算力签名与随机数，将业务表单正文与原始访客个人身份信息（PII）完全隔离在验证链路之外。

## 2. 浏览器客户端「四零」保证与自动化门禁

前端组件（`web/wordyeah-challenge.js` 与 `web/wordyeah-challenge.min.js`）在每次集成构建时均受自动化门禁脚本 `web/verify-widget.mjs` 静态扫描与沙箱测试约束，强制执行以下技术控制：

### 2.1 零 Cookie 读写（Zero Cookies）

- 组件源码不包含任何 `document.cookie` 引用（由 `web/verify-widget.mjs` 门禁检查强制拦截），服务端 `/v1/public/widget.js`、`/v1/public/challenge/issue` 与 `/v1/public/challenge/degrade` 响应亦不通过 `Set-Cookie` 下发任何会话或跨站追踪标识。

### 2.2 零跨站本地存储（Zero Persistent Storage）

- 组件不读写 `localStorage`、`sessionStorage` 或 `IndexedDB`（由 `web/verify-widget.mjs` 零指纹静态门禁强制校验）。
- 算力求解生成的一次性令牌仅暂存于内存闭包与当前 `<form>` 宿主下的隐藏输入域 `<input type="hidden" name="wordyeah-token">`，随单次表单提交消费或在调用 `wordyeahChallenge.reset(id)` / 页面卸载后立即释放。

### 2.3 零设备指纹采集与零 WebAssembly（Zero Fingerprinting & Zero WASM）

- 组件严禁加载黑盒 `WebAssembly` 二进制模块（由 `web/verify-widget.mjs` `!src.includes("WebAssembly")` 强制拦截）。
- 不读取 Canvas 像素渲染（`getContext`、`toDataURL`、`getImageData`）、WebGL 显卡渲染器字符串、AudioContext 频谱特征、屏幕分辨率与色深、设备像素比、浏览器插件列表、电池状态、传感器或系统已安装字体列表。
- **客户端本地只读属性透明披露**：
  1. 在 `wordyeah-pow-v2` 并行求解器中，脚本仅在浏览器本地读取 `navigator.hardwareConcurrency`（限制在 `1..4` 之间）以决定本地内联 `Blob` Worker 线程池大小，该数值**绝不**通过网络发送至服务端；
  2. 当 `data-lang="auto"` 时，脚本仅在本地检查 `document.documentElement.lang` 或 `navigator.language` 前缀以选择中文或英文界面提示词，不向服务端上报客户端语言列表。

### 2.4 零第三方字体与零未授权外链（Zero External Fonts & Unexpected CDNs）

- 组件样式强制声明 `font-family: inherit`（直接继承宿主站点自身字体栈），不发起 Google Fonts 或任何外部字体文件请求。
- `web/verify-widget.mjs` 强制扫描全量字符串：严禁出现任何明文 `http://` 链接；剔除官方主备高可用域名（`https://captcha.wenpai.net/` 与 `https://captcha.wuyan.org/`）后，源码中不得存在任何其他 `https://` 外部地址。在推荐的同源反向代理架构（`/_challenge/*`）下，100% 验证流量均停留于接入方自有第一方域名之下。

### 2.5 零指纹临时行为微信号（v0.9.4）

为协助业务系统识别未认证无头自动化程序并触发自适应算力升档，前端组件在单次工作量证明令牌（Base64 JSON `signals` 对象）中仅附带以下 4 个临时、非识别字段：

| 字段名称 | 数据类型与取值边界 | 采集方式与数据最小化控制 |
| :--- | :--- | :--- |
| `dwell_ms` | 64 位整数（强制钳位 `0..300000` 毫秒） | 仅计算组件挂载至触发验证之间的毫秒差值，超过 5 分钟一律截断为 `300000`，不含页面浏览历史或绝对时间戳 |
| `interacted` | 布尔值（`true` / `false`） | 仅通过 `{ passive: true }` 监听 `pointerdown`、`keydown`、`focusin` 事件并校验 `event.isTrusted === true`，不采集鼠标移动坐标、滚动轨迹、击键内容或输入节律 |
| `webdriver` | 布尔值（`true` / `false`） | 读取 W3C WebDriver 标准公开标志 `Boolean(navigator && navigator.webdriver)`，不探测浏览器内部私有对象 |
| `hidden` | 布尔值（`true` / `false`） | 读取触发验证瞬间标准页面可见性状态 `document.visibilityState === "hidden"`，不追踪标签页切换序列 |

上述临时行为微信号严格遵循以下四项隐私与安全边界：

1. **不可用于跨会话或跨站身份识别**：全部信号仅由 1 个有界毫秒整数与 3 个布尔值组成，不含设备硬件参数、网络标识或高熵特征，无法生成设备指纹，亦无法将同一自然人的多次访问串联关联。
2. **边缘节点零存储、零日志留存**：边缘核验模块（`internal/adaptive/signals.go` 中的 `EvaluateMicroSignals`）仅在 `/v1/siteverify` 单次请求内存栈帧中以零堆分配方式完成即时评分，响应返回后立即释放，不写入磁盘数据库，亦不记录单次请求日志。
3. **软性升档与零误拦保护**：凡通过密码学算力校验的请求均保持 `success: true`，绝不因行为微信号直接阻断无障碍辅助工具或高速触发的真实访客。仅当检测到 `webdriver: true` 或综合异常分值达到阈值（`score >= 50`）时，服务端才将客户端网络地址经 `NormalizeFeedbackPrefix` 剥离全部主机位后，向内存 `FeedbackStore` 写入 10 分钟短期子网权重（IPv4 `/24`、IPv6 `/48` 准入掩码子网），促使同一子网后续未认证自动化请求自动提升算力难度。已通过密码学认证的合法 AI Agent（Agent Passport / RFC 9421）与 Privacy Pass 通道完全不受影响。
4. **符合 PIPL 与 GDPR 最小必要原则**：仅在单次安全校验瞬间处理抵御自动化滥用所必需的最小非识别状态位，符合中国《个人信息保护法》第 5 条、第 6 条、第 13 条及欧盟 GDPR 第 5(1)(c) 条（数据最小化）、第 6(1)(f) 条（网络与信息安全合法利益）和第 25 条默认数据保护要求。

## 3. 边缘验证节点零 PII 存储与数据生命周期清单

边缘服务端（`cmd/wordyeah-captcha`）在内存与持久化层均剥离原始访客标识，各核心模块的数据处理清单如下：

| 模块名称 | 对应源码路径 | 处理的数据字段 | 留存周期（TTL）与淘汰机制 | 是否持久化访客 PII |
| :--- | :--- | :--- | :--- | :---: |
| **自适应滑动窗口限流器** | `internal/adaptive/limiter.go` | 进程启动时通过 `crypto/rand` 生成的 32 字节内存随机盐值，对访客 IP 及子网前缀计算的 `HMAC-SHA256` 单向散列值与 60 秒窗口计数 | 仅驻留内存（60 秒滚动窗口，最多 `64 分片 × 1,024 条`）；随机盐不写盘，进程重启后历史散列立即不可逆失效 | **否**（不存明文 IP） |
| **无状态被动风险评估** | `internal/adaptive/risk.go` | 请求处理瞬间在内存中读取 `User-Agent`、`Sec-Ch-Ua`、`Accept`、`Accept-Language` 及受信任反向代理注入的风险提示头，折算为 `0..100` 整数分值以上调 PoW 算力难度 | **0 秒留存**（纯函数式流式计算，响应返回后随栈帧立即释放，零磁盘与日志写入） | **否** |
| **临时行为微信号评估** | `internal/adaptive/signals.go` | 单次挑战令牌或核验请求体中的 `dwell_ms`（`0..300000`）、`interacted`、`webdriver`、`hidden` 四个非识别字段 | **0 秒留存**（零分配纯函数计算，响应返回后立即销毁，零原始信号存盘与日志） | **否** |
| **控制面分钟级用量聚合** | `internal/controlplane/usage.go` | 仅按 `(sitekey, minute_utc)` 聚合纯整数计数器：`issued`、`verified`、`rejected`、`degraded`、`rate_limited`、`escalated`、`avg_solve_ms`（截断至 `0..60000`）、`agent_verified`、`solve_anomaly` | 内存聚合默认每 30 秒通过签名请求批量冲刷至控制面（上限 `10,000` 桶），不含任何单次请求明细 | **否**（无 IP / UA / 表单体） |
| **内容安全子网负反馈存储** | `internal/adaptive/feedback.go` | 严格剥离主机位与接口标识后的掩码子网前缀及风险权重（`1..50`） | 仅驻留内存（16 分片，全局硬上限 `8,192` 条前缀）；TTL 强制限制在 `1 分钟..24 小时`（默认 `30 分钟`，算力速率异常与自动化微信号触发均为 `10 分钟`），到期自动失效清理 | **否**（仅子网级前缀） |
| **一次性防重放账本** | `internal/store/` | 已核销挑战签名摘要或匿名令牌随机数的键名与过期时间戳 | 随挑战 `ttl_seconds`（默认 `300 秒`）自动过期并由后台压缩回收（支持内存、本地追加日志或 Redis `SET NX EX`） | **否** |

### 3.1 内容安全子网负反馈的匿名化截断细节（`internal/adaptive/feedback.go`）

当业务后端内容风控系统通过 HMAC 签名接口 `POST /internal/v1/risk/feedback` 回传滥用信号，或服务端检测到非浏览器级超高速求解异常（`difficulty >= 4 && 0 < solveMs < 8`）及无头自动化微信号时，`FeedbackStore` 执行严格的前缀边界校验与去标识化处理：

1. **拒绝超宽网段**：`NormalizeFeedbackPrefix` 强制要求输入网段满足 IPv4 `/24../32`（`minIPv4PrefixBits = 24`）及 IPv6 `/48../128`（`minIPv6PrefixBits = 48`）范围，拒绝 `/0` 等宽泛超网以防误伤正常网段。
2. **剥离终端主机标识**：在写入 `subnetKey` 前立即清除全部主机位与 IPv6 Zone 标识（`addr.WithZone("")`），仅保留子网级网络前缀（IPv4 掩码截断至 `/24`，IPv6 准入最小边界 `/48` 并在内部键结构中按掩码子网前缀归一存储），原始单机 IP 地址绝不写入内存字典。
3. **短期 TTL 自动消亡与容量硬顶**：每条子网权重记录的生存期强制约束在 `1 分钟` 至 `24 小时` 之间（`MinFeedbackTTL` / `MaxFeedbackTTL`），单分片达 `512` 条上限时优先驱逐已过期条目及最早序号条目，兼顾防内存溢出（0 堆内存分配查询）与最小留存原则。

### 3.2 IETF Privacy Pass 单次不可关联令牌细节（`internal/privacypass/privacypass.go`）

针对高频访问或已通过上游可信验证的客户端，WordYeah Captcha 实现了零外部依赖的 IETF RFC 9576（`PrivateToken` HTTP 认证方案）与 RFC 9578（公开可验证令牌 `0x0002`）标准组件：

- **固定 170 字节二进制结构（227 字符无填充 Base64URL）**：由 `token_type`（2B，`0x0002`）、`nonce`（32B）、`context_digest`（32B）、`expires_at`（8B）、`key_id`（32B，Ed25519 公钥 SHA-256 摘要）与 `signature`（64B，Ed25519 签名）组成，**不包含任何访客 IP、User-Agent、Cookie 或明文域名/租户字符串**。
- **同工作空间作用域隔离**：`context_digest` 通过域分离前缀计算 `SHA-256("wordyeah-pp-ctx-v1\x00" || workspace_id || "\x00" || key_id)`，并在核销阶段采用常量时间比对（`subtle.ConstantTimeCompare`）。同一令牌无法跨不同 `workspace_id` 混用，彻底阻断跨租户、跨站点的令牌重放与身份串联。
- **256-bit 独立随机 Nonce 不可跨次关联**：`MintBatch` 单次签发 `1..5` 枚令牌（TTL 限制于 `60 秒..3600 秒`，默认 `1800 秒`）时，每枚令牌均独立调用密码学安全随机数生成器（`crypto/rand.Read`）抽取 32 字节（256-bit）全新随机 `nonce`。即使同一批次签发的多枚令牌先后在同一工作空间内赎回，网络观察者与验证节点也无法通过令牌字节特征将多次赎回行为关联至同一会话。
- **七步先验后销防污染顺序**：`Verifier.Redeem` 严格先完成长度解码、类型校验、`key_id` 查找、过期判定、`context_digest` 常量时间核对及 `Ed25519` 验签，仅在密码学真实性全部通过后才向防重放存储写入 `pp:<hex(nonce)>` 单次消费记录，杜绝伪造令牌污染存储或耗尽正常用户随机数。

## 4. PIPL / 数据安全法 / GDPR（含 ePrivacy）合规对照矩阵

| 法规与核心条款 | 法定合规要求摘要 | WordYeah Captcha 技术保障措施与合规依据 |
| :--- | :--- | :--- |
| **中国《个人信息保护法》(PIPL)** 第 4 条、第 5 条、第 6 条 | 个人信息定义与匿名化豁免；处理个人信息应遵循合法、正当、必要原则，采取对个人权益影响最小的方式，限于实现处理目的的最小范围 | 接入验证全流程不收集姓名、手机号、邮箱、账号或业务表单正文；前端零 Cookie / 零指纹，临时微信号仅含 4 个非识别布尔与有界时长位且零存储；边缘限流仅使用重启即销毁的进程级随机盐计算单向散列，用量上报仅含分钟级纯整数汇总（`UsageBucket`），子网负反馈剥离全部主机位且短期自动过期，严格符合最小必要与去标识化/匿名化工程实践。 |
| **中国《个人信息保护法》(PIPL)** 第 13 条第（二）/（七）项 | 为订立、履行个人作为一方当事人的合同所必需，或法律、行政法规规定的其他情形（含保障网络与服务安全稳定运行）无需另行取得单独弹窗同意 | 人机算力验证仅在用户主动发起登录、注册、提交评论或接口调用时触发，系防范自动化撞库、垃圾灌水与算力滥用、保障宿主服务可用性所必需的安全控制措施，不用于商业营销画像或跨站广告追踪。 |
| **中国《个人信息保护法》(PIPL)** 第 38-40 条、第 51 条 | 跨境提供个人信息的合规条件；采取加密、去标识化等安全技术措施防止未经授权的访问与篡改 | 支持私有化本地部署与国内独立节点（`captcha.wenpai.net`），验证流量无需出境；挑战签名采用 `HMAC-SHA256` 多密钥轮换（`KeyRing`），控制面通信与负反馈接口强制校验 HMAC 签名，Privacy Pass 与 Agent Passport 采用 `Ed25519` / RFC 9421 签名防篡改。 |
| **中国《数据安全法》(DSL)** 第 21 条、第 27 条 | 建立健全全流程数据安全管理制度，实施分类分级保护；利用互联网开展数据处理活动应当在网络安全等级保护制度基础上履行数据安全保护义务 | 边缘公开路由（`/v1/public/*`）与后端核验路由（`/v1/siteverify`、`/internal/v1/*`、`/metrics`）在架构上严格分离，核验密钥（`secret`）仅留存于业务服务端内网调用链，全链路强制 HTTPS（非安全上下文自动拦截或显式降级告警）。 |
| **欧盟 GDPR (2016/679)** 第 5(1)(c) 条、第 25 条、第 32 条 | 数据最小化（Data Minimization）、默认与设计数据保护（Data Protection by Design and by Default）及处理安全性 | 默认不签发任何客户端持久化标识符，临时行为微信号零存储零日志，内存限流与子网风险权重均设严格时间窗（60 秒 / `1m..24h`）与容量上限，控制面统计在源头完成分钟级聚合脱敏，无需为验证码组件额外部署长周期个人数据清理任务。 |
| **欧盟 GDPR** 第 6(1)(f) 条及序言第 47、49 条 (Recitals 47 & 49) | 为确保网络与信息安全、防范恶意自动化攻击与欺诈而进行的严格必要处理，构成数据控制者的合法利益（Legitimate Interest） | WordYeah Captcha 仅执行毫秒至百毫秒级瞬态协议校验以抵御自动化脚本滥用，不建立自然人行为档案，不对数据主体产生自动化商业歧视决策（GDPR 第 22 条），满足第 6(1)(f) 条合法利益平衡测试。 |
| **欧盟《电子隐私指令》(2002/58/EC)** 第 5(3) 条及 EDPB《第 2/2023 号指南》 | 向用户终端设备写入或读取非严格必要的存储信息（如追踪 Cookie、`localStorage` 指纹）须事先获得知情同意（即 Cookie 弹窗） | **免 Cookie 同意弹窗合规依据**：组件不写入、不读取任何 `document.cookie`、`localStorage`、`sessionStorage` 或 `IndexedDB`，亦不采集设备指纹；内存与隐藏表单域中的一次性工作量证明响应仅用于完成用户当前主动请求的表单安全提交，属于第 5(3) 条明确豁免的「严格必要（Strictly Necessary）」范畴，接入站点无需因部署本组件新增或修改 Cookie 同意横幅。 |

## 5. 节点数据驻留边界与单法域锁定指南

WordYeah Captcha 提供三种部署与接入拓扑，企业可根据业务所在地及数据驻留（Data Residency）合规要求选择对应架构：

### 5.1 三类运行拓扑的数据边界对比

| 部署模式 | 服务接入端点 | 网络与数据驻留边界 | 适用合规场景 |
| :--- | :--- | :--- | :--- |
| **中国境内托管节点** | `https://captcha.wenpai.net/` | 算力下发、防重放核销与分钟级整数用量统计均在中国境内基础设施内完成处理 | 面向中国境内公众提供服务、遵循 PIPL /《数据安全法》境内驻留要求的业务系统 |
| **海外全球托管节点** | `https://captcha.wuyan.org/` | 算力下发、防重放核销与分钟级整数用量统计均在境外基础设施内独立运行，不回传中国境内业务表单数据 | 面向欧盟（GDPR）、北美、亚太等海外地区用户的国际化站点与跨境独立站 |
| **企业自托管 + 同源反向代理（最高隔离等级）** | 业务自有域名 `/_challenge/*` 反代至内网 `127.0.0.1:8080` | 浏览器仅与接入方自有域名通信；`wordyeah-captcha` 单体静态二进制与 Redis / 本地账本 100% 运行于客户自有 VPC 或机房，**零外部域名请求、零第三方网络出站** | 金融、政务、医疗、政企内网及严禁任何外部 SaaS 网络连接的涉密或强监管环境 |

### 5.2 主备容灾自动切换机制披露与单法域严格锁定配置

为确保架构透明度，特此向合规与安全团队说明前端组件内置的双节点高可用容灾逻辑（`web/wordyeah-challenge.js` 中的 `resolveFallback`）：

- **默认高可用容灾行为**：当接入方直接将 `data-endpoint` 指向官方托管地址 `https://captcha.wenpai.net/...`（或 `https://captcha.wuyan.org/...`）且未显式指定 `data-fallback-endpoint` 时，若主节点发生网络超时或 `HTTP 5xx` 故障，前端脚本默认会自动向对端官方托管节点发起一次故障转移重试，以保障业务表单不中断。
- **严格单法域锁定方案（禁止跨区域故障转移）**：若企业内部合规策略要求极端故障场景下亦严禁向另一法域节点发起任何网络握手，请采用以下任一配置完成物理级锁定：
  1. **同源反向代理锁定（推荐）**：将前端配置为相对路径 `data-endpoint="/v1/public/challenge/issue"`（或 `/_challenge/issue`），由企业自有 Nginx / OpenResty 网关在同法域内转发至对应上游节点。此时前端 `fb("/v1/public/challenge/issue", "")` 返回空字符串 `""`，绝不触发任何跨域名直连请求。
  2. **同区域备节点显式绑定**：若使用托管直连模式，显式将 `data-fallback-endpoint` 设置为同一法域内的备用接入地址（或同地址），覆盖默认跨节点回退推导。

## 6. 合规核验自检命令清单

企业安全与审计团队可在源码仓库根目录直接运行以下零依赖命令，独立复核上述零 Cookie、零指纹、零外链、密码学不可关联性与算力基准控制：

```bash
# 1. 验证前端组件零 document.cookie、零指纹、零 WebAssembly、零非预期外链及无障碍属性门禁
node web/verify-widget.mjs

# 2. 运行零指纹行为微信号、子网负反馈前缀掩码、用量纯整数聚合与 IETF Privacy Pass 单元测试
go test ./internal/adaptive/... ./internal/controlplane/... ./internal/privacypass/...

# 3. 运行一键可复现服务端吞吐量、延迟、内存占用与防重放核验基准
DURATION_SEC=5 bash bench/repro.sh
```
