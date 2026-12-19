# WordYeah Captcha（无言验证）v0.9.4 无障碍合规自评报告（VPAT 2.4 / WCAG 2.2 AA）

## 1. 产品与评估元数据

| 项目 | 说明 |
| :--- | :--- |
| **产品名称与版本** | WordYeah Captcha（无言验证）v0.9.4 |
| **评估组件范围** | 浏览器端核心挑战组件（`web/wordyeah-challenge.js`、`web/wordyeah-challenge.min.js`，`12.1 KB` minified / `5.7 KB` gzip）、React/Vue 封装组件（`sdk/react/`、`sdk/vue/`）、Go 原生边缘验证页（`internal/edgeshield/interstitial.go`）及 OpenResty 边缘验证页（`integrations/openresty-edge-shield/wordyeah_edge_shield.lua`） |
| **报告模板标准** | ITI VPAT 2.4 Revised Edition（WCAG 2.2 Level A & Level AA） |
| **评估日期** | 2026-12-19 |
| **评估方法** | 源码与样式表逐行审查、WCAG 2.x 相对亮度（Relative Luminance）对比度数学核算、键盘纯焦点路径走查、Shadow DOM / Light DOM 辅助技术语义树核验，以及自动化门禁测试套件（`node web/verify-widget.mjs`）持续验证 |

## 2. 架构级无障碍说明：零视觉与听觉谜题门槛

传统人机验证方案通常依赖扭曲字符识别（OCR 验证码）、九宫格街景物体点选或含背景噪声的语音听写。这类图形与音频谜题对视障人士、色觉异常用户、听障用户、运动功能受限用户以及认知障碍用户构成显著访问阻力。

WordYeah Captcha 在协议层消除感官与认知测试门槛：

1. **零图形与听觉谜题**：前端不渲染任何图片识别网格、滑块拼图或音频验证码。验证过程完全由浏览器后台执行标准 SHA-256 工作量证明计算（支持 `altcha-sha256-v1`、`cap-sha256-v1` 与 `wordyeah-pow-v2` 多线程协议），或通过 IETF Privacy Pass（RFC 9576 / RFC 9578）单次匿名令牌免交互核验。
2. **单次激活或全自动完成**：在默认 `checkbox` 模式下，用户仅需通过鼠标点击、触摸点击或键盘 `Enter` / `Space` 触发一次复选按钮；在 `auto` 或 `invisible` 模式下，验证无需人工点击即可自动完成，直接满足 WCAG 2.2 新增条款 **3.3.8 无障碍认证（最低要求）**。
3. **主线程帧率与防眩晕保护**：算力求解优先在独立 `Blob` Web Worker（或最多 4 线程的 Worker 池）内异步运行；当页面 CSP 限制 `blob:` Worker 时，自动回退至每 2,000 次哈希主动让出事件循环（`setTimeout(0)`）的分片协程，避免阻塞读屏软件与键盘焦点响应。

## 3. 合规等级术语定义

本报告严格遵循 VPAT 2.4 规范采用以下四级判定术语，不虚标、不隐瞒任何边界条件：

- **支持（Supports）**：组件功能完全满足该项成功标准，未发现已知无障碍缺陷。
- **部分支持（Partially Supports）**：组件核心交互满足该项标准，但在特定默认配色或局部几何边界下存在已识别的细微偏差，文中均提供明确宿主侧配置修复参数。
- **不支持（Does Not Support）**：组件大部分功能无法满足该项标准（本组件无此项）。
- **不适用（Not Applicable）**：组件不包含该项标准所约束的内容形态（如音视频流、多页站点导航、拖拽轨迹等）。

## 4. WCAG 2.2 Level A 与 Level AA 核心条款核查表

| 条款编号与名称 | 等级 | 符合度 | 代码实现证据与工程边界说明 |
| :--- | :---: | :---: | :--- |
| **1.1.1 非文本内容** (Non-text Content) | A | **支持** | 左侧状态图标容器 `<i class="wyi" aria-hidden="true"></i>`（及装饰性圆点）显式声明 `aria-hidden="true"`，向读屏软件屏蔽纯 CSS 伪元素绘制的旋转环、对勾（`✓`）与感叹号（`!`）；紧邻的 `<span id="wyc-N-s" role="status" aria-live="polite">` 提供完整中英文等价状态文本（`点击验证` / `验证中` / `验证已通过` / `验证失败，点击重试` / `兼容验证`）。由 `web/verify-widget.mjs` 强制校验。 |
| **1.3.1 信息和关系** (Info and Relationships) | A | **支持** | 组件在支持 Shadow DOM 的浏览器中通过 `attachShadow({ mode: "open" })` 挂载独立样式与语义控件，同时将表单提交所需的 `<input type="hidden" name="wordyeah-token">` 挂载于宿主 Light DOM（`web/wordyeah-challenge.js` 第 395-400 行），确保原生 `<form>` 提交与 ARIA 关联属性（`aria-describedby`）在同一 DOM 作用域内严格自洽。 |
| **1.4.1 颜色的使用** (Use of Color) | A | **支持** | 五种运行状态（`idle`、`busy`、`ok`、`dg`、`err`）从不单靠颜色区分：每次状态切换同步更新可见状态文案、`aria-checked` / `aria-busy` / `aria-invalid` 语义属性，以及伪元素字符标记（通过态显示 `✓`，降级与错误态显示 `!`）。 |
| **1.4.3 对比度（最低要求 4.5:1）** (Contrast Minimum) | AA | **部分支持** | 主交互状态文本（`14px`，`font-weight: 400`）完全达标：浅色 `#1c1e26` / `#ffffff` 对比度为 **16.63:1**，深色 `#edf0f7` / `#141824`（`wordyeah-challenge.js`）为 **15.52:1**，`#f3f1ed` / `#1c1b19`（`wordyeah-challenge.min.js`）为 **15.49:1**。右侧次要品牌角标 `.wyb`（`12px`）在深色模式下为 **7.00:1** / **6.55:1**，但在浅色默认 `--wy-muted: #8b91a0` / `#ffffff` 下对比度为 **3.16:1**（低于 4.5:1）。宿主站点可通过设置 `--wy-muted: #596070`（提升至 **6.34:1**）或 `data-whitelabel="true"` / `data-brand=""` 满足全量 4.5:1 要求。 |
| **1.4.4 文本调整大小 & 1.4.10 重排** (Resize Text & Reflow) | AA | **支持** | 容器采用弹性布局（`width: 100%; box-sizing: border-box; display: flex; justify-content: space-between`）与 `font-family: inherit`，无固定像素高度裁剪；在 200% 文本缩放及 320 CSS px 窄视口下正常流式展示，不产生双向滚动条。 |
| **1.4.11 非文本对比度** (Non-text Contrast & High Contrast) | AA | **部分支持** | 内部复选框 `.wyi`（`18×18px`，`1.5px solid var(--m)`）浅色对比度为 **3.16:1**（≥ 3:1），悬停与聚焦态 `#3858e9` 为 **5.61:1**，深色模式为 **7.00:1** / **6.55:1**；各状态符号色均 ≥ 3.0:1（成功态 `#16a34a` 为 **3.30:1** / **5.37:1**，降级态 `#bb5500` 为 **4.76:1** / **3.72:1**，错误态 `#dd2222` 为 **4.85:1** / **3.65:1**）。同时内置 Windows 高对比度 `@media (forced-colors: active)` 规则（映射 `Canvas`、`CanvasText`、`ButtonText`、`Highlight`，由 `web/verify-widget.mjs` 校验）。外层 `.wyc` 卡片装饰边框默认 `#e5e5ea` / `#ffffff` 为 **1.25:1**；如需外框亦 ≥ 3:1，宿主可配置 `--wy-border: #767c8c`。 |
| **2.1.1 键盘操作 & 2.1.2 无键盘陷阱** (Keyboard & No Keyboard Trap) | A | **支持** | 交互触发器采用原生 `<button type="button" role="checkbox" tabindex="0">`，纳入页面自然 Tab 顺序，同时监听 `click` 与 `keydown` 事件（支持 `Enter` 与空格键 `' '`，并对空格键调用 `preventDefault()` 防止触发页面下滚，见 `web/wordyeah-challenge.js` 第 518-524 行）。组件内部无多层子焦点且绝不劫持 `Tab` / `Shift+Tab`。验证进行中（`busy`）与通过后（`ok`）设置 `disabled = true` 防止误触重提；调用 `wordyeahChallenge.reset(id)` 可随时恢复键盘可聚焦态。 |
| **2.3.3 交互动画控制** (Reduced Motion) | AAA（纳入 AA 基线） | **支持** | 验证计算态的旋转加载动画 `@keyframes wys` 受 `@media (prefers-reduced-motion: reduce) { [s=busy] .wyi { animation: none } }` 严格约束。当操作系统开启「减弱动态效果」时，旋转动画立即静止，由 `web/verify-widget.mjs` 门禁保障。 |
| **2.4.7 焦点可见 & 2.4.11 焦点不被遮挡** (Focus Visible & Not Obscured) | AA | **支持** | `.wyc button:focus-visible` 绘制 `outline: 2px solid var(--a); outline-offset: 2px; border-radius: 4px`，浅色焦点环 `#3858e9`（**5.61:1**）与深色焦点环 `#5b7cfa`（**4.81:1**）均具备高辨识度且留有 `11px 14px` 内边距缓冲；组件为纯流内块级元素，不生成悬浮遮罩或底部吸顶浮层，绝不遮挡宿主页面其他焦点元素。 |
| **2.5.3 名称包含标签 & 2.5.7 拖拽动作** (Label in Name & Dragging) | A / AA | **支持** | `<button>` 的无障碍可访问名称直接取自其内部可见状态文本节点，二者 100% 一致；组件无滑块拖拽轨迹要求，单点轻触即可完成（完全规避 2.5.7 拖拽障碍）。 |
| **2.5.8 目标尺寸（最低要求 ≥ 24×24 CSS px）** (Target Size Minimum) | AA | **部分支持** | `<button>` 采用 `all: unset; display: flex; align-items: center; gap: 10px`，实际可点击宽度约 **84px 至 123px**（≥ 24px），按钮自身行盒高度约为 **19px 至 21px**；外层 `.wyc` 卡片设有 `padding: 11px 14px` 与 `margin: 0 0 12px`（整卡高度约 **42px**），确保以 `<button>` 几何中心绘制的 24 CSS px 直径圆绝不与页面相邻交互控件相交，符合 WCAG 2.2 第 2.5.8 条「间距豁免（Spacing Exception）」规定。需注意点击事件绑定于内层 `<button>`，若指针精准落在按钮上下方 `11px` 内边距空白处不会触发验证。 |
| **3.3.1 错误识别 & 3.3.8 无障碍认证（最低）** (Error Identification & Accessible Auth) | A / AA | **支持** | 算力超时、网络异常或 `failClosed` 拦截非安全上下文时，组件同步设置 `s="err"`、`aria-invalid="true"`、红色边框 `#dd2222`、感叹号标记 `!`，并更新状态文案为 `验证失败，点击重试`（或 `需 HTTPS 环境（已降级）`），且保持按钮可聚焦以便一键重试。默认非 `failClosed` 模式下自动调用 `/v1/public/challenge/degrade` 进入 `兼容验证`（`preserve_content: true` 保留用户已填表单内容，兼顾 3.3.7 冗余输入保护），全程无需记忆、转写或图形辨识（满足 3.3.8）。 |
| **4.1.2 名称、角色、值 & 4.1.3 状态消息** (Name, Role, Value & Status Messages) | A / AA | **支持** | 触发按钮完整暴露 `role="checkbox"`、`aria-checked="false|true"`、`aria-busy="false|true"`、`aria-invalid="false|true"` 与 `aria-describedby="wyc-N-s"`；状态容器 `<span id="wyc-N-s" role="status" aria-live="polite"></span>` 在状态流转时以礼貌队列向读屏软件播报进度。注：因 `<span id="wyc-N-s">` 位于 `<button>` 内部同时被 `aria-describedby` 引用，部分屏幕阅读器初次聚焦时可能将状态短语朗读两次（分别作为名称与描述），不影响语义判断。 |

### 不适用条款汇总（Not Applicable）

以下 WCAG 2.2 A/AA 条款因组件不含对应媒体或页面级结构而不适用：

- **1.2.1 - 1.2.5 时基媒体（音频/视频/字幕/口述影像）**：组件无任何音频或视频内容。
- **1.4.2 音频控制 & 1.4.5 文字图像**：组件不播放声音，不使用位图文字。
- **2.2.1 计时可调**：客户端 PoW 默认超时（3.5s 拉取 / 5.0s 求解）属于后台网络与算力保护阈值，非面向用户阅读或输入的倒计时限制；且超时后支持原地一键重试或无损降级。
- **2.4.1 跳过区块 / 2.4.2 页面标题 / 2.4.5 多种途径 / 3.1.1 页面语言**：属于宿主网页文档级职责（组件通过 `document.documentElement.lang` 自动继承宿主中英文环境，亦支持 `data-lang="zh|en"` 显式指定）。

## 5. 无脚本环境（`<noscript>`）降级与集成规范

由于 SHA-256 工作量证明需要浏览器运行 JavaScript（优先调用原生 `crypto.subtle.digest`，在非 HTTPS 或裁剪版 WebView 中由 `wordyeah-challenge.min.js` 内置的纯 JS RFC 6234 `sha256` 引擎兜底），当终端用户完全禁用浏览器 JavaScript 时，前端挑战脚本不会执行。

### 5.1 边缘拦截页内置 `<noscript>` 提示

在 OpenResty 边缘防护模块（`integrations/openresty-edge-shield/wordyeah_edge_shield.lua` 第 1068 行）中，挑战页已内置语义化 `<noscript>` 提示：

```html
<noscript><p>JavaScript is required to complete verification.</p></noscript>
```

### 5.2 业务表单宿主集成建议

为保障禁用 JavaScript 的辅助技术用户或极简终端用户获得清晰反馈且不丢失已填写的长表单内容，建议接入方在挂载容器旁添加 `<noscript>` 说明，并在服务端结合人工审核队列（`pending_moderation`）处理空令牌请求：

```html
<div
  data-wordyeah-challenge
  data-sitekey="YOUR_SITEKEY"
  data-endpoint="/v1/public/challenge/issue"
  style="--wy-muted: #596070"
></div>
<script src="/v1/public/widget.js" defer></script>
<noscript>
  <p role="alert">
    当前浏览器已禁用 JavaScript，无法自动完成安全验证。提交后您的内容将转入人工审核队列，或请启用 JavaScript 后重试。
  </p>
</noscript>
```

## 6. 自动化无障碍门禁复现方式

仓库内置零外部依赖的前端质量与无障碍门禁脚本 `web/verify-widget.mjs`，每次构建均对源码版与压缩版同时执行静态词法门禁与沙箱 DOM/ARIA 运行时断言：

```bash
node web/verify-widget.mjs
```

该命令自动核验以下关键指标：

1. `role="checkbox"`、`aria-checked`、`aria-describedby`、`tabindex="0"`、`role="status"`、`aria-live="polite"`、`aria-busy`、`focus-visible` 全部就位；
2. `prefers-reduced-motion:reduce`、`prefers-color-scheme:dark`、`forced-colors:active`（含 `Canvas` / `CanvasText` / `Highlight` / `ButtonText`）规则完整注入全局样式或 ShadowRoot `<style>`；
3. Shadow DOM 隔离模式下隐藏表单域 `<input type="hidden">` 正确挂载于宿主 Light DOM，验证通过与 `reset()` 重置时 `aria-checked` 在 `"true"` 与 `"false"` 之间精确切换。
