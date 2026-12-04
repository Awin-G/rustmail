# rustmail 管理面板前端（`web/`）

Svelte 5（runes）+ Vite 8 的单页管理面板。构建产物由 `crates/rustmail-web/build.rs`
复制并在编译期 `include_dir!` 内嵌进 `rustmail` 二进制：**运行时不需要 Node、不需要
静态文件目录、不访问任何外部 CDN**。

API 契约见 `docs/architecture/web-api.md`（前后端与二进制层的共同依据）。

## 构建与开发

```bash
cd web
npm ci                # 首次（或 npm install）
npm run build         # 产出 dist/，随后的 cargo build 会自动重新嵌入
npm test              # 表单纯逻辑单测（node --test，无第三方依赖）
npm run size          # 统计 dist 体积（原始 + gzip -9），预算校验 <300 KiB
npm run dev           # 开发服务器 http://127.0.0.1:5173，/api 反代到 127.0.0.1:8443
```

不装 Node 也能只看 UI 结构：仓内 `cargo run -p rustmail-web --example demo`
用内存后端 + 内嵌前端起完整面板（`admin` / `admin12345`，仅演示）。

浏览器冒烟（无第三方依赖，Chrome CDP）：登录表单、主题切换、导航、创建/删除用户、
暗/亮双主题 + 420px 移动端布局均已在 headless Chrome 中实测通过；除
`style-src-attr` 外无 CSP 违规。

前端构建不是 `cargo build` 的硬依赖：`web/dist` 缺失时 `build.rs` 内嵌一个
无脚本占位页，Rust 侧依旧可以编译和跑测试（CI 可只跑 Rust）。

## 体积预算与实际数据

预算：`dist/` 全部文件 **gzip -9 合计 < 300 KiB**（导出给二进制的增量）。
实测（2026-12-03，双角色 + BYOD「我的域名 / 域名审批」后重新构建，`npm run size`）：

| 文件 | 原始 | gzip -9 |
|---|---:|---:|
| `assets/index-*.js` | 168.7 KiB | 55.3 KiB |
| `assets/index-*.css` | 18.4 KiB | 4.5 KiB |
| `index.html` | 0.6 KiB | 0.4 KiB |
| `favicon.svg` | 0.5 KiB | 0.3 KiB |
| **合计** | **188.3 KiB** | **60.5 KiB** |

余量 239.5 KiB。体积纪律：

- 不引图表库（图表是手写 SVG：`TrendChart.svelte` / `Donut.svelte`）；
- 不引 UI 组件库、路由库、状态库（路由是 60 行 hash 路由）；
- 不引图标字体（`Icon.svelte` 内联 path）；
- 不打 sourcemap；构建后 `assetsInlineLimit` 4 KiB（小图标内联为 data URI，CSP 允许 `img-src data:`）。

## 页面与交互

| 路由 | 页面 | 要点 |
|---|---|---|
| `#/login` | 登录 | 用户名/密码、错误提示、双主题切换；登录后按 `is_admin` 分流（管理员 `#/`，普通账号 `#/me`） |
| `#/me` | 我的邮箱 | 普通账号主界面：展示名编辑（`PATCH /api/me`）、改密（校验当前密码，成功后其它设备会话失效）、配额进度条、客户端配置（域名选择器 + IMAP/SMTP/SMTP-SSL 三行 `host:port` + 传输安全，逐行复制与 Thunderbird 整块复制；支持 `kind="byod"` 自有域并生成 `user@domain`）、DNS 指引（逐条复制，`null` 值标“暂不可用”并禁用复制）、登录名增删（主名不可删、剩余名额、错误码中文提示）；**我的域名（BYOD）**：添加自有域→5 条 DNS 记录（MX/SPF/DKIM/DMARC/验证 TXT，逐条复制）、`验证`（`verify_failed` 展示记录名与期望值）、状态徽章（待验证/等待管理员审批/已生效/已驳回+原因）、未生效显著提示、删除未生效记录（二次确认）、上限禁用添加；`/api/me/domains` 返回 501 时整块隐藏 |
| `#/` | 概览 | 4 个 KPI（内存/连接/队列/成功率）、内存+队列趋势、连接构成环图、成功率趋势、队列与审计预览；30 秒自动刷新 |
| `#/users` | 用户 | 搜索/状态筛选、创建、编辑配额与展示名、改密、删除（禁止操作当前账号） |
| `#/domains` | 域名 | 内置域卡片（只读、DKIM 状态）；自有域名审批见 `#/domain-approvals` |
| `#/domain-approvals` | 域名审批（仅管理员） | `/api/admin/domains` 待审批列表（域名/申请人/TXT 记录名与值/提交时间）；批准立即生效；驳回必须填原因（1–512 字节，展示给用户）；操作后行消失并 toast，空态“暂无待审批域名” |
| `#/aliases` | 别名 | 地址→目标映射 CRUD |
| `#/queue` | 队列 | 状态筛选、搜索、人工重投、删除（带二次确认） |
| `#/audit` | 审计 | 操作者/动作/结果筛选、分页 |
| `#/filters` | 过滤器 / 我的过滤器 | 普通账号只看到自己的规则（`/api/filters`）；管理员额外有「全局规则」标签页（`/api/admin/filters/global` CRUD，行标注“全局 · 对所有账号生效”、不显示归属账号）。规则 CRUD、启用开关、优先级；全部 8 个动作（`move/copy/mark-read/tag/discard/forward/redirect/keep`）与全部匹配字段（`from/to/subject/header/size/body/attachment-name`）；动作/字段联动 target 与头名、`size` 只接受 gt/lt 整数、`body` 提示 `max_body_scan_bytes` 扫描上限；未知 enum 值原样展示。另有「导入垃圾邮件规则模板」：预览 8 条中英混合模板（`move` 到 `Junk`，优先级 10–45）后批量创建，重复导入按规则名跳过并提示 |

角色可见性（`web/src/lib/roles.js`）：管理员侧栏 = 概览/用户/域名/域名审批/别名/队列/审计/过滤器/我的邮箱；
普通账号 = 我的邮箱/我的过滤器，访问管理页路径自动重定向回 `#/me`（后端仍会 403，前端隐藏只是体验）。

## 设计约定

- **双主题**：`data-theme="dark|light"` + CSS 变量；默认跟随
  `prefers-color-scheme`，手动切换后写 `localStorage["rustmail.theme"]`。
- **信息密度**：13.5px 基准字号、紧凑表格（9px 单元格内距）、等宽字体展示 ID/IP/队列号，
  状态用色点徽标；参考 Mailcow 密度，视觉更克制（无渐变滥用、无阴影堆叠）。
- **响应式**：≥1100px KPI 四列；≤1100px 两列；≤860px 侧栏折叠为顶部横向导航；
  ≤640px 「我的邮箱」全部卡片单列、端点行换行、无横向溢出；≤560px 单列，搜索框收窄。
- **可访问性**：焦点环、`aria-label`、`aria-live` toast、模态 `role="dialog"`、
  颜色对比度（暗色文字 ≥ 4.5:1 主体）。
- **CSP 兼容**：无内联 `<script>`、无 `eval`、无远程字体；仅内联**样式属性**
  需要 `style-src-attr 'unsafe-inline'`（Svelte 把模板里的 `style="…"` 编译进
  HTML 模板，浏览器按属性解析）。headless Chrome 实测无其他 CSP 违规。

## 目录

```
web/
├── index.html            # 唯一 HTML 入口（无内联脚本）
├── vite.config.js        # base=/，/api 开发代理
├── public/favicon.svg
├── scripts/size.mjs      # 体积统计与预算校验
├── tests/                # 前端纯逻辑单测（node --test）
└── src/
    ├── main.js / App.svelte
    ├── app.css           # 设计系统（变量、布局、组件、响应式）
    ├── lib/              # api.js、filterForm.js、spam-template.js、account.js、byod.js、roles.js、
    │                     # sessionPayload.js、clipboard.js、auth/router/theme/toast(.svelte.js)、format.js
    ├── components/       # Shell、Modal、Pagination、TrendChart、Donut、StatCard、Icon、ToastHost
    └── pages/            # Login、Mailbox、Dashboard、Users、Domains、DomainApprovals、Aliases、
                          # Queue、Audit、Filters、NotFound
```

## 前端单测

过滤器表单的动作/字段矩阵与校验规则抽在 `src/lib/filterForm.js`（纯函数，无 DOM/runes），
用 Node 内置测试器覆盖，不引 vitest/jest：

```bash
cd web && npm test    # node --test tests/
```

覆盖内容：8 个动作的 target 契约、7 个引擎字段的 op 兼容性、`size` 整数限制、
`header` 头名规则、长度/控制字符/优先级上限、字段与动作切换联动、请求体归一化
（`header_name`/`target` 自动置 null）、未知 enum 值展示兜底。对应的后端 HTTP 矩阵在
`crates/rustmail-web/tests/filter_matrix.rs`。

`tests/account.test.js` 覆盖配额百分比、登录名剩余名额与错误码文案、改密策略（与后端
`validate_password` 对齐）、客户端配置文本；`tests/session.test.js` 覆盖 `POST /api/login`
嵌套形状与 `GET /api/me` 扁平形状的归一化、角色可见路径与落地页；`tests/spam-template.test.js`
逐条校验 8 条模板都能通过表单校验（名称唯一、优先级 10–50、动作 move 到 Junk、请求体无 `user`）；
`tests/byod.test.js` 覆盖 BYOD 4 个状态徽章/色调、`pending_verify` 才能验证与 `active` 不可删除、
域名输入校验（scheme/路径/@/空格/非法标签/单级域）、上限判断、错误码中文提示与未生效/已生效文案。

## 安全注意

- 会话 token 在 HttpOnly Cookie 中，前端只持有 CSRF token（内存，不落盘）；
- 所有请求同源、`credentials: same-origin`；非 GET 带 `X-CSRF-Token`；
- 用户输入只做展示（Svelte 默认转义），不拼 HTML；不实现任何 `innerHTML` 注入点；
- 复制只写剪贴板（`navigator.clipboard` 优先、`document.execCommand` 兜底），不读取剪贴板，
  不把密码/凭据写入 localStorage；
- 错误提示展示 `request_id`，便于与 `audit.log`/结构化日志对账。
