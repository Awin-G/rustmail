# 全局过滤器规则（管理员作用域）

> 状态：后端与 Web API 已实现（`rustmail-filters` / `rustmail-admin` / 投递管线 /
> `GET/POST /api/admin/filters/global`、`PATCH/DELETE /api/admin/filters/global/{id}`，见 `web-api.md` §3.9）；
> 管理面板 UI 由前端阶段按 §6 契约接线。相关契约：`web-api.md` §9、`notifications.md` §3.1。

## 1. 语义

| 维度 | 用户规则（`scope='user'`） | 全局规则（`scope='global'`） |
|---|---|---|
| 谁能建/改/删 | 规则归属账号本人（会话身份） | 管理员（管理侧后端接口） |
| 生效范围 | 只对 `filters."user"` 等于收件账号的邮件 | **所有账号**的邮件 |
| 用户可见性 | 自己的规则列表可见 | **完全不可见**（列表/读/改/删都返回 403） |
| 用户能否禁用 | 能 | **不能**（用户侧无任何入口） |
| 执行顺序 | 全局规则之后 | 全部全局规则**先执行**（组内按 `priority` 升序） |

短路语义不变：

- `discard` / `redirect` 终止后续规则 —— **全局规则短路后，用户规则不再执行**；
- `forward` 不短路 —— 全局 `forward` 命中后，用户规则继续执行，本地投递也保留；
- 同一封邮件可同时命中多条全局规则与用户规则，`matched_rules` 按执行顺序记录。

执行顺序的实现是**两级分组**：先按 `RuleScope`（`Global` < `User`）分组，再在组内按
`priority`（0..=1000，小的先）与规则 ID 稳定排序。因此即使某条用户规则的
`priority` 比全局规则小，全局规则仍先执行（"全局先"是作用域语义，不是优先级语义）。

## 2. 数据模型与 schema 演进

`admin.db.filters` 增加一列：

```sql
scope TEXT NOT NULL DEFAULT 'user' CHECK (scope IN ('user', 'global'))
```

- 全局行的 `"user"` 写空串占位（该列 `NOT NULL`，不能写 `NULL`；投递期按 `scope`
  而不是 `user` 判断归属）；
- **不提升 `PRAGMA user_version`**（保持 v2）。`scope` 是纯增量列：旧二进制的
  `CREATE TABLE IF NOT EXISTS` 不会改动已有表，写入不带该列时走默认 `'user'`，
  读取用 `WHERE "user" = ?` 会忽略 `user=''` 的全局行，因此新旧二进制可混跑同一份库；
- 建表补齐幂等：`PRAGMA table_info(filters)` 检查列是否存在，缺失才 `ALTER TABLE`，
  `duplicate column name` 按成功处理（覆盖并发打开/重复补齐）；`scope` 索引在列补齐后
  才创建。旧数据全部为 `scope='user'`，字段不重写；
- v1（无 `user`/头名/大小写列）→ v2 的建表补齐保持原样，随后同样补 `scope`。

## 3. 投递期加载

`AdminRuleSource::load_rules(user)` 一次查询返回"全局规则 + 该账号的用户规则"：

```sql
SELECT id, name, enabled, priority, field, header_name, op, value, action, target,
       case_sensitive, scope
FROM filters
WHERE scope = 'global' OR (scope = 'user' AND "user" = ?1)
ORDER BY CASE scope WHEN 'global' THEN 0 ELSE 1 END, priority ASC, name ASC
```

映射规则：

| 列 | `Rule` 字段 | 说明 |
|---|---|---|
| `scope='global'` | `scope=Global`、`user=""` | 引擎对任意 `ctx.user` 都匹配 |
| `scope='user'` | `scope=User`、`user=收件账号` | 只匹配 `ctx.user == user` |
| 未知 `scope` 值 | 按 `User` 处理 | 脏数据/未来扩展不得误升为全局规则 |

`Rule::validate` 对全局规则跳过 `user` 校验；坏规则仍然只进 `skipped`，不影响投递。

## 4. 缓存失效（代际计数）

`RuleCache` 按用户缓存**编译后引擎**（引擎 = 全局规则 + 该用户规则），因此全局规则
变更时不能只失效一个用户。

- 用户规则 CRUD：`RuleCache::invalidate(user)`，只删该用户条目；
- 全局规则 CRUD：`RuleCache::invalidate_all()`：
  1. `generation`（`AtomicU64`）加一；
  2. 清空所有用户条目；
  3. 每条缓存记录加载时的代际，`engine_for` 只在代际相等时命中；加载期间发生过
     失效的条目不会写回缓存（下一次调用必定重新加载）。

投递管线（`rustmail-smtp/src/delivery/filters.rs`）无需改代码：它拿到的
`cached(user)` / `engine_for(user)` 已经包含全局规则；全局变更后 `cached` 立即未命中，
下一封邮件在 `spawn_blocking` 里重新加载，**无需重启**。

锁顺序：`RuleCache` 的内部 `RwLock` 只在缓存读写时短暂持有，`RuleSource::load_rules`
（SQLite）在锁外执行；管理侧先释放 `AdminDb` 锁再失效缓存。不存在
"DB 锁 ↔ 缓存锁" 反向获取，因此规则变更与投递并发不会死锁（有并发测试守着）。

## 5. 后端接口（`rustmail-admin::FilterStore`）

全局规则接口是 `FilterStore` 的**固有 async 方法**，不在 `rustmail_web::backend::FilterAdmin`
trait 内（该 trait 只表达"当前登录账号自己的规则空间"，用户角色永远看不到全局规则）：

```rust
impl FilterStore {
    pub async fn list_global_filters(&self, paging: Paging)
        -> Result<Page<Filter>, BackendError>;

    pub async fn create_global_filter(&self, req: NewFilter)
        -> Result<Filter, BackendError>;

    pub async fn update_global_filter(&self, id: &str, patch: FilterPatch)
        -> Result<Filter, BackendError>;   // 合入语义，与用户 PATCH 一致

    pub async fn delete_global_filter(&self, id: &str)
        -> Result<(), BackendError>;
}
```

约定：

- **鉴权由调用方负责**（web 层必须先确认操作者是管理员）；本层只保证数据合法、
  作用域隔离与缓存失效；
- 全局规则的 `Filter::user` 返回空串 `""`（无归属占位）；
- 校验复用 `FilterDraft`：名称/值/字段/动作/target 规则与用户规则完全相同，
  `priority` 仍是 0..=1000；
- 用户接口（`FilterAdmin::{list,get,create,update,delete}_filter`）永远不返回、
  也不允许操作全局规则：
  - `list_filters` 额外过滤 `scope='user'`；
  - 用户用全局规则 ID 调 `get/update/delete_filter` → `403 Forbidden`；
- 管理接口传用户规则 ID → `404 NotFound`（不泄露用户规则是否存在）。

## 6. 面板接线契约（下一阶段 web 组）

建议的 REST（需管理员会话 + CSRF，沿用 `web-api.md` §3/§9 的错误格式）：

| 方法/路径 | 请求 | 响应 | 说明 |
|---|---|---|---|
| `GET /api/admin/filters/global?page&per_page` | — | `Page<Filter>` | 按 `priority, name` 升序 |
| `POST /api/admin/filters/global` | `NewFilter` | `201 Filter` | 非法 → `400 validation_error` |
| `PATCH /api/admin/filters/global/{id}` | `FilterPatch` | `200 Filter` | 合入语义；`{}` → 400 |
| `DELETE /api/admin/filters/global/{id}` | — | `204` | 不存在 → 404 |

前端要点：

1. 「过滤器」页新增"全局规则"分区/标签页，**只对管理员角色可见**；普通用户页面完全不
   出现全局规则（`GET /api/filters` 也不会返回它们）；
2. 全局规则行没有归属账号，`Filter.user` 为空串，展示为"全局"；用户不能"禁用/删除"，
   不要复用用户规则行的开关；
3. 编辑表单字段与用户规则一致（field/header_name/op/value/action/target/priority/
   case_sensitive/enabled），校验错误按现有 `validation_error` 展示；
4. 修改后**无需刷新投递服务**：后端写库即整体失效缓存；若需要，可在保存成功后重新
   `GET` 列表；
5. 用户规则面板保持现状（`/api/filters` 语义不变）。

## 7. 测试覆盖

- 引擎：全局先序（含同 priority / 更差 priority）、全局对任意账号生效、`discard`
  短路用户规则、`redirect` 短路、`forward` 不短路、用户规则隔离回归
  （`crates/rustmail-filters/tests/global_scope.rs`）；
- 缓存：全局变更后所有用户缓存失效、加载期间代际变化不写回旧条目、用户级失效不影响
  他人（`crates/rustmail-filters/tests/cache_pipeline.rs`）；
- 管理库：v2 无 `scope` 列幂等补列、`user_version` 保持 2、既有行全部 `user`、
  重复打开不丢数据（`crates/rustmail-admin/src/db.rs` 单测）；
- 管理 API：全局 CRUD/隔离/校验/缓存失效/同 priority 全局先/并发无死锁
  （`crates/rustmail-admin/tests/filters_global.rs`；用户规则回归在 `tests/filters.rs`）；
- 协议级：SMTP 投递一封 → 任意用户目标文件夹有邮件、全局 `discard` 短路用户规则、
  全局 `forward` 不短路、无用户规则的账号也执行全局规则
  （`crates/rustmail-smtp/tests/filter_global_delivery.rs`）。

## 8. 已知边界

- 全局规则与用户规则**共享** `[filters].max_rules` 等单用户预算（全局规则会占用每个
  账号的规则数/正则预算）；管理侧应避免把全局规则堆到上限；
- `filters.hits` 统计目前只由管理库维护，全局规则的 `hits` 暂无独立累加；
- 早于该列的版本看不到全局规则（按其 `WHERE "user" = ?` 语义忽略），回退到这样的版本时全局规则
  会**静默不生效**但数据保留；
- 通知邮件（`notifications.md`）绕过**所有**过滤器（含全局规则）。
