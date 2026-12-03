// 过滤器表单的纯逻辑（无 DOM、无 Svelte runes），供 Filters.svelte 与单测共用。
//
// 这里的契约必须与后端保持一致：
// - `crates/rustmail-web/src/backend/types/audit_filter.rs` 的 `FilterDraft::validate`
//   是唯一权威（web handler 与 admin 实现共用同一套）；
// - `docs/architecture/web-api.md` §9 定义动作/字段/enum 名。
// 因此本文件的校验顺序、长度上限、控制字符规则都逐条对齐 Rust 侧，避免前端放行
// 后端必拒的输入（或反过来把合法规则拦掉）。
//
// 动作语义（`crates/rustmail-filters/src/{rule,engine,apply}.rs`）：
// - `move` 移动、`copy` 复制、`tag` 加 IMAP flag/keyword、`forward` 转发（保留本地）、
//   `redirect` 重定向（终止后续规则）；以上 5 个必须有 target；
// - `mark-read` 标记 `\Seen`、`discard` 丢弃、`keep` 显式保留；不接受 target。
//
// 字段语义：
// - `from`/`to`/`subject`/`header`/`attachment-name` 是文本匹配；
// - `body` 是流式正文扫描，受服务端 `[filters].max_body_scan_bytes` 限制；
// - `size` 是邮件字节数，只接受 `gt`/`lt`，值必须是非负整数。

/** 匹配字段（引擎 `rule::Field` 的全部变体，顺序即表单下拉顺序）。 */
export const FIELDS = [
  ['from', '发件人'],
  ['to', '收件人'],
  ['subject', '主题'],
  ['header', '邮件头'],
  ['size', '大小'],
  ['body', '正文'],
  ['attachment-name', '附件名']
];

/** 匹配方式（`web-api.md` §9 的 `op` 枚举）。 */
export const OPS = [
  ['contains', '包含'],
  ['equals', '等于'],
  ['starts_with', '前缀'],
  ['regex', '正则'],
  ['gt', '大于'],
  ['lt', '小于']
];

/** 动作（`web-api.md` §9 的 `action` 枚举；中文标签用于列表与下拉）。 */
export const ACTIONS = [
  ['move', '移动'],
  ['copy', '复制'],
  ['mark-read', '标记已读'],
  ['tag', '打标签'],
  ['discard', '丢弃'],
  ['forward', '转发'],
  ['redirect', '重定向'],
  ['keep', '保留']
];

/** 必须带 target 的动作（与后端 `FilterAction::requires_target` 一致）。 */
const TARGETED_ACTIONS = new Set(['move', 'copy', 'tag', 'forward', 'redirect']);
/** 数值比较操作符（只能用于 `size`）。 */
const NUMERIC_OPS = new Set(['gt', 'lt']);

/** 后端校验上限（`backend/types/mod.rs` 与 `audit_filter.rs`）。 */
export const LIMITS = {
  nameChars: 64,
  valueBytes: 512,
  targetBytes: 256,
  headerNameBytes: 64,
  priorityMax: 1000
};

/**
 * 正文扫描上限的展示文案。
 *
 * 前端拿不到运行期配置（`[filters].max_body_scan_bytes` 属于二进制层配置，
 * 没有暴露成 HTTP 接口），所以这里只说明**语义与来源**，不谎报一个动态数字。
 * 默认值见 `crates/rustmail-filters/src/config.rs`（1 MiB）。
 */
export const BODY_SCAN_HINT =
  '正文按流式扫描，单封最多扫描服务端 [filters].max_body_scan_bytes 配置的字节数（默认 1 MiB），超出部分不参与匹配。';

/** `attachment-name` 的补充说明。 */
export const ATTACHMENT_HINT =
  '只匹配 MIME 附件文件名（不含目录），多个附件任一命中即算命中；正文里的文件名不参与。';

/** 从 `[key, label]` 表里找标签；未知值原样返回（老数据不崩）。 */
export function labelOf(table, value) {
  const hit = table.find(([key]) => key === value);
  return hit ? hit[1] : String(value ?? '');
}

/** 字段中文标签；未知值返回原始值。 */
export function fieldLabel(value) {
  return labelOf(FIELDS, value);
}

/** 匹配方式中文标签；未知值返回原始值。 */
export function opLabel(value) {
  return labelOf(OPS, value);
}

/** 动作中文标签；未知值返回原始值。 */
export function actionLabel(value) {
  return labelOf(ACTIONS, value);
}

/** 动作徽标色调：危险动作、普通动作、无副作用动作。 */
export function actionTone(action) {
  if (action === 'discard' || action === 'redirect') return 'bad';
  if (action === 'keep' || action === 'mark-read') return 'mute';
  return 'info';
}

/** 动作是否需要 target。 */
export function actionNeedsTarget(action) {
  return TARGETED_ACTIONS.has(action);
}

/** 字段是否需要额外的 `header_name`。 */
export function fieldNeedsHeaderName(field) {
  return field === 'header';
}

/** 字段是否数值型（只有 `size`）。 */
export function isNumericField(field) {
  return field === 'size';
}

/** 该字段可用的匹配方式（size 只留 gt/lt，其余排除 gt/lt）。 */
export function opOptionsFor(field) {
  return isNumericField(field)
    ? OPS.filter(([key]) => NUMERIC_OPS.has(key))
    : OPS.filter(([key]) => !NUMERIC_OPS.has(key));
}

/** 当前值不在 `[key,label]` 表里时，给下拉补一个"未知"选项，避免显示空白。 */
export function optionsWithUnknown(table, value) {
  if (value === undefined || value === null || value === '') return table;
  return table.some(([key]) => key === value)
    ? table
    : [...table, [value, `${value}（未知）`]];
}

/** 列表页的匹配条件摘要（header 附带头名；未知字段原样显示）。 */
export function fieldSummary(filter) {
  if (filter.field === 'header') {
    return filter.header_name ? `邮件头 · ${filter.header_name}` : '邮件头';
  }
  return fieldLabel(filter.field);
}

/** 匹配值输入框的占位提示。 */
export function valuePlaceholder(field) {
  if (field === 'size') return '字节数，例如 1048576';
  if (field === 'body') return '正文关键词 / 正则';
  if (field === 'attachment-name') return '附件名关键词 / 正则';
  return '关键词 / 正则';
}

/** 目标输入框的占位提示（按动作区分，避免"邮箱文件夹"误导转发/重定向）。 */
export function targetPlaceholder(action) {
  switch (action) {
    case 'move':
      return '目标邮箱，例如 Junk';
    case 'copy':
      return '目标邮箱，例如 Archive';
    case 'tag':
      return '标签 / flag，例如 \\Flagged 或 $Junk';
    case 'forward':
      return '转发地址，例如 ops@example.org';
    case 'redirect':
      return '重定向地址，例如 new@example.org';
    default:
      return '';
  }
}

/** 目标输入框下方的说明（动作语义与 target 约束）。 */
export function targetHint(action) {
  switch (action) {
    case 'move':
      return '邮件移入目标邮箱，源邮箱不再保留（目标不存在时由投递管线创建）。';
    case 'copy':
      return '邮件复制到目标邮箱，源邮件保留。';
    case 'tag':
      return '给邮件加 IMAP flag / keyword（如 \\Flagged、$Junk），不移动邮件。';
    case 'forward':
      return '转发到目标地址，本地仍保留投递。';
    case 'redirect':
      return '重定向到目标地址，且终止后续规则（不在本地落盘）。';
    case 'discard':
      return '命中后丢弃邮件（不落本地邮箱）并终止后续规则。';
    case 'mark-read':
      return '只标记已读（\\Seen），不移动、不转发。';
    case 'keep':
      return '显式保留：记录命中，不做任何本地副作用。';
    default:
      return '';
  }
}

/** 新建规则的默认表单。 */
export function defaultFilterForm() {
  return {
    name: '',
    field: 'subject',
    header_name: '',
    case_sensitive: false,
    op: 'contains',
    value: '',
    action: 'move',
    target: 'Junk',
    priority: 100,
    enabled: true
  };
}

/** 把 API 的 `Filter` 映射成表单（未知 enum 值原样保留，交给下拉的"未知"选项展示）。 */
export function formFromFilter(filter) {
  return {
    name: filter.name ?? '',
    field: filter.field,
    header_name: filter.header_name || '',
    case_sensitive: !!filter.case_sensitive,
    op: filter.op,
    value: filter.value ?? '',
    action: filter.action,
    target: filter.target || '',
    priority: filter.priority,
    enabled: !!filter.enabled
  };
}

/** 字段切换联动：离开 header 清空头名；当前 op 不适用时回退到第一个可用 op。 */
export function applyFieldChange(form) {
  const next = { ...form };
  if (!fieldNeedsHeaderName(next.field)) next.header_name = '';
  const allowed = opOptionsFor(next.field).map(([key]) => key);
  if (!allowed.includes(next.op)) next.op = allowed[0];
  return next;
}

/** 动作切换联动：目标动作不使用 target 时清空它。 */
export function applyActionChange(form) {
  const next = { ...form };
  if (!actionNeedsTarget(next.action)) next.target = '';
  return next;
}

/** UTF-8 字节数（后端按字节而非字符计长度）。 */
export function utf8Bytes(value) {
  return new TextEncoder().encode(String(value ?? '')).length;
}

/** 是否含 ASCII 控制字符（后端拒绝 `<0x20` 与 `0x7f`）。 */
export function hasControlChars(value) {
  for (const ch of String(value ?? '')) {
    const code = ch.codePointAt(0);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

/** 非负整数（允许 Rust `u64::from_str` 接受的前导 `+`，且不得溢出 u64）。 */
export function isSizeNumber(value) {
  const text = String(value ?? '').trim();
  if (!/^\+?\d+$/.test(text)) return false;
  try {
    const parsed = BigInt(text);
    return parsed >= 0n && parsed <= 18446744073709551615n;
  } catch {
    return false;
  }
}

/** 头名：1..=64 字节可见 ASCII，且不能含 `:`（`header:<name>` 的分隔符）。 */
export function isHeaderName(value) {
  const text = String(value ?? '').trim();
  if (text.length === 0 || utf8Bytes(text) > LIMITS.headerNameBytes) return false;
  return /^[\x21-\x7e]+$/.test(text) && !text.includes(':');
}

const known = (table, value) => table.some(([key]) => key === value);

/**
 * 整体校验，返回中文错误信息；空串表示通过。
 *
 * 顺序对齐 `FilterDraft::validate`：name → value（长度/控制字符）→ size/op →
 * header → action/target → priority。未知 enum 值单独报错，避免把老数据静默改成别的规则。
 */
export function validateFilterForm(form) {
  const name = String(form.name ?? '').trim();
  if (!name) return '请填写规则名称';
  if ([...name].length > LIMITS.nameChars) {
    return `规则名称不能超过 ${LIMITS.nameChars} 个字符`;
  }

  if (!known(FIELDS, form.field)) {
    return `未知匹配字段：${form.field}（请重新选择）`;
  }
  if (!known(OPS, form.op)) {
    return `未知匹配方式：${form.op}（请重新选择）`;
  }

  const value = String(form.value ?? '');
  if (!value) return '请填写匹配值';
  if (utf8Bytes(value) > LIMITS.valueBytes) {
    return `匹配值不能超过 ${LIMITS.valueBytes} 字节`;
  }
  if (hasControlChars(value)) return '匹配值不能包含控制字符';

  if (isNumericField(form.field)) {
    if (!['gt', 'lt'].includes(form.op)) return 'size 字段只支持“大于/小于”';
    if (!isSizeNumber(value)) return 'size 的匹配值必须是非负整数（字节）';
  } else if (NUMERIC_OPS.has(form.op)) {
    return '“大于/小于”只用于 size 字段';
  }

  if (fieldNeedsHeaderName(form.field)) {
    const header = String(form.header_name ?? '').trim();
    if (!header) return '匹配字段为“邮件头”时必须填写头名（如 X-Spam）';
    if (!isHeaderName(header)) {
      return '头名必须是 1–64 字节可见 ASCII，且不能包含冒号';
    }
  }

  if (!known(ACTIONS, form.action)) {
    return `未知动作：${form.action}（请重新选择）`;
  }
  if (actionNeedsTarget(form.action)) {
    const target = String(form.target ?? '').trim();
    if (!target) return '当前动作需要指定目标（target）';
    if (utf8Bytes(target) > LIMITS.targetBytes) {
      return `目标不能超过 ${LIMITS.targetBytes} 字节`;
    }
    if (hasControlChars(target)) return '目标不能包含控制字符';
  }

  const rawPriority = form.priority;
  if (rawPriority === '' || rawPriority === null || rawPriority === undefined) {
    return `优先级必须是 0–${LIMITS.priorityMax} 的整数`;
  }
  const priority = Number(rawPriority);
  if (
    !Number.isInteger(priority) ||
    priority < 0 ||
    priority > LIMITS.priorityMax
  ) {
    return `优先级必须是 0–${LIMITS.priorityMax} 的整数`;
  }

  return '';
}

/**
 * 请求体（POST/PATCH 同一份）。
 *
 * - `header_name` 只在 `field=header` 时非空；
 * - `target` 只在需要 target 的动作上非空；
 * - `user` 由服务端按会话写入，这里**不能**出现（`NewFilter` deny_unknown_fields）。
 */
export function filterPayload(form, { includeEnabled = true } = {}) {
  const payload = {
    name: String(form.name ?? '').trim(),
    field: form.field,
    header_name: fieldNeedsHeaderName(form.field)
      ? String(form.header_name ?? '').trim()
      : null,
    case_sensitive: !!form.case_sensitive,
    op: form.op,
    value: String(form.value ?? ''),
    action: form.action,
    target: actionNeedsTarget(form.action)
      ? String(form.target ?? '').trim()
      : null,
    priority: Number(form.priority)
  };
  if (includeEnabled) payload.enabled = !!form.enabled;
  return payload;
}
