// 自带域名（BYOD）的纯展示/校验逻辑（无 DOM、无 Svelte runes），供页面与单测共用。
//
// 契约来源（`crates/rustmail-web/src/api/me_domains.rs` 与 `byod.md` §3/§4）：
// - `GET /api/me/domains` → `{items, max_domains_per_user, verify_txt_prefix}`；
// - 状态 wire 值：`pending_verify` / `pending_approval` / `active` / `rejected`；
// - 只有 `pending_verify` 可点“验证”；`active` 不可由用户删除；
// - `active` 之前该域不收信、不允许发信；客户端仍连接 `mail.<hostname>`；
// - 错误码：`validation_error` / `verify_failed` / `conflict` / `domain_limit` /
//   `invalid_domain_state` / `not_found` / `not_implemented`。

/** 状态 → 展示文案与色调（徽章 class 复用 `.badge` 的 ok/warn/bad/mute）。 */
export const BYOD_STATUS_META = {
  pending_verify: { label: '待验证', tone: 'mute' },
  pending_approval: { label: '等待管理员审批', tone: 'warn' },
  active: { label: '已生效', tone: 'ok' },
  rejected: { label: '已驳回', tone: 'bad' }
};

/** 未生效域名的显著提示（任务要求的固定文案）。 */
export const INACTIVE_NOTICE = '该域名尚未生效：现在还不能用它收信或发信';

/** 生效后提示：客户端仍连接 mail 主机名，自有域只作为邮箱地址。 */
export function activeNotice(mailHost) {
  return `客户端仍连接 ${mailHost || 'mail.<hostname>'}，你的域名只作为邮箱地址`;
}

export function byodStatusLabel(status) {
  return BYOD_STATUS_META[status]?.label || String(status ?? '未知状态');
}

export function byodStatusTone(status) {
  return BYOD_STATUS_META[status]?.tone || 'mute';
}

export function isActive(domain) {
  return domain?.status === 'active';
}

/** 只有 `pending_verify` 能发起 TXT 验证（其余状态后端返回 409 invalid_domain_state）。 */
export function canVerify(domain) {
  return domain?.status === 'pending_verify';
}

/** `active` 是终态，用户不能删；其余未生效状态可删并重新提交。 */
export function canDelete(domain) {
  return !!domain && domain.status !== 'active';
}

/** 是否已达每账号域名上限（含未生效记录）。 */
export function domainLimitReached(items, max) {
  const limit = Number(max);
  if (!Number.isFinite(limit) || limit <= 0) return false;
  return (Array.isArray(items) ? items.length : 0) >= limit;
}

/** 域名输入归一化：去首尾空白、转小写、去末尾点（与后端一致）。 */
export function normalizeDomainInput(raw) {
  return String(raw ?? '')
    .trim()
    .toLowerCase()
    .replace(/\.+$/, '');
}

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * 前端域名格式校验：返回中文错误信息，空串表示通过。
 *
 * 只做“小写、无 scheme/路径、至少两级、标签合法”这些能立刻提示的检查；
 * “是否属于内置域/子域”“是否已被占用”“是否超上限”由后端判定（会返回对应错误码）。
 */
export function validateDomainInput(raw) {
  const value = normalizeDomainInput(raw);
  if (!value) return '请填写域名，例如 example.org';
  if (value.length > 253) return '域名不能超过 253 个字符';
  if (value.includes('://')) return '只填域名本身，不要带 https:// 等协议前缀';
  if (value.includes('/')) return '只填域名本身，不要带路径';
  if (value.includes('@')) return '只填域名本身，不要带 @ 账号前缀';
  if (/[\s\\]/.test(value)) return '域名不能包含空格或反斜杠';
  const labels = value.split('.');
  if (labels.length < 2) return '域名至少包含两级，例如 example.org';
  if (labels.some((label) => !LABEL_RE.test(label))) {
    return '域名标签只能包含小写字母、数字与连字符，且不能以连字符开头/结尾';
  }
  return '';
}

/** BYOD 错误码 → 中文提示（优先展示后端 message：verify_failed 带记录名与期望值）。 */
export function byodErrorText(error) {
  switch (error?.code) {
    case 'verify_failed':
      return error?.message || 'TXT 校验失败，请检查记录名与值后重试';
    case 'conflict':
      return error?.message || '该域名已被占用，请换一个域名';
    case 'domain_limit':
      return error?.message || '自有域名数量已达上限（含未生效记录）';
    case 'invalid_domain_state':
      return (
        error?.message || '当前状态不允许该操作（可能已在其它页面变更），请刷新后重试'
      );
    case 'validation_error':
      return error?.message || '域名格式不合法';
    case 'not_found':
      return '域名不存在或已被删除';
    case 'not_implemented':
      return '当前部署未启用自带域名功能（[byod] enabled = false）';
    default:
      return error?.message || '操作失败';
  }
}
