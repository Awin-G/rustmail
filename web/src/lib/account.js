// 「我的邮箱」页面的纯展示/校验逻辑（无 DOM、无 Svelte runes），供页面与单测共用。
//
// 契约见 `docs/architecture/web-api.md` §3.2、§3.4–§3.8：
// - 配额：`quota_used_bytes` / `quota_mib`（MiB，换算成字节算百分比）；
// - 客户端配置：`{username, login_names, domains[], imap, smtp, smtp_ssl}`，
//   endpoint 为 `{host, port, security: 'ssl'|'starttls'}`；
// - 登录名错误码：`conflict` / `login_name_limit` / `primary_not_removable`；
// - 改密错误码：`invalid_credentials`（当前密码错）/ `validation_error`（新密码不合策略）。

/** 传输安全方式的中文标签；未知值原样返回。 */
export function securityLabel(security) {
  if (security === 'ssl') return 'SSL/TLS';
  if (security === 'starttls') return 'STARTTLS';
  return String(security ?? '—');
}

/** `host:port`（复制给客户端的值）。 */
export function endpointLabel(endpoint) {
  if (!endpoint || !endpoint.host) return '';
  return `${endpoint.host}:${endpoint.port}`;
}

/** 配额百分比（保留 1 位小数，clamp 到 0–100）；总量为 0 时返回 0。 */
export function quotaPercent(usedBytes, quotaMib) {
  const used = Number(usedBytes);
  const total = Number(quotaMib) * 1024 * 1024;
  if (!Number.isFinite(used) || !Number.isFinite(total) || total <= 0) return 0;
  const ratio = (used / total) * 100;
  if (!Number.isFinite(ratio) || ratio <= 0) return 0;
  return Math.min(100, Math.round(ratio * 10) / 10);
}

/** 剩余可添加的登录名名额（总数上限含主名，最少 0）。 */
export function remainingLoginNames({ login_names, max_login_names } = {}) {
  const used = Array.isArray(login_names) ? login_names.length : 0;
  const max = Number(max_login_names);
  if (!Number.isFinite(max)) return 0;
  return Math.max(0, max - Math.max(used, 1));
}

/** 登录名增删错误的中文提示（后端 code 优先，避免把英文/技术细节直接抛给用户）。 */
export function loginNameErrorText(error) {
  switch (error?.code) {
    case 'conflict':
      // 后端 message 形如“登录名已被占用：alice”，保留具体名字。
      return error?.message || '该登录名已被占用，请换一个';
    case 'login_name_limit':
      // 后端 message 带上限数字，例如“登录名数量已达上限（2 个，含主名）”。
      return error?.message || '登录名数量已达上限（含主名）';
    case 'primary_not_removable':
      return error?.message || '主登录名不可删除';
    case 'validation_error':
      return (
        error?.message ||
        '登录名格式不合法：1–64 字节，仅小写字母/数字/._+-，以字母或数字开头，不能含 ..'
      );
    case 'not_implemented':
      return '当前部署未启用附加登录名功能';
    default:
      return error?.message || '操作失败';
  }
}

/** 改密提示：新密码策略与错误码（§3.5）。 */
export const PASSWORD_HINT =
  '8–256 字节，不能包含控制字符，首尾不能有空白；提交前需验证当前密码。';

/** 客户端侧的新密码校验；返回中文错误信息，空串表示通过。 */
export function validateNewPassword(next, confirm) {
  const value = String(next ?? '');
  if (!value) return '请填写新密码';
  const bytes = new TextEncoder().encode(value).length;
  if (bytes < 8) return '新密码至少 8 字节';
  if (bytes > 256) return '新密码不能超过 256 字节';
  // 与后端 `validate_password` 对齐：拒绝控制字符（<0x20、0x7F）与首尾空白。
  // 注意 §3.5 写的是“可见 ASCII”，实现允许非 ASCII 可打印字符；这里按实现放宽，
  // 避免前端拦掉后端接受的密码。
  if (/[\x00-\x1f\x7f]/.test(value)) return '新密码不能包含控制字符';
  if (value.trim() !== value) return '新密码首尾不能有空白字符';
  if (confirm !== undefined && value !== String(confirm ?? '')) return '两次输入的新密码不一致';
  return '';
}

/** 改密失败的中文提示。 */
export function passwordErrorText(error) {
  if (error?.code === 'invalid_credentials') return '当前密码不正确';
  if (error?.code === 'validation_error') return error?.message || '新密码不符合要求';
  return error?.message || '修改密码失败';
}

/** 展示名保存失败的中文提示。 */
export function displayNameErrorText(error) {
  if (error?.code === 'validation_error') {
    return '展示名不能为空，且不能超过 128 个字符';
  }
  return error?.message || '保存展示名失败';
}

/** 登录地址：`username@domain`（domain 缺省时只显示主名）。 */
export function domainAddress(username, domain) {
  if (!username) return '';
  return domain ? `${username}@${domain}` : String(username);
}

/**
 * Thunderbird 配置文本（整块复制用）。
 *
 * 只包含非敏感信息（主机、端口、传输安全、登录地址）；不含密码/私钥。
 * `config` 是 `GET /api/me/client-config` 的响应，`domain` 是当前选中的域。
 */
export function thunderbirdText(config, domain) {
  if (!config) return '';
  const lines = ['Thunderbird 账号配置', '======================'];
  if (config.username) lines.push(`登录名: ${config.username}`);
  if (Array.isArray(config.login_names) && config.login_names.length > 1) {
    lines.push(`附加登录名: ${config.login_names.slice(1).join(', ')}`);
  }
  if (domain) lines.push(`邮箱地址: ${domainAddress(config.username, domain)}`);
  const endpoints = [
    ['IMAP', config.imap],
    ['SMTP', config.smtp],
    ['SMTP-SSL', config.smtp_ssl]
  ];
  for (const [label, endpoint] of endpoints) {
    if (!endpoint) continue;
    lines.push(
      `${label} 服务器: ${endpoint.host}  端口: ${endpoint.port}  安全: ${securityLabel(endpoint.security)}`
    );
  }
  lines.push('认证方式: 普通密码（PLAIN/LOGIN）');
  return lines.join('\n');
}
