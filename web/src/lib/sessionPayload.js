// 会话响应归一化（纯函数，可单测）。
//
// 两个端点的形状**不同**，前端必须都接住：
// - `POST /api/login`（`web-api.md` §3.1）返回嵌套的 `{ user, csrf_token, server }`；
// - `GET/PATCH /api/me`（§3.2/§3.4）返回**扁平**档案 `{ username, display_name,
//   is_admin, quota_mib, quota_used_bytes, created_at, login_names, csrf_token, server }`。
//
// 历史坑：只按 `payload.user` 取值时，刷新页面后 `auth.user` 会变成 undefined，
// 已登录用户被误判成未登录（登录页闪现）。这里统一映射成内部会话形状。

/** 把登录/档案响应归一化成 `{ user, csrf, server }`；无法识别时返回 null。 */
export function normalizeSessionPayload(payload) {
  if (!payload || typeof payload !== 'object') return null;
  const raw = payload.user && typeof payload.user === 'object' ? payload.user : payload;
  if (!raw.username) return null;

  const user = {
    username: raw.username,
    display_name: raw.display_name ?? null,
    is_admin: !!raw.is_admin,
    quota_mib: Number(raw.quota_mib ?? 0),
    quota_used_bytes: Number(raw.quota_used_bytes ?? 0),
    created_at: raw.created_at ?? null,
    // 登录响应没有 login_names（普通 User 对象）；档案响应有。主名排第一。
    login_names: Array.isArray(raw.login_names) && raw.login_names.length > 0
      ? raw.login_names
      : [raw.username]
  };

  const csrf = payload.csrf_token ?? raw.csrf_token ?? '';
  const server = payload.server ?? raw.server ?? { hostname: '', version: '' };

  return { user, csrf, server };
}
