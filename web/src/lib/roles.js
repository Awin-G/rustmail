// 角色分流（纯函数、无 DOM）：登录后/刷新时 `GET /api/me` 的 `is_admin` 决定可见页面。
//
// 契约见 `docs/architecture/web-api.md` §3.2、§12：
// - 管理员：现有控制台（概览/用户/域名/别名/队列/审计/过滤器）+「我的邮箱」；
// - 普通账号：只有「我的邮箱」与「我的过滤器」；其余路径一律重定向回我的邮箱。
//
// 前端隐藏只是体验：后端对 `/api/admin/*` 等端点仍会 403（见 §3.9）。

/** 仅管理员可见的页面路径（普通账号访问会被重定向）。 */
export const ADMIN_ONLY_PATHS = [
  '/',
  '/users',
  '/domains',
  '/domain-approvals',
  '/aliases',
  '/queue',
  '/audit'
];

/** 路径是否仅管理员可访问。 */
export function isAdminOnly(path) {
  return ADMIN_ONLY_PATHS.includes(path);
}

/** 当前角色是否允许访问该路径。未知路径交给 404 页面处理（所有角色都允许）。 */
export function isPathAllowed(path, isAdmin) {
  if (!path) return false;
  return !!isAdmin || !isAdminOnly(path);
}

/** 登录后/会话恢复后的落地页：管理员回控制台，普通账号进「我的邮箱」。 */
export function homePath(isAdmin) {
  return isAdmin ? '/' : '/me';
}
