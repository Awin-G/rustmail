// 极简 hash 路由（无第三方依赖）：#/users → /users。
//
// 双角色导航（`docs/architecture/web-api.md` §12）：
// - 管理员：现有控制台全部页面 + 「我的邮箱」；
// - 普通账号：只有「我的邮箱」与「我的过滤器」（`userLabel`）。
// 角色判定与路径守卫在 `lib/roles.js`（纯函数，可单测）。
export const routes = [
  { path: '/', label: '概览', icon: 'dashboard', adminOnly: true },
  { path: '/users', label: '用户', icon: 'users', adminOnly: true },
  { path: '/domains', label: '域名', icon: 'globe', adminOnly: true },
  { path: '/domain-approvals', label: '域名审批', icon: 'shield', adminOnly: true },
  { path: '/aliases', label: '别名', icon: 'at', adminOnly: true },
  { path: '/queue', label: '队列', icon: 'queue', adminOnly: true },
  { path: '/audit', label: '审计日志', icon: 'shield', adminOnly: true },
  { path: '/filters', label: '过滤器', userLabel: '我的过滤器', icon: 'filter' },
  { path: '/me', label: '我的邮箱', icon: 'mail' }
];

/** 当前角色可见的导航项（管理员：控制台在前、「我的邮箱」在后；普通账号：我的邮箱在前）。 */
export function routesFor(isAdmin) {
  if (isAdmin) return routes;
  const mailbox = routes.find((route) => route.path === '/me');
  const filters = routes.find((route) => route.path === '/filters');
  return [
    mailbox,
    filters ? { ...filters, label: filters.userLabel } : filters
  ].filter(Boolean);
}

export const router = $state({ path: currentPath(), query: currentQuery() });

function currentPath() {
  const hash = (typeof location !== 'undefined' ? location.hash : '') || '';
  const path = hash.replace(/^#/, '').split('?')[0];
  if (!path || path === '/') return '/';
  return path.endsWith('/') ? path.slice(0, -1) : path;
}

function currentQuery() {
  const hash = (typeof location !== 'undefined' ? location.hash : '') || '';
  const index = hash.indexOf('?');
  if (index < 0) return {};
  return Object.fromEntries(new URLSearchParams(hash.slice(index + 1)));
}

export function navigate(path, query) {
  const search = query ? '?' + new URLSearchParams(query).toString() : '';
  const target = '#' + path + search;
  if (location.hash !== target) location.hash = target;
  sync();
}

export function sync() {
  router.path = currentPath();
  router.query = currentQuery();
}

if (typeof window !== 'undefined') {
  window.addEventListener('hashchange', sync);
}
