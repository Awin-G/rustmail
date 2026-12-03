// 管理 API 客户端：同源 fetch、CSRF、统一错误。
// 契约见 docs/architecture/web-api.md。

let csrfToken = '';

export function setCsrf(token) {
  csrfToken = token || '';
}

export class ApiError extends Error {
  constructor(message, { status = 0, code = 'network_error', requestId = '' } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

/** 未登录时由 auth 层统一跳转，避免每个页面重复处理。 */
let onUnauthorized = () => {};
export function setUnauthorizedHandler(handler) {
  onUnauthorized = handler;
}

async function request(path, { method = 'GET', body, query } = {}) {
  let url = '/api' + path;
  if (query) {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== null && value !== '') params.set(key, value);
    }
    const qs = params.toString();
    if (qs) url += '?' + qs;
  }

  const headers = { accept: 'application/json' };
  const options = { method, credentials: 'same-origin', headers };
  if (body !== undefined) {
    headers['content-type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  if (csrfToken && method !== 'GET' && method !== 'HEAD') {
    headers['x-csrf-token'] = csrfToken;
  }

  let response;
  try {
    response = await fetch(url, options);
  } catch (cause) {
    throw new ApiError('无法连接到服务端', { code: 'network_error' });
  }

  if (response.status === 204) return null;

  const text = await response.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }

  if (!response.ok) {
    const error = new ApiError(data?.message || `请求失败（HTTP ${response.status}）`, {
      status: response.status,
      code: data?.code || 'http_error',
      requestId: data?.request_id || response.headers.get('x-request-id') || ''
    });
    if (response.status === 401) onUnauthorized(error);
    throw error;
  }
  return data;
}

export const api = {
  get: (path, query) => request(path, { query }),
  post: (path, body) => request(path, { method: 'POST', body }),
  patch: (path, body) => request(path, { method: 'PATCH', body }),
  del: (path) => request(path, { method: 'DELETE' }),

  login: (username, password) => request('/login', { method: 'POST', body: { username, password } }),
  logout: () => request('/logout', { method: 'POST' }),
  me: () => request('/me'),
  // 账号自助（`web-api.md` §3.4–§3.8，普通账号亦可调用）
  updateMe: (body) => request('/me', { method: 'PATCH', body }),
  changePassword: (currentPassword, newPassword) =>
    request('/me/password', {
      method: 'POST',
      body: { current_password: currentPassword, new_password: newPassword }
    }),
  clientConfig: () => request('/me/client-config'),
  dnsGuide: () => request('/me/dns-guide'),
  loginNames: () => request('/me/login-names'),
  addLoginName: (name) => request('/me/login-names', { method: 'POST', body: { name } }),
  removeLoginName: (name) =>
    request('/me/login-names/' + encodeURIComponent(name), { method: 'DELETE' }),
  // 自带域名（BYOD）自助（契约见 `crates/rustmail-web/src/api/me_domains.rs`）
  myDomains: () => request('/me/domains'),
  addMyDomain: (domain) => request('/me/domains', { method: 'POST', body: { domain } }),
  verifyMyDomain: (id) =>
    request('/me/domains/' + encodeURIComponent(id) + '/verify', { method: 'POST', body: {} }),
  deleteMyDomain: (id) =>
    request('/me/domains/' + encodeURIComponent(id), { method: 'DELETE' }),
  stats: () => request('/stats'),
  history: (range) => request('/stats/history', { query: { range } }),
  users: (query) => request('/users', { query }),
  user: (id) => request('/users/' + encodeURIComponent(id)),
  createUser: (body) => request('/users', { method: 'POST', body }),
  updateUser: (id, body) => request('/users/' + encodeURIComponent(id), { method: 'PATCH', body }),
  deleteUser: (id) => request('/users/' + encodeURIComponent(id), { method: 'DELETE' }),
  setPassword: (id, password) =>
    request('/users/' + encodeURIComponent(id) + '/password', { method: 'POST', body: { password } }),
  domains: () => request('/domains'),
  aliases: (query) => request('/aliases', { query }),
  createAlias: (body) => request('/aliases', { method: 'POST', body }),
  deleteAlias: (id) => request('/aliases/' + encodeURIComponent(id), { method: 'DELETE' }),
  queue: (query) => request('/queue', { query }),
  retryQueue: (id) => request('/queue/' + encodeURIComponent(id) + '/retry', { method: 'POST', body: {} }),
  deleteQueue: (id) => request('/queue/' + encodeURIComponent(id), { method: 'DELETE' }),
  audit: (query) => request('/audit', { query }),
  filters: (query) => request('/filters', { query }),
  createFilter: (body) => request('/filters', { method: 'POST', body }),
  updateFilter: (id, body) => request('/filters/' + encodeURIComponent(id), { method: 'PATCH', body }),
  deleteFilter: (id) => request('/filters/' + encodeURIComponent(id), { method: 'DELETE' }),
  // 管理员全局规则（`web-api.md` §3.9 / §9.1；非管理员 403，前端按角色隐藏入口）
  globalFilters: (query) => request('/admin/filters/global', { query }),
  createGlobalFilter: (body) => request('/admin/filters/global', { method: 'POST', body }),
  updateGlobalFilter: (id, body) =>
    request('/admin/filters/global/' + encodeURIComponent(id), { method: 'PATCH', body }),
  deleteGlobalFilter: (id) =>
    request('/admin/filters/global/' + encodeURIComponent(id), { method: 'DELETE' }),
  // 管理员：自带域名（BYOD）审批（`crates/rustmail-web/src/api/admin_domains.rs`）
  pendingDomains: () => request('/admin/domains'),
  approveDomain: (id) =>
    request('/admin/domains/' + encodeURIComponent(id) + '/approve', { method: 'POST', body: {} }),
  rejectDomain: (id, reason) =>
    request('/admin/domains/' + encodeURIComponent(id) + '/reject', {
      method: 'POST',
      body: { reason }
    }),
  health: () => request('/health')
};
