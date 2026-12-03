// 认证状态（Svelte 5 runes 模块）：登录态、CSRF、服务端信息。
import { api, setCsrf, setUnauthorizedHandler } from './api.js';
import { normalizeSessionPayload } from './sessionPayload.js';

export const auth = $state({
  ready: false,
  user: null,
  csrf: '',
  server: { hostname: '', version: '' }
});

export function isLoggedIn() {
  return !!auth.user;
}

/**
 * 应用会话响应：`POST /api/login` 是嵌套 `{user, csrf_token, server}`，
 * `GET/PATCH /api/me` 是扁平档案；统一由 `normalizeSessionPayload` 归一化。
 * 相同函数也用于改展示名后刷新 `auth.user`（CSRF/服务端信息保持不变）。
 */
export function applySession(payload) {
  const session = normalizeSessionPayload(payload);
  if (!session) {
    clearSession();
    return;
  }
  auth.user = session.user;
  auth.csrf = session.csrf;
  auth.server = session.server;
  setCsrf(session.csrf);
}

export function clearSession() {
  auth.user = null;
  auth.csrf = '';
  setCsrf('');
}

/** 启动时恢复会话：GET /api/me；401 视为未登录。 */
export async function bootSession() {
  setUnauthorizedHandler(() => {
    // 会话失效：清掉本地状态，界面会回到登录页。
    clearSession();
  });
  try {
    const payload = await api.me();
    applySession(payload);
  } catch (error) {
    if (error.status !== 401) console.warn('恢复会话失败', error);
    clearSession();
  } finally {
    auth.ready = true;
  }
}

export async function login(username, password) {
  const payload = await api.login(username, password);
  applySession(payload);
  return payload;
}

export async function logout() {
  try {
    await api.logout();
  } finally {
    clearSession();
  }
}
