// 会话响应归一化与角色分流单测（node --test，无第三方依赖）。
//
// 覆盖：`POST /api/login`（嵌套 `{user, ...}`）与 `GET/PATCH /api/me`（扁平档案）
// 两种形状都能恢复会话；`is_admin` 决定可见路径与落地页（web-api.md §3.1/§3.2/§12）。

import { test } from 'node:test';
import assert from 'node:assert/strict';

import { normalizeSessionPayload } from '../src/lib/sessionPayload.js';
import { ADMIN_ONLY_PATHS, homePath, isAdminOnly, isPathAllowed } from '../src/lib/roles.js';

test('login 响应的嵌套形状归一化', () => {
  const session = normalizeSessionPayload({
    user: {
      id: 'u_1',
      username: 'admin',
      display_name: 'Administrator',
      is_admin: true,
      enabled: true,
      quota_mib: 4096,
      quota_used_bytes: 8388608,
      created_at: '2026-12-02T01:23:45Z'
    },
    csrf_token: 'csrf-value',
    server: { hostname: 'mail.demo.test', version: '0.1.0' }
  });
  assert.equal(session.user.username, 'admin');
  assert.equal(session.user.is_admin, true);
  assert.equal(session.user.display_name, 'Administrator');
  assert.equal(session.user.quota_mib, 4096);
  assert.equal(session.user.quota_used_bytes, 8388608);
  assert.deepEqual(session.user.login_names, ['admin']);
  assert.equal(session.csrf, 'csrf-value');
  assert.equal(session.server.hostname, 'mail.demo.test');
});

test('GET /api/me 的扁平形状归一化（刷新页面不丢登录态）', () => {
  const session = normalizeSessionPayload({
    username: 'alice',
    display_name: 'Alice Zhang',
    is_admin: false,
    quota_mib: 1024,
    quota_used_bytes: 4096,
    created_at: '2026-12-02T01:23:45Z',
    login_names: ['alice', 'alice-alt'],
    csrf_token: 'csrf-value',
    server: { hostname: 'mail.demo.test', version: '0.1.0' }
  });
  assert.equal(session.user.username, 'alice');
  assert.equal(session.user.is_admin, false);
  assert.deepEqual(session.user.login_names, ['alice', 'alice-alt']);
  assert.equal(session.csrf, 'csrf-value');
});

test('无法识别的 payload 返回 null', () => {
  assert.equal(normalizeSessionPayload(null), null);
  assert.equal(normalizeSessionPayload({}), null);
  assert.equal(normalizeSessionPayload({ foo: 1 }), null);
});

test('角色分流：普通账号只允许 /me 与 /filters', () => {
  for (const path of ADMIN_ONLY_PATHS) {
    assert.equal(isAdminOnly(path), true);
    assert.equal(isPathAllowed(path, false), false);
    assert.equal(isPathAllowed(path, true), true);
  }
  assert.equal(isPathAllowed('/me', false), true);
  assert.equal(isPathAllowed('/filters', false), true);
  assert.equal(isPathAllowed('/me', true), true);
  assert.equal(isPathAllowed('/filters', true), true);
});

test('落地页：管理员回概览，普通账号进我的邮箱', () => {
  assert.equal(homePath(true), '/');
  assert.equal(homePath(false), '/me');
});
