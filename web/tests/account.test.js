// 「我的邮箱」纯逻辑单测（node --test，无第三方依赖）。
//
// 覆盖：配额百分比、登录名剩余名额与错误文案、改密策略、客户端配置文本
// （`docs/architecture/web-api.md` §3.2、§3.4–§3.8）。

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  PASSWORD_HINT,
  displayNameErrorText,
  domainAddress,
  endpointLabel,
  loginNameErrorText,
  passwordErrorText,
  quotaPercent,
  remainingLoginNames,
  securityLabel,
  thunderbirdText,
  validateNewPassword
} from '../src/lib/account.js';

test('quotaPercent 把 MiB 配额换算成百分比并 clamp', () => {
  assert.equal(quotaPercent(0, 1024), 0);
  assert.equal(quotaPercent(4096, 1024), 0); // 4 KiB / 1 GiB ≈ 0.0004% → 0.0
  assert.equal(quotaPercent(1024 * 1024 * 512, 1024), 50);
  assert.equal(quotaPercent(1024 * 1024 * 1024, 1024), 100);
  assert.equal(quotaPercent(1024 * 1024 * 2048, 1024), 100); // 超额也 clamp 到 100
  assert.equal(quotaPercent(1, 0), 0); // 无配额不除零
  assert.equal(quotaPercent('not-a-number', 1024), 0);
});

test('remainingLoginNames 按“含主名”的上限计算剩余名额', () => {
  assert.equal(remainingLoginNames({ login_names: ['alice'], max_login_names: 2 }), 1);
  assert.equal(remainingLoginNames({ login_names: ['alice', 'alice-alt'], max_login_names: 2 }), 0);
  assert.equal(remainingLoginNames({ login_names: [], max_login_names: 3 }), 2);
  assert.equal(remainingLoginNames({ max_login_names: 0 }), 0);
});

test('loginNameErrorText 覆盖后端错误码（conflict/login_name_limit/primary_not_removable）', () => {
  assert.match(loginNameErrorText({ code: 'conflict' }), /已被占用/);
  assert.match(loginNameErrorText({ code: 'login_name_limit' }), /上限/);
  assert.match(loginNameErrorText({ code: 'primary_not_removable' }), /主登录名/);
  assert.match(loginNameErrorText({ code: 'validation_error' }), /格式不合法/);
  assert.match(loginNameErrorText({ code: 'not_implemented' }), /未启用/);
  assert.equal(loginNameErrorText({ code: 'unknown', message: '服务端消息' }), '服务端消息');
  assert.equal(loginNameErrorText(null), '操作失败');
});

test('validateNewPassword 对齐后端策略（字节长度、控制字符、首尾空白、两次一致）', () => {
  assert.match(validateNewPassword('', ''), /请填写/);
  assert.match(validateNewPassword('short', 'short'), /至少 8 字节/);
  assert.equal(validateNewPassword('correct-horse', 'correct-horse'), '');
  assert.equal(validateNewPassword('中文密码也可以通过', '中文密码也可以通过'), '');
  assert.match(validateNewPassword('bad\tpassword', 'bad\tpassword'), /控制字符/);
  assert.match(validateNewPassword(' leading space', ' leading space'), /首尾/);
  assert.match(validateNewPassword('trailing ', 'trailing '), /首尾/);
  assert.match(validateNewPassword('long-enough-1', 'long-enough-2'), /不一致/);
  assert.match(validateNewPassword('x'.repeat(257), 'x'.repeat(257)), /256/);
  assert.match(PASSWORD_HINT, /当前密码/);
});

test('passwordErrorText / displayNameErrorText 把错误码翻译成中文', () => {
  assert.equal(passwordErrorText({ code: 'invalid_credentials' }), '当前密码不正确');
  assert.match(passwordErrorText({ code: 'validation_error', message: '至少 8 个字符' }), /8/);
  assert.equal(passwordErrorText({ code: 'x', message: '网络错误' }), '网络错误');
  assert.match(displayNameErrorText({ code: 'validation_error' }), /128/);
});

test('客户端配置：endpoint/domain/thunderbird 文本', () => {
  assert.equal(securityLabel('ssl'), 'SSL/TLS');
  assert.equal(securityLabel('starttls'), 'STARTTLS');
  assert.equal(endpointLabel({ host: 'mail.demo.test', port: 993 }), 'mail.demo.test:993');
  assert.equal(endpointLabel(null), '');
  assert.equal(domainAddress('alice', 'demo.test'), 'alice@demo.test');
  assert.equal(domainAddress('alice', ''), 'alice');

  const config = {
    username: 'alice',
    login_names: ['alice', 'alice-alt'],
    domains: [{ domain: 'demo.test', kind: 'builtin', selected: true }],
    imap: { host: 'mail.demo.test', port: 993, security: 'ssl' },
    smtp: { host: 'mail.demo.test', port: 587, security: 'starttls' },
    smtp_ssl: { host: 'mail.demo.test', port: 465, security: 'ssl' }
  };
  const text = thunderbirdText(config, 'demo.test');
  assert.match(text, /邮箱地址: alice@demo\.test/);
  assert.match(text, /IMAP 服务器: mail\.demo\.test {2}端口: 993 {2}安全: SSL\/TLS/);
  assert.match(text, /SMTP 服务器: mail\.demo\.test {2}端口: 587 {2}安全: STARTTLS/);
  assert.match(text, /SMTP-SSL 服务器: mail\.demo\.test {2}端口: 465 {2}安全: SSL\/TLS/);
  assert.match(text, /附加登录名: alice-alt/);
  assert.equal(thunderbirdText(null, 'demo.test'), '');
});
