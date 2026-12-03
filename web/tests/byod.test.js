// 自带域名（BYOD）纯逻辑单测（node --test，无第三方依赖）。
//
// 覆盖状态徽章映射、输入校验、上限判断、错误码中文提示与关键提示文案；
// 契约来源 `crates/rustmail-web/src/api/me_domains.rs`、`backend/types/byod.rs`。

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  BYOD_STATUS_META,
  INACTIVE_NOTICE,
  activeNotice,
  byodErrorText,
  byodStatusLabel,
  byodStatusTone,
  canDelete,
  canVerify,
  domainLimitReached,
  isActive,
  normalizeDomainInput,
  validateDomainInput
} from '../src/lib/byod.js';

test('4 个状态的中文文案与徽章色调', () => {
  assert.equal(byodStatusLabel('pending_verify'), '待验证');
  assert.equal(byodStatusLabel('pending_approval'), '等待管理员审批');
  assert.equal(byodStatusLabel('active'), '已生效');
  assert.equal(byodStatusLabel('rejected'), '已驳回');
  assert.equal(byodStatusTone('pending_verify'), 'mute');
  assert.equal(byodStatusTone('pending_approval'), 'warn');
  assert.equal(byodStatusTone('active'), 'ok');
  assert.equal(byodStatusTone('rejected'), 'bad');
  // 未知状态不崩，按灰色展示。
  assert.equal(byodStatusTone('???'), 'mute');
  assert.equal(byodStatusLabel(undefined), '未知状态');
  assert.equal(Object.keys(BYOD_STATUS_META).length, 4);
});

test('状态权限：只有 pending_verify 能验证，active 不可删除', () => {
  assert.equal(canVerify({ status: 'pending_verify' }), true);
  for (const status of ['pending_approval', 'active', 'rejected']) {
    assert.equal(canVerify({ status }), false);
  }
  assert.equal(canDelete({ status: 'pending_verify' }), true);
  assert.equal(canDelete({ status: 'pending_approval' }), true);
  assert.equal(canDelete({ status: 'rejected' }), true);
  assert.equal(canDelete({ status: 'active' }), false);
  assert.equal(canDelete(null), false);
  assert.equal(isActive({ status: 'active' }), true);
  assert.equal(isActive({ status: 'pending_approval' }), false);
});

test('域名归一化：去空白、转小写、去末尾点', () => {
  assert.equal(normalizeDomainInput('  Custom.Example. '), 'custom.example');
  assert.equal(normalizeDomainInput('EXAMPLE.ORG'), 'example.org');
  assert.equal(normalizeDomainInput(undefined), '');
});

test('域名输入校验：合法域名与子域通过', () => {
  for (const domain of ['example.org', 'mail.example.org', 'a-b.example', 'xn--fiqs8s.example']) {
    assert.equal(validateDomainInput(domain), '', domain);
  }
  assert.equal(validateDomainInput('  Example.ORG. '), '');
});

test('域名输入校验：拒绝 scheme、路径、@、空格、非法标签、单级域', () => {
  assert.match(validateDomainInput(''), /请填写域名/);
  assert.match(validateDomainInput('https://example.org'), /协议前缀/);
  assert.match(validateDomainInput('example.org/path'), /路径/);
  assert.match(validateDomainInput('alice@example.org'), /@/);
  assert.match(validateDomainInput('exa mple.org'), /空格/);
  assert.match(validateDomainInput('localhost'), /至少包含两级/);
  assert.match(validateDomainInput('-bad.example'), /连字符/);
  assert.match(validateDomainInput('bad-.example'), /连字符/);
  assert.match(validateDomainInput('bad_label.example'), /连字符/);
  assert.match(validateDomainInput(`${'a'.repeat(64)}.example`), /连字符/);
  assert.match(validateDomainInput(`${'a.'.repeat(130)}example`), /253/);
});

test('上限判断（含未生效记录）', () => {
  assert.equal(domainLimitReached([], 1), false);
  assert.equal(domainLimitReached([{ id: 'd_1' }], 1), true);
  assert.equal(domainLimitReached([{ id: 'd_1' }], 2), false);
  assert.equal(domainLimitReached([], 0), false);
  assert.equal(domainLimitReached([], undefined), false);
});

test('BYOD 错误码映射为中文（verify_failed 保留后端 message）', () => {
  const verifyMessage =
    'TXT 记录未生效：_rustmail-verify.example.org 的期望值为 "abc"，当前查不到记录';
  assert.equal(byodErrorText({ code: 'verify_failed', message: verifyMessage }), verifyMessage);
  assert.match(byodErrorText({ code: 'conflict', message: '域名已被使用：example.org' }), /已被使用/);
  assert.match(byodErrorText({ code: 'domain_limit', message: '上限（1 个）' }), /上限/);
  assert.match(byodErrorText({ code: 'invalid_domain_state' }), /当前状态/);
  assert.match(byodErrorText({ code: 'validation_error', message: 'domain: 格式非法' }), /格式非法/);
  assert.match(byodErrorText({ code: 'not_found' }), /不存在/);
  assert.match(byodErrorText({ code: 'not_implemented' }), /未启用/);
  assert.equal(byodErrorText({ code: 'other', message: '网络错误' }), '网络错误');
  assert.equal(byodErrorText(null), '操作失败');
});

test('未生效/已生效提示文案', () => {
  assert.equal(INACTIVE_NOTICE, '该域名尚未生效：现在还不能用它收信或发信');
  assert.equal(
    activeNotice('mail.demo.test'),
    '客户端仍连接 mail.demo.test，你的域名只作为邮箱地址'
  );
  assert.match(activeNotice(''), /mail\.<hostname>/);
});
