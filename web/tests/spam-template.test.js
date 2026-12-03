// 垃圾邮件模板单测：每条模板都必须能通过前端表单校验，且字段/动作/优先级在约定范围内。
// 后端契约见 `docs/architecture/web-api.md` §9；模板定义见 `src/lib/spam-template.js`。

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  SPAM_TEMPLATE,
  SPAM_TEMPLATE_NOTE,
  SPAM_TEMPLATE_TARGET,
  spamTemplateForm,
  spamTemplatePayload
} from '../src/lib/spam-template.js';
import { validateFilterForm } from '../src/lib/filterForm.js';

test('模板至少覆盖主题与正文、中英关键词', () => {
  assert.ok(SPAM_TEMPLATE.length >= 6);
  const fields = new Set(SPAM_TEMPLATE.map((rule) => rule.field));
  assert.ok(fields.has('subject'));
  assert.ok(fields.has('body'));
  const values = SPAM_TEMPLATE.map((rule) => rule.value).join(' ');
  assert.match(values, /[a-z]/i); // 英文关键词
  assert.match(values, /[\u4e00-\u9fa5]/); // 中文关键词
});

test('模板名称唯一、优先级 10–50、动作全部 move 到 Junk', () => {
  const names = new Set();
  for (const rule of SPAM_TEMPLATE) {
    assert.equal(names.has(rule.name), false, `模板名称重复：${rule.name}`);
    names.add(rule.name);
    assert.ok(rule.priority >= 10 && rule.priority <= 50, `${rule.name} 优先级越界`);
    const payload = spamTemplatePayload(rule);
    assert.equal(payload.action, 'move');
    assert.equal(payload.target, SPAM_TEMPLATE_TARGET);
    assert.equal(payload.enabled, true);
    // 请求体绝不能出现 `user`（服务端按会话写入，NewFilter deny_unknown_fields）。
    assert.equal('user' in payload, false);
  }
  assert.match(SPAM_TEMPLATE_NOTE, /Junk/);
});

test('每条模板展开成表单后都能通过 validateFilterForm', () => {
  for (const rule of SPAM_TEMPLATE) {
    const form = spamTemplateForm(rule);
    assert.equal(validateFilterForm(form), '', `${rule.name} 表单校验失败`);
  }
});
