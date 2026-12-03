// 过滤器表单纯逻辑单测（node --test，无第三方依赖）。
//
// 覆盖动作 × 字段矩阵的前端一侧：每个动作的 target 契约、每个字段的 op 兼容性、
// header/size 特例、长度与优先级上限、切换联动、请求体归一化、未知值兜底。
// 对应的后端矩阵在 `crates/rustmail-web/tests/filter_matrix.rs`。

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  ACTIONS,
  ATTACHMENT_HINT,
  BODY_SCAN_HINT,
  FIELDS,
  LIMITS,
  actionLabel,
  actionNeedsTarget,
  actionTone,
  applyActionChange,
  applyFieldChange,
  defaultFilterForm,
  fieldLabel,
  fieldSummary,
  filterPayload,
  formFromFilter,
  isHeaderName,
  isSizeNumber,
  opLabel,
  opOptionsFor,
  optionsWithUnknown,
  targetHint,
  validateFilterForm,
  valuePlaceholder
} from '../src/lib/filterForm.js';

/** 构造一份能通过校验的表单，再按用例覆盖字段。 */
function form(overrides = {}) {
  return { ...defaultFilterForm(), name: '测试规则', value: 'invoice', ...overrides };
}

/** 断言校验通过。 */
function ok(candidate) {
  assert.equal(validateFilterForm(candidate), '', JSON.stringify(candidate));
}

/** 断言校验失败，并返回错误信息。 */
function fail(candidate) {
  const message = validateFilterForm(candidate);
  assert.notEqual(message, '', `应校验失败：${JSON.stringify(candidate)}`);
  return message;
}

test('8 个动作的 target 契约与后端一致', () => {
  const targeted = ['move', 'copy', 'tag', 'forward', 'redirect'];
  const untargeted = ['mark-read', 'discard', 'keep'];

  assert.equal(ACTIONS.length, 8);
  for (const [value] of ACTIONS) {
    assert.ok(targeted.includes(value) || untargeted.includes(value), value);
    assert.equal(actionNeedsTarget(value), targeted.includes(value), value);
  }

  for (const action of targeted) {
    const message = fail(form({ action, target: '' }));
    assert.match(message, /target|目标/);
    ok(form({ action, target: 'Junk' }));
  }
  for (const action of untargeted) {
    ok(form({ action, target: '' }));
    // 即便表单里残留 target，payload 也必须清空（后端不接受无 target 动作带 target）。
    assert.equal(filterPayload(form({ action, target: 'Junk' })).target, null);
  }
});

test('全部引擎字段都能通过校验（含 body / attachment-name）', () => {
  const seen = [];
  for (const [field] of FIELDS) {
    seen.push(field);
    const candidate = form({ field, op: field === 'size' ? 'gt' : 'contains' });
    if (field === 'size') candidate.value = '1048576';
    if (field === 'header') candidate.header_name = 'X-Spam';
    ok(candidate);
    assert.equal(filterPayload(candidate).field, field);
  }
  // 与 `rustmail-filters::rule::Field` 的 7 个变体逐一对齐。
  assert.deepEqual(seen.sort(), [
    'attachment-name',
    'body',
    'from',
    'header',
    'size',
    'subject',
    'to'
  ]);
  assert.equal(FIELDS.length, 7);
});

test('size 字段只接受 gt/lt 与整数', () => {
  for (const op of ['contains', 'equals', 'starts_with', 'regex']) {
    const message = fail(form({ field: 'size', op, value: '1024' }));
    assert.match(message, /大于|小于|gt|lt/);
  }
  for (const op of ['gt', 'lt']) {
    ok(form({ field: 'size', op, value: '0' }));
    ok(form({ field: 'size', op, value: '+1048576' }));
    fail(form({ field: 'size', op, value: 'many' }));
    fail(form({ field: 'size', op, value: '-1' }));
    fail(form({ field: 'size', op, value: '1.5' }));
    fail(form({ field: 'size', op, value: '1e3' }));
    fail(form({ field: 'size', op, value: '18446744073709551616' })); // u64 溢出
  }
  // 只有 gt/lt 出现在 size 的 op 选项里。
  assert.deepEqual(opOptionsFor('size').map(([key]) => key), ['gt', 'lt']);
});

test('文本字段拒绝数值比较操作符', () => {
  for (const field of ['from', 'to', 'subject', 'header', 'body', 'attachment-name']) {
    const candidate = form({ field, op: 'gt', value: '10' });
    if (field === 'header') candidate.header_name = 'X-Spam';
    const message = fail(candidate);
    assert.match(message, /大于|小于|size/);
    assert.ok(!opOptionsFor(field).some(([key]) => key === 'gt'), field);
  }
  ok(form({ field: 'body', op: 'regex', value: 'invoice\\d+' }));
});

test('header 字段必须带合法头名', () => {
  const base = { field: 'header', op: 'contains', value: 'yes' };
  assert.match(fail(form({ ...base, header_name: '' })), /头名/);
  assert.match(fail(form({ ...base, header_name: '   ' })), /头名/);
  for (const bad of ['Bad:Name', '有空格', '换行\n名', 'X'.repeat(LIMITS.headerNameBytes + 1)]) {
    assert.match(fail(form({ ...base, header_name: bad })), /头名|ASCII|冒号/);
    assert.equal(isHeaderName(bad), false, JSON.stringify(bad));
  }
  ok(form({ ...base, header_name: 'X-Spam' }));
  ok(form({ ...base, header_name: ' X-Mailer ' })); // trim 后合法
  assert.equal(isHeaderName('X-Spam'), true);
});

test('需要 target 的动作限制长度与控制字符', () => {
  const action = 'forward';
  ok(form({ action, target: 'ops@example.org' }));
  ok(form({ action, target: 'x'.repeat(LIMITS.targetBytes) }));
  assert.match(
    fail(form({ action, target: 'x'.repeat(LIMITS.targetBytes + 1) })),
    /256/
  );
  assert.match(fail(form({ action, target: 'a\nb@example.org' })), /控制字符/);
  assert.equal(isSizeNumber('+000'), true);
});

test('名称与匹配值上限对齐后端', () => {
  assert.match(fail(form({ name: '' })), /名称/);
  assert.match(fail(form({ name: '   ' })), /名称/);
  assert.match(fail(form({ name: '名'.repeat(LIMITS.nameChars + 1) })), /64/);
  ok(form({ name: '名'.repeat(LIMITS.nameChars) }));

  assert.match(fail(form({ value: '' })), /匹配值/);
  assert.match(fail(form({ value: 'x'.repeat(LIMITS.valueBytes + 1) })), /512/);
  ok(form({ value: 'x'.repeat(LIMITS.valueBytes) }));
  // 中文按 UTF-8 字节计：171 个汉字 = 513 字节。
  assert.match(fail(form({ value: '汉'.repeat(171) })), /512/);
  assert.match(fail(form({ value: 'a\tb' })), /控制字符/);
  assert.match(fail(form({ value: 'a\u007fb' })), /控制字符/);
});

test('优先级必须是 0–1000 的整数', () => {
  for (const bad of ['', null, undefined, -1, 1001, 1.5, 'abc', Number.NaN]) {
    assert.match(fail(form({ priority: bad })), /优先级/, String(bad));
  }
  for (const good of [0, 1, 1000, '42']) {
    ok(form({ priority: good }));
  }
});

test('字段切换联动：离开 header 清头名，不适用 op 回退', () => {
  const header = applyFieldChange(form({ field: 'header', header_name: 'X-Spam' }));
  assert.equal(header.header_name, 'X-Spam');
  const subject = applyFieldChange({ ...header, field: 'subject' });
  assert.equal(subject.header_name, '');

  const size = applyFieldChange(form({ field: 'subject', op: 'contains' }));
  assert.equal(size.op, 'contains');
  const numeric = applyFieldChange({ ...size, field: 'size' });
  assert.equal(numeric.op, 'gt', 'size 上 contains 必须回退为 gt');

  const back = applyFieldChange({ ...numeric, op: 'lt' });
  assert.equal(back.field, 'size');
  assert.equal(back.op, 'lt', '适用时保留当前 op');

  // 纯函数：不修改入参。
  const original = form({ field: 'header', header_name: 'X-Spam' });
  applyFieldChange({ ...original, field: 'subject' });
  assert.equal(original.field, 'header');
  assert.equal(original.header_name, 'X-Spam');
});

test('动作切换联动：不接收 target 的动作清空它', () => {
  const moved = form({ action: 'move', target: 'Junk' });
  for (const action of ['mark-read', 'discard', 'keep']) {
    const next = applyActionChange({ ...moved, action });
    assert.equal(next.target, '', action);
    ok(next);
  }
  for (const action of ['move', 'copy', 'tag', 'forward', 'redirect']) {
    const next = applyActionChange({ ...moved, action });
    assert.equal(next.target, 'Junk', `${action} 不应清空已有 target`);
  }
});

test('payload 归一化且不携带 user 归属', () => {
  const header = form({
    name: '  头规则  ',
    field: 'header',
    header_name: '  X-Spam  ',
    op: 'equals',
    value: 'yes',
    action: 'redirect',
    target: '  new@example.org  ',
    case_sensitive: 1,
    priority: '7',
    enabled: 0
  });
  const payload = filterPayload(header);
  assert.deepEqual(payload, {
    name: '头规则',
    field: 'header',
    header_name: 'X-Spam',
    case_sensitive: true,
    op: 'equals',
    value: 'yes',
    action: 'redirect',
    target: 'new@example.org',
    priority: 7,
    enabled: false
  });
  assert.equal('user' in payload, false);

  const body = filterPayload(form({ field: 'body', action: 'copy', target: 'Archive' }));
  assert.equal(body.header_name, null, '非 header 字段必须发 null');
  assert.equal(body.target, 'Archive');

  const keep = filterPayload(form({ action: 'keep', target: 'ignored' }));
  assert.equal(keep.target, null);

  // PATCH 部分更新时可以不携带 enabled。
  assert.equal('enabled' in filterPayload(form(), { includeEnabled: false }), false);
});

test('未知值展示原始值且下拉补“未知”选项', () => {
  assert.equal(fieldLabel('from'), '发件人');
  assert.equal(opLabel('starts_with'), '前缀');
  assert.equal(actionLabel('mark-read'), '标记已读');
  assert.equal(actionLabel('add-flag'), 'add-flag'); // 老数据原样显示
  assert.equal(fieldLabel('cc'), 'cc');
  assert.equal(opLabel('suffix'), 'suffix');

  const unknownField = optionsWithUnknown(FIELDS, 'cc');
  assert.deepEqual(unknownField.at(-1), ['cc', 'cc（未知）']);
  const unknownAction = optionsWithUnknown(ACTIONS, 'add-flag');
  assert.deepEqual(unknownAction.at(-1), ['add-flag', 'add-flag（未知）']);
  assert.equal(optionsWithUnknown(FIELDS, 'body'), FIELDS, '已知值不追加选项');

  // 列表摘要与色调不崩。
  assert.equal(fieldSummary({ field: 'header', header_name: 'X-Spam' }), '邮件头 · X-Spam');
  assert.equal(fieldSummary({ field: 'body' }), '正文');
  assert.equal(fieldSummary({ field: 'cc' }), 'cc');
  assert.equal(actionTone('discard'), 'bad');
  assert.equal(actionTone('redirect'), 'bad');
  assert.equal(actionTone('mark-read'), 'mute');
  assert.equal(actionTone('move'), 'info');
  assert.equal(actionTone('add-flag'), 'info');
});

test('formFromFilter ↔ payload 往返保留 body/copy 规则', () => {
  const filter = {
    id: 'f_1',
    name: '正文规则',
    user: 'alice',
    enabled: true,
    priority: 30,
    field: 'body',
    header_name: null,
    case_sensitive: true,
    op: 'regex',
    value: 'invoice\\d+',
    action: 'copy',
    target: 'Archive',
    hits: 3,
    created_at: '2026-12-02T00:00:00Z',
    updated_at: '2026-12-02T00:00:00Z'
  };
  const form = formFromFilter(filter);
  assert.equal(form.field, 'body');
  assert.equal(form.action, 'copy');
  assert.equal(form.header_name, '');
  assert.equal(form.target, 'Archive');
  const payload = filterPayload(form);
  assert.deepEqual(payload, {
    name: '正文规则',
    field: 'body',
    header_name: null,
    case_sensitive: true,
    op: 'regex',
    value: 'invoice\\d+',
    action: 'copy',
    target: 'Archive',
    priority: 30,
    enabled: true
  });
});

test('正文/附件/目标提示文案覆盖扫描上限与动作语义', () => {
  assert.match(BODY_SCAN_HINT, /max_body_scan_bytes/);
  assert.match(BODY_SCAN_HINT, /流式/);
  assert.match(ATTACHMENT_HINT, /附件/);
  assert.equal(valuePlaceholder('size'), '字节数，例如 1048576');
  assert.match(targetHint('discard'), /丢弃/);
  assert.match(targetHint('redirect'), /终止/);
  assert.match(targetHint('keep'), /保留/);
  assert.match(targetHint('forward'), /转发/);
  assert.match(targetHint('copy'), /复制/);
});
