// 垃圾邮件规则模板（前端常量，用户预览后可批量导入到自己的过滤器）。
//
// 设计约束（对应任务要求）：
// - 每条规则都是 `move` 到 `Junk`、`priority` 在 10–50，之间互不冲突；
// - 匹配关键词中英混合，覆盖主题与正文两类最典型的垃圾邮件特征；
// - 模板只是**初始值**：导入后用户可在「我的过滤器」里编辑、停用或删除；
// - 不写死任何用户身份/地址；`user` 由服务端按会话写入（`NewFilter` deny_unknown_fields，
//   请求体里绝不出现 `user`）。
//
// 规则字段的合法性由 `lib/filterForm.js::validateFilterForm` 保证（单测逐条校验），
// 后端契约见 `docs/architecture/web-api.md` §9。

import { defaultFilterForm, filterPayload } from './filterForm.js';

/** 模板统一投递到的目标邮箱（目标不存在时由投递管线创建）。 */
export const SPAM_TEMPLATE_TARGET = 'Junk';

/** 模板说明（导入预览弹窗展示）。 */
export const SPAM_TEMPLATE_NOTE =
  '所有模板规则都执行“移动到 Junk”，优先级 10–50；导入后可逐条编辑、停用或删除。' +
  '正文规则按流式扫描，受服务端 [filters].max_body_scan_bytes 限制。';

/** 模板规则定义：名称 + 匹配字段 + 关键词 + 优先级。 */
export const SPAM_TEMPLATE = [
  {
    name: '垃圾邮件·主题 spam',
    field: 'subject',
    op: 'contains',
    value: 'spam',
    priority: 10
  },
  {
    name: '垃圾邮件·主题 viagra',
    field: 'subject',
    op: 'contains',
    value: 'viagra',
    priority: 15
  },
  {
    name: '垃圾邮件·主题 中奖',
    field: 'subject',
    op: 'contains',
    value: '中奖',
    priority: 20
  },
  {
    name: '垃圾邮件·主题 发票',
    field: 'subject',
    op: 'contains',
    value: '发票',
    priority: 25
  },
  {
    name: '垃圾邮件·正文 lottery',
    field: 'body',
    op: 'contains',
    value: 'lottery',
    priority: 30
  },
  {
    name: '垃圾邮件·正文 casino',
    field: 'body',
    op: 'contains',
    value: 'casino',
    priority: 35
  },
  {
    name: '垃圾邮件·正文 贷款',
    field: 'body',
    op: 'contains',
    value: '贷款',
    priority: 40
  },
  {
    name: '垃圾邮件·正文 博彩',
    field: 'body',
    op: 'contains',
    value: '博彩',
    priority: 45
  }
];

/** 把模板项展开成完整表单（与「新建过滤器」表单同形，供校验/提交复用）。 */
export function spamTemplateForm(rule) {
  return {
    ...defaultFilterForm(),
    name: rule.name,
    field: rule.field,
    header_name: '',
    case_sensitive: false,
    op: rule.op || 'contains',
    value: rule.value,
    action: 'move',
    target: SPAM_TEMPLATE_TARGET,
    priority: rule.priority,
    enabled: true
  };
}

/** 模板项对应的 `POST /api/filters` 请求体。 */
export function spamTemplatePayload(rule) {
  return filterPayload(spamTemplateForm(rule));
}
