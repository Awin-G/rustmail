<script>
  import { onMount } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import Pagination from '../components/Pagination.svelte';
  import { api } from '../lib/api.js';
  import { auth } from '../lib/auth.svelte.js';
  import { formatTime } from '../lib/format.js';
  import {
    ACTIONS,
    ATTACHMENT_HINT,
    BODY_SCAN_HINT,
    FIELDS,
    actionLabel,
    actionNeedsTarget,
    actionTone,
    applyActionChange,
    applyFieldChange,
    defaultFilterForm,
    fieldLabel,
    fieldNeedsHeaderName,
    fieldSummary,
    filterPayload,
    formFromFilter,
    opLabel,
    opOptionsFor,
    optionsWithUnknown,
    targetHint,
    targetPlaceholder,
    validateFilterForm,
    valuePlaceholder
  } from '../lib/filterForm.js';
  import {
    SPAM_TEMPLATE,
    SPAM_TEMPLATE_NOTE,
    SPAM_TEMPLATE_TARGET,
    spamTemplatePayload
  } from '../lib/spam-template.js';
  import { notify, notifyError } from '../lib/toast.svelte.js';

  // 动作/字段/匹配方式与校验全部来自 lib/filterForm.js（纯函数，可单测）。
  // 双角色（`web-api.md` §9/§9.1）：
  // - 普通账号只有「我的过滤器」：`/api/filters`，契约不变；
  // - 管理员额外有「全局规则」标签页：`/api/admin/filters/global`，
  //   全局规则对所有账号生效、用户不可见也不可禁用，后端强制 `user=""`。
  // 另外提供「导入垃圾邮件规则模板」（模板见 lib/spam-template.js，预览后批量创建）。

  const isAdmin = $derived(!!auth.user?.is_admin);

  let tab = $state('mine'); // mine | global（global 仅管理员）
  let filters = $state([]);
  let total = $state(0);
  let page = $state(1);
  let perPage = $state(50);
  let loading = $state(true);
  let listError = $state('');

  let modal = $state(null); // create | edit | delete
  let selected = $state(null);
  let form = $state({});
  let formError = $state('');
  let submitting = $state(false);

  // 垃圾邮件模板导入
  let templateOpen = $state(false);
  let templateLoading = $state(false);
  let importing = $state(false);
  let templateError = $state('');
  let templateChecked = $state(SPAM_TEMPLATE.map(() => true));
  let existingNames = $state([]);
  const selectedCount = $derived(templateChecked.filter(Boolean).length);
  const duplicateCount = $derived(
    SPAM_TEMPLATE.filter((rule) => existingNames.includes(rule.name)).length
  );

  const isGlobal = $derived(tab === 'global');
  const pageTitle = $derived(isGlobal ? '全局规则' : isAdmin ? '过滤器' : '我的过滤器');
  const pageSubtitle = $derived(
    isGlobal
      ? '对所有账号生效、用户不可见也不可禁用；执行顺序在用户规则之前'
      : isAdmin
        ? '服务端收信规则，按优先级从低到高执行；只显示并管理当前登录账号名下的规则'
        : '只管理当前登录账号名下的收信规则，按优先级从低到高执行'
  );

  // 未知值（老数据）补一个"（未知）"选项，避免下拉框显示空白。
  const fieldOptions = $derived(optionsWithUnknown(FIELDS, form.field));
  const actionOptions = $derived(optionsWithUnknown(ACTIONS, form.action));
  const opOptions = $derived(optionsWithUnknown(opOptionsFor(form.field), form.op));

  async function load() {
    loading = true;
    listError = '';
    try {
      const query = { page, per_page: perPage };
      const data = isGlobal ? await api.globalFilters(query) : await api.filters(query);
      filters = data.items;
      total = data.total;
    } catch (err) {
      listError = err.message || '加载失败';
      notifyError(err);
    } finally {
      loading = false;
    }
  }

  function switchTab(next) {
    if (next === tab) return;
    if (next === 'global' && !isAdmin) return;
    tab = next;
    page = 1;
    filters = [];
    total = 0;
    load();
  }

  function openCreate() {
    form = defaultFilterForm();
    formError = '';
    selected = null;
    modal = 'create';
  }

  function openEdit(filter) {
    selected = filter;
    form = formFromFilter(filter);
    formError = '';
    modal = 'edit';
  }

  function openDelete(filter) {
    selected = filter;
    formError = '';
    modal = 'delete';
  }

  function close() {
    modal = null;
    selected = null;
    submitting = false;
  }

  function onFieldChange() {
    form = applyFieldChange(form);
  }

  function onActionChange() {
    form = applyActionChange(form);
  }

  async function submitCreate() {
    formError = validateFilterForm(form);
    if (formError) return;
    submitting = true;
    try {
      const payload = filterPayload(form);
      if (isGlobal) await api.createGlobalFilter(payload);
      else await api.createFilter(payload);
      notify(isGlobal ? '全局规则已创建' : '过滤器已创建');
      close();
      page = 1;
      await load();
    } catch (err) {
      formError = err.message || '创建失败';
    } finally {
      submitting = false;
    }
  }

  async function submitEdit() {
    formError = validateFilterForm(form);
    if (formError) return;
    submitting = true;
    try {
      const payload = filterPayload(form);
      if (isGlobal) await api.updateGlobalFilter(selected.id, payload);
      else await api.updateFilter(selected.id, payload);
      notify(isGlobal ? '全局规则已更新' : '过滤器已更新');
      close();
      await load();
    } catch (err) {
      formError = err.message || '更新失败';
    } finally {
      submitting = false;
    }
  }

  async function toggleEnabled(filter) {
    try {
      const updated = isGlobal
        ? await api.updateGlobalFilter(filter.id, { enabled: !filter.enabled })
        : await api.updateFilter(filter.id, { enabled: !filter.enabled });
      // 用服务端返回值刷新，避免本地状态与后端不一致。
      Object.assign(filter, updated);
      notify(updated.enabled ? '已启用' : '已停用');
    } catch (err) {
      notifyError(err);
    }
  }

  async function confirmDelete() {
    submitting = true;
    try {
      if (isGlobal) await api.deleteGlobalFilter(selected.id);
      else await api.deleteFilter(selected.id);
      notify(isGlobal ? '全局规则已删除' : '过滤器已删除');
      close();
      await load();
    } catch (err) {
      formError = err.message || '删除失败';
    } finally {
      submitting = false;
    }
  }

  // —— 垃圾邮件模板 ——

  /** 拉取当前账号的全部规则名（分页上限 200，循环直到取完），用于导入去重。 */
  async function loadExistingFilterNames() {
    const names = [];
    let nextPage = 1;
    for (;;) {
      const data = await api.filters({ page: nextPage, per_page: 200 });
      for (const rule of data.items) names.push(rule.name);
      const perPageSize = data.per_page || 200;
      if (nextPage * perPageSize >= Number(data.total || 0) || nextPage >= 50) break;
      nextPage += 1;
    }
    return names;
  }

  async function openTemplate() {
    templateOpen = true;
    templateError = '';
    templateLoading = true;
    importing = false;
    templateChecked = SPAM_TEMPLATE.map(() => true);
    existingNames = [];
    try {
      const names = await loadExistingFilterNames();
      existingNames = names;
    } catch (err) {
      templateError = err.message || '读取现有规则失败';
    } finally {
      templateLoading = false;
    }
  }

  function closeTemplate() {
    if (importing) return;
    templateOpen = false;
  }

  async function importTemplate() {
    if (importing || templateLoading) return;
    importing = true;
    templateError = '';
    const chosen = SPAM_TEMPLATE.filter((_, index) => templateChecked[index]);
    let created = 0;
    let skipped = 0;
    const failures = [];
    for (const rule of chosen) {
      if (existingNames.includes(rule.name)) {
        skipped += 1;
        continue;
      }
      try {
        await api.createFilter(spamTemplatePayload(rule));
        created += 1;
        existingNames = [...existingNames, rule.name];
      } catch (err) {
        failures.push(`${rule.name}：${err.message || '创建失败'}`);
      }
    }
    importing = false;

    if (failures.length) {
      templateError = `部分规则导入失败：${failures.slice(0, 3).join('；')}`;
    }
    if (created > 0) {
      page = 1;
      await load();
    }
    const parts = [`已导入 ${created} 条规则`];
    if (skipped > 0) parts.push(`跳过 ${skipped} 条同名规则`);
    if (failures.length) parts.push(`失败 ${failures.length} 条`);
    notify(parts.join('，'), failures.length ? 'bad' : 'ok', 6000);
    if (!failures.length) templateOpen = false;
  }

  onMount(load);
</script>

<div class="page-head">
  <div>
    <h1>{pageTitle}</h1>
    <p class="small muted">{pageSubtitle}</p>
  </div>
  <span class="spacer"></span>
  {#if isAdmin}
    <div class="tabs" role="tablist" aria-label="过滤器视图">
      <button
        class="tab"
        class:active={tab === 'mine'}
        role="tab"
        aria-selected={tab === 'mine'}
        onclick={() => switchTab('mine')}
      >我的规则</button>
      <button
        class="tab"
        class:active={tab === 'global'}
        role="tab"
        aria-selected={tab === 'global'}
        onclick={() => switchTab('global')}
      >全局规则</button>
    </div>
  {/if}
  {#if tab === 'mine'}
    <button class="btn" onclick={openTemplate}><Icon name="download" size={14} /> 导入垃圾邮件模板</button>
  {/if}
  <button class="btn primary" onclick={openCreate}>
    <Icon name="plus" size={14} /> {isGlobal ? '新建全局规则' : '新建规则'}
  </button>
</div>

<div class="card">
  <div class="card-head">
    <h2>{isGlobal ? '全局规则列表' : '规则列表'}</h2>
    {#if isGlobal}<span class="badge warn plain">全局 · 对所有账号生效</span>{/if}
    <span class="spacer"></span>
    <button class="btn sm" onclick={load} disabled={loading}><Icon name="refresh" size={13} /> 刷新</button>
  </div>

  {#if listError}
    <div class="card-body"><div class="error-box">{listError}</div></div>
  {/if}

  {#if loading && filters.length === 0}
    <div class="loading"><div class="spinner"></div><span>加载规则…</span></div>
  {:else if filters.length === 0}
    <div class="empty">{isGlobal ? '还没有全局规则' : '还没有过滤器规则'}</div>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>优先级</th>
            <th>名称</th>
            <th>匹配</th>
            <th>动作</th>
            <th class="right">命中</th>
            <th>状态</th>
            <th class="right">操作</th>
          </tr>
        </thead>
        <tbody>
          {#each filters as filter (filter.id)}
            <tr>
              <td class="mono small">{filter.priority}</td>
              <td>
                <div>{filter.name}</div>
                {#if isGlobal}
                  <div class="tiny muted">全局 · 对所有账号生效 · 创建于 {formatTime(filter.created_at, { seconds: false })}</div>
                {:else}
                  <div class="tiny muted">
                    归属 {filter.user} · 创建于 {formatTime(filter.created_at, { seconds: false })}
                  </div>
                {/if}
              </td>
              <td class="small">
                <span class="pill">{fieldSummary(filter)} {opLabel(filter.op)}</span>
                {#if filter.case_sensitive}
                  <span class="pill" title="区分大小写">Aa</span>
                {/if}
                <span class="mono dim" style="margin-left:6px">{filter.value}</span>
              </td>
              <td class="small">
                <span class="badge {actionTone(filter.action)}">{actionLabel(filter.action)}</span>
                {#if filter.target}<span class="mono dim" style="margin-left:6px">{filter.target}</span>{/if}
              </td>
              <td class="right mono small">{filter.hits}</td>
              <td>
                <button class="btn sm" class:primary={filter.enabled} onclick={() => toggleEnabled(filter)}>
                  {filter.enabled ? '启用' : '停用'}
                </button>
              </td>
              <td class="right">
                <div class="row-actions">
                  <button class="btn sm" onclick={() => openEdit(filter)}><Icon name="edit" size={13} /></button>
                  <button class="btn sm danger" onclick={() => openDelete(filter)}><Icon name="trash" size={13} /></button>
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <Pagination {total} {page} perPage={perPage} onchange={(next) => { page = next; load(); }} />
  {/if}
</div>

{#if modal === 'create' || modal === 'edit'}
  <Modal
    title={modal === 'create'
      ? isGlobal ? '新建全局规则' : '新建过滤器'
      : isGlobal ? '编辑全局规则' : '编辑过滤器'}
    wide
    onclose={close}
  >
    <div class="field">
      <label for="fl-name">名称</label>
      <input id="fl-name" bind:value={form.name} placeholder="例如：拦截明显垃圾邮件" />
    </div>
    <div class="grid half" style="gap:10px">
      <div class="field">
        <label for="fl-field">字段</label>
        <select id="fl-field" bind:value={form.field} onchange={onFieldChange}>
          {#each fieldOptions as [value, label]}<option value={value}>{label}</option>{/each}
        </select>
      </div>
      <div class="field">
        <label for="fl-op">匹配方式</label>
        <select id="fl-op" bind:value={form.op}>
          {#each opOptions as [value, label]}<option value={value}>{label}</option>{/each}
        </select>
      </div>
    </div>
    {#if fieldNeedsHeaderName(form.field)}
      <div class="field">
        <label for="fl-header">邮件头名</label>
        <input id="fl-header" bind:value={form.header_name} placeholder="例如 X-Spam / X-Mailer" />
        <span class="hint">只填头名；匹配值是头内容。头名大小写不敏感。</span>
      </div>
    {/if}
    <div class="field">
      <label for="fl-value">匹配值</label>
      <input
        id="fl-value"
        bind:value={form.value}
        inputmode={form.field === 'size' ? 'numeric' : undefined}
        placeholder={valuePlaceholder(form.field)}
      />
      {#if form.field === 'body'}
        <span class="hint">{BODY_SCAN_HINT}</span>
      {:else if form.field === 'attachment-name'}
        <span class="hint">{ATTACHMENT_HINT}</span>
      {:else if form.field === 'size'}
        <span class="hint">按邮件字节数比较，只支持“大于/小于”，值必须是非负整数。</span>
      {/if}
    </div>
    <div class="grid half" style="gap:10px">
      <div class="field">
        <label for="fl-action">动作</label>
        <select id="fl-action" bind:value={form.action} onchange={onActionChange}>
          {#each actionOptions as [value, label]}<option value={value}>{label}</option>{/each}
        </select>
      </div>
      <div class="field">
        <label for="fl-priority">优先级（0–1000）</label>
        <input id="fl-priority" type="number" min="0" max="1000" bind:value={form.priority} />
      </div>
    </div>
    <div class="field">
      <label for="fl-target">目标 {actionNeedsTarget(form.action) ? '（必填）' : '（该动作不使用）'}</label>
      <input
        id="fl-target"
        bind:value={form.target}
        disabled={!actionNeedsTarget(form.action)}
        placeholder={targetPlaceholder(form.action)}
      />
      <span class="hint">{targetHint(form.action)}</span>
    </div>
    <div class="stack" style="gap:6px">
      <label class="flex small"><input type="checkbox" bind:checked={form.case_sensitive} /> 区分大小写</label>
      <label class="flex small"><input type="checkbox" bind:checked={form.enabled} /> 启用</label>
    </div>
    {#if isGlobal}
      <div class="tiny muted">全局规则对所有账号生效，普通账号看不到也不能禁用；不显示归属账号。</div>
    {/if}
    {#if formError}<div class="error-box">{formError}</div>{/if}
    <div class="between mt-2">
      <button class="btn ghost" onclick={close}>取消</button>
      <button class="btn primary" onclick={modal === 'create' ? submitCreate : submitEdit} disabled={submitting}>
        {submitting ? '提交中…' : modal === 'create' ? '创建' : '保存'}
      </button>
    </div>
  </Modal>
{:else if modal === 'delete'}
  <Modal title={isGlobal ? '删除全局规则' : '删除过滤器'} onclose={close}>
    <p>确定删除规则 <strong>{selected?.name}</strong> 吗？</p>
    {#if isGlobal}
      <p class="small muted mt-2">全局规则对所有账号生效，删除后立即失效（无需重启投递服务）。</p>
    {/if}
    {#if formError}<div class="error-box">{formError}</div>{/if}
    <div class="between mt-2">
      <button class="btn ghost" onclick={close}>取消</button>
      <button class="btn danger" onclick={confirmDelete} disabled={submitting}>
        {submitting ? '删除中…' : '确认删除'}
      </button>
    </div>
  </Modal>
{/if}

{#if templateOpen}
  <Modal title="导入垃圾邮件规则模板" wide onclose={closeTemplate}>
    <p class="small muted">{SPAM_TEMPLATE_NOTE}</p>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th></th>
            <th>规则名</th>
            <th>匹配</th>
            <th>动作</th>
            <th class="right">优先级</th>
          </tr>
        </thead>
        <tbody>
          {#each SPAM_TEMPLATE as rule, index (rule.name)}
            <tr>
              <td>
                <input
                  type="checkbox"
                  bind:checked={templateChecked[index]}
                  disabled={templateLoading}
                  aria-label={`选择规则 ${rule.name}`}
                />
              </td>
              <td class="small">
                {rule.name}
                {#if existingNames.includes(rule.name)}<span class="pill tiny">已存在</span>{/if}
              </td>
              <td class="small">
                <span class="pill">{fieldLabel(rule.field)} {opLabel(rule.op)}</span>
                <span class="mono dim" style="margin-left:6px">{rule.value}</span>
              </td>
              <td class="small">
                <span class="badge info">{actionLabel('move')}</span>
                <span class="mono dim" style="margin-left:6px">{SPAM_TEMPLATE_TARGET}</span>
              </td>
              <td class="right mono small">{rule.priority}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    {#if templateLoading}
      <div class="tiny muted">正在检查现有规则名（重复的会自动跳过）…</div>
    {/if}
    {#if templateError}<div class="error-box">{templateError}</div>{/if}
    <div class="between mt-3">
      <span class="small muted">
        已选择 {selectedCount} 条{duplicateCount > 0 ? `，其中 ${duplicateCount} 条同名规则将自动跳过` : '，重复的规则会自动跳过'}
      </span>
      <div class="flex">
        <button class="btn ghost" onclick={closeTemplate} disabled={importing}>取消</button>
        <button
          class="btn primary"
          onclick={importTemplate}
          disabled={importing || templateLoading || selectedCount === 0}
        >
          {importing ? '导入中…' : `导入 ${selectedCount} 条规则`}
        </button>
      </div>
    </div>
  </Modal>
{/if}
