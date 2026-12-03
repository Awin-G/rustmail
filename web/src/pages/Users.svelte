<script>
  import { onMount } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import Pagination from '../components/Pagination.svelte';
  import { api } from '../lib/api.js';
  import { auth } from '../lib/auth.svelte.js';
  import { formatBytes, formatRelative, formatTime, quotaTone } from '../lib/format.js';
  import { notify, notifyError } from '../lib/toast.svelte.js';

  let users = $state([]);
  let total = $state(0);
  let page = $state(1);
  let perPage = $state(50);
  let search = $state('');
  let enabledFilter = $state('');
  let loading = $state(true);
  let listError = $state('');

  let modal = $state(null); // create | edit | password | delete
  let selected = $state(null);
  let form = $state({});
  let formError = $state('');
  let submitting = $state(false);

  async function load() {
    loading = true;
    listError = '';
    try {
      const data = await api.users({
        q: search,
        enabled: enabledFilter === '' ? undefined : enabledFilter === 'true',
        page,
        per_page: perPage
      });
      users = data.items;
      total = data.total;
    } catch (err) {
      listError = err.message || '加载失败';
      notifyError(err);
    } finally {
      loading = false;
    }
  }

  function applySearch(event) {
    event.preventDefault();
    page = 1;
    load();
  }

  function openCreate() {
    form = {
      username: '',
      display_name: '',
      password: '',
      quota_mib: 1024,
      is_admin: false,
      enabled: true
    };
    formError = '';
    selected = null;
    modal = 'create';
  }

  function openEdit(user) {
    selected = user;
    form = {
      display_name: user.display_name || '',
      quota_mib: user.quota_mib,
      enabled: user.enabled,
      is_admin: user.is_admin
    };
    formError = '';
    modal = 'edit';
  }

  function openPassword(user) {
    selected = user;
    form = { password: '', confirm: '' };
    formError = '';
    modal = 'password';
  }

  function openDelete(user) {
    selected = user;
    formError = '';
    modal = 'delete';
  }

  function close() {
    modal = null;
    selected = null;
    submitting = false;
  }

  async function submitCreate() {
    formError = '';
    if (!form.username.trim()) {
      formError = '用户名不能为空';
      return;
    }
    if (form.password.length < 8) {
      formError = '密码至少 8 个字符';
      return;
    }
    submitting = true;
    try {
      await api.createUser({
        username: form.username.trim(),
        password: form.password,
        display_name: form.display_name.trim() || null,
        quota_mib: Number(form.quota_mib) || 1024,
        is_admin: !!form.is_admin,
        enabled: !!form.enabled
      });
      notify(`用户 ${form.username.trim().toLowerCase()} 已创建`);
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
    formError = '';
    submitting = true;
    try {
      await api.updateUser(selected.id, {
        display_name: form.display_name.trim() ? form.display_name.trim() : null,
        quota_mib: Number(form.quota_mib),
        enabled: !!form.enabled,
        is_admin: !!form.is_admin
      });
      notify('用户已更新');
      close();
      await load();
    } catch (err) {
      formError = err.message || '更新失败';
    } finally {
      submitting = false;
    }
  }

  async function submitPassword() {
    formError = '';
    if (form.password.length < 8) {
      formError = '密码至少 8 个字符';
      return;
    }
    if (form.password !== form.confirm) {
      formError = '两次输入的密码不一致';
      return;
    }
    submitting = true;
    try {
      await api.setPassword(selected.id, form.password);
      notify('密码已更新，该用户的所有会话已失效');
      close();
    } catch (err) {
      formError = err.message || '改密失败';
    } finally {
      submitting = false;
    }
  }

  async function confirmDelete() {
    submitting = true;
    try {
      await api.deleteUser(selected.id);
      notify(`用户 ${selected.username} 已删除`);
      close();
      await load();
    } catch (err) {
      formError = err.message || '删除失败';
    } finally {
      submitting = false;
    }
  }

  const isSelf = $derived(selected && auth.user && selected.id === auth.user.id);

  onMount(load);
</script>

<div class="page-head">
  <div>
    <h1>用户</h1>
    <p class="small muted">账号、配额与密码；删除用户会同时撤销其会话</p>
  </div>
  <span class="spacer"></span>
  <button class="btn primary" onclick={openCreate}>
    <Icon name="plus" size={14} /> 新建用户
  </button>
</div>

<div class="card">
  <div class="card-head">
    <form class="search" onsubmit={applySearch}>
      <Icon name="search" size={14} />
      <input placeholder="搜索用户名或展示名" bind:value={search} oninput={(e) => e.key === 'Enter' && applySearch(e)} />
    </form>
    <select style="width:auto" bind:value={enabledFilter} onchange={() => { page = 1; load(); }}>
      <option value="">全部状态</option>
      <option value="true">仅启用</option>
      <option value="false">仅禁用</option>
    </select>
    <span class="spacer"></span>
    <button class="btn sm" onclick={() => { page = 1; load(); }} disabled={loading}>
      <Icon name="refresh" size={13} /> 刷新
    </button>
  </div>

  {#if listError}
    <div class="card-body"><div class="error-box">{listError}</div></div>
  {/if}

  {#if loading && users.length === 0}
    <div class="loading"><div class="spinner"></div><span>加载用户…</span></div>
  {:else if users.length === 0}
    <div class="empty">没有匹配的用户</div>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>用户名</th>
            <th>展示名</th>
            <th>角色</th>
            <th>状态</th>
            <th style="min-width:150px">配额</th>
            <th>最近登录</th>
            <th class="right">操作</th>
          </tr>
        </thead>
        <tbody>
          {#each users as user (user.id)}
            <tr>
              <td>
                <div class="flex">
                  <span class="mono">{user.username}</span>
                  {#if auth.user && user.id === auth.user.id}
                    <span class="badge info plain">当前</span>
                  {/if}
                </div>
              </td>
              <td class="dim">{user.display_name || '—'}</td>
              <td>
                {#if user.is_admin}
                  <span class="badge info">管理员</span>
                {:else}
                  <span class="badge mute plain">普通用户</span>
                {/if}
              </td>
              <td>
                {#if user.enabled}
                  <span class="badge ok">启用</span>
                {:else}
                  <span class="badge bad">禁用</span>
                {/if}
              </td>
              <td>
                <div class="between small" style="margin-bottom:3px">
                  <span class="mono">{formatBytes(user.quota_used_bytes)}</span>
                  <span class="muted">/ {formatBytes(user.quota_mib * 1024 * 1024)}</span>
                </div>
                <div class="bar {quotaTone(user.quota_used_bytes, user.quota_mib * 1024 * 1024)}">
                  <span style={`width:${Math.min(100, (user.quota_used_bytes / Math.max(1, user.quota_mib * 1024 * 1024)) * 100).toFixed(1)}%`}></span>
                </div>
              </td>
              <td class="muted small nowrap">
                {user.last_login_at ? formatRelative(user.last_login_at) : '从未登录'}
              </td>
              <td class="right">
                <div class="row-actions">
                  <button class="btn sm" onclick={() => openEdit(user)} title="编辑"><Icon name="edit" size={13} /></button>
                  <button class="btn sm" onclick={() => openPassword(user)} title="改密">改密</button>
                  <button
                    class="btn sm danger"
                    onclick={() => openDelete(user)}
                    disabled={auth.user && user.id === auth.user.id}
                    title={auth.user && user.id === auth.user.id ? '不能删除当前账号' : '删除'}
                  ><Icon name="trash" size={13} /></button>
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

{#if modal === 'create'}
  <Modal title="新建用户" onclose={close}>
    <div class="field">
      <label for="nu-name">用户名</label>
      <input id="nu-name" bind:value={form.username} placeholder="alice（小写字母/数字/._-+）" autocomplete="off" />
      <span class="hint">会规范化为小写；登录名即邮箱本地部分。</span>
    </div>
    <div class="field">
      <label for="nu-display">展示名（可选）</label>
      <input id="nu-display" bind:value={form.display_name} placeholder="Alice Zhang" />
    </div>
    <div class="field">
      <label for="nu-pass">初始密码</label>
      <input id="nu-pass" type="password" bind:value={form.password} autocomplete="new-password" placeholder="至少 8 个字符" />
    </div>
    <div class="field">
      <label for="nu-quota">配额（MiB）</label>
      <input id="nu-quota" type="number" min="1" bind:value={form.quota_mib} />
    </div>
    <div class="flex">
      <label class="flex small"><input type="checkbox" bind:checked={form.is_admin} /> 管理员</label>
      <label class="flex small"><input type="checkbox" bind:checked={form.enabled} /> 启用</label>
    </div>
    {#if formError}<div class="error-box">{formError}</div>{/if}
    <div class="between mt-2">
      <button class="btn ghost" onclick={close}>取消</button>
      <button class="btn primary" onclick={submitCreate} disabled={submitting}>
        {submitting ? '创建中…' : '创建'}
      </button>
    </div>
  </Modal>
{:else if modal === 'edit'}
  <Modal title={`编辑用户 · ${selected?.username}`} onclose={close}>
    <div class="field">
      <label for="eu-display">展示名</label>
      <input id="eu-display" bind:value={form.display_name} placeholder="留空则清除" />
    </div>
    <div class="field">
      <label for="eu-quota">配额（MiB）</label>
      <input id="eu-quota" type="number" min="1" bind:value={form.quota_mib} />
      <span class="hint">当前已用 {formatBytes(selected?.quota_used_bytes || 0)}</span>
    </div>
    <div class="flex">
      <label class="flex small">
        <input type="checkbox" bind:checked={form.enabled} disabled={isSelf} /> 启用
      </label>
      <label class="flex small">
        <input type="checkbox" bind:checked={form.is_admin} disabled={isSelf} /> 管理员
      </label>
      {#if isSelf}<span class="hint">不能禁用或降级当前账号</span>{/if}
    </div>
    {#if formError}<div class="error-box">{formError}</div>{/if}
    <div class="between mt-2">
      <div class="tiny muted">创建于 {formatTime(selected?.created_at)}</div>
      <div class="flex">
        <button class="btn ghost" onclick={close}>取消</button>
        <button class="btn primary" onclick={submitEdit} disabled={submitting}>
          {submitting ? '保存中…' : '保存'}
        </button>
      </div>
    </div>
  </Modal>
{:else if modal === 'password'}
  <Modal title={`修改密码 · ${selected?.username}`} onclose={close}>
    <div class="field">
      <label for="pu-pass">新密码</label>
      <input id="pu-pass" type="password" bind:value={form.password} autocomplete="new-password" placeholder="至少 8 个字符" />
    </div>
    <div class="field">
      <label for="pu-confirm">确认新密码</label>
      <input id="pu-confirm" type="password" bind:value={form.confirm} autocomplete="new-password" />
    </div>
    <div class="hint">改密后该用户已签发的全部 Web 会话立即失效。</div>
    {#if formError}<div class="error-box">{formError}</div>{/if}
    <div class="between mt-2">
      <button class="btn ghost" onclick={close}>取消</button>
      <button class="btn primary" onclick={submitPassword} disabled={submitting}>
        {submitting ? '提交中…' : '更新密码'}
      </button>
    </div>
  </Modal>
{:else if modal === 'delete'}
  <Modal title="删除用户" onclose={close}>
    <p>确定删除用户 <strong class="mono">{selected?.username}</strong> 吗？</p>
    <p class="small muted">该操作会撤销此用户的全部会话；邮箱目录与邮件不在本操作范围内（按邮件策略单独处理）。</p>
    {#if formError}<div class="error-box">{formError}</div>{/if}
    <div class="between mt-2">
      <button class="btn ghost" onclick={close}>取消</button>
      <button class="btn danger" onclick={confirmDelete} disabled={submitting}>
        {submitting ? '删除中…' : '确认删除'}
      </button>
    </div>
  </Modal>
{/if}
