<script>
  import { onMount } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import Pagination from '../components/Pagination.svelte';
  import { api } from '../lib/api.js';
  import { formatTime } from '../lib/format.js';
  import { notify, notifyError } from '../lib/toast.svelte.js';

  let aliases = $state([]);
  let total = $state(0);
  let page = $state(1);
  let perPage = $state(50);
  let search = $state('');
  let loading = $state(true);
  let listError = $state('');

  let modal = $state(null); // create | delete
  let selected = $state(null);
  let form = $state({ address: '', target: '', enabled: true });
  let formError = $state('');
  let submitting = $state(false);

  async function load() {
    loading = true;
    listError = '';
    try {
      const data = await api.aliases({ q: search, page, per_page: perPage });
      aliases = data.items;
      total = data.total;
    } catch (err) {
      listError = err.message || '加载失败';
      notifyError(err);
    } finally {
      loading = false;
    }
  }

  function openCreate() {
    form = { address: '', target: '', enabled: true };
    formError = '';
    modal = 'create';
  }

  function openDelete(alias) {
    selected = alias;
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
    submitting = true;
    try {
      await api.createAlias({
        address: form.address.trim(),
        target: form.target.trim(),
        enabled: !!form.enabled
      });
      notify(`别名 ${form.address.trim()} 已创建`);
      close();
      page = 1;
      await load();
    } catch (err) {
      formError = err.message || '创建失败';
    } finally {
      submitting = false;
    }
  }

  async function confirmDelete() {
    submitting = true;
    try {
      await api.deleteAlias(selected.id);
      notify(`别名 ${selected.address} 已删除`);
      close();
      await load();
    } catch (err) {
      formError = err.message || '删除失败';
    } finally {
      submitting = false;
    }
  }

  function submitSearch(event) {
    event.preventDefault();
    page = 1;
    load();
  }

  onMount(load);
</script>

<div class="page-head">
  <div>
    <h1>别名</h1>
    <p class="small muted">本地地址映射：同一账号可在所有内置域下寻址（D19）</p>
  </div>
  <span class="spacer"></span>
  <button class="btn primary" onclick={openCreate}><Icon name="plus" size={14} /> 新建别名</button>
</div>

<div class="card">
  <div class="card-head">
    <form class="search" onsubmit={submitSearch}>
      <Icon name="search" size={14} />
      <input placeholder="搜索地址或目标" bind:value={search} />
    </form>
    <span class="spacer"></span>
    <button class="btn sm" onclick={load} disabled={loading}><Icon name="refresh" size={13} /> 刷新</button>
  </div>

  {#if listError}
    <div class="card-body"><div class="error-box">{listError}</div></div>
  {/if}

  {#if loading && aliases.length === 0}
    <div class="loading"><div class="spinner"></div><span>加载别名…</span></div>
  {:else if aliases.length === 0}
    <div class="empty">还没有别名</div>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>地址</th><th>目标</th><th>状态</th><th>创建时间</th><th class="right">操作</th></tr>
        </thead>
        <tbody>
          {#each aliases as alias (alias.id)}
            <tr>
              <td class="mono">{alias.address}</td>
              <td class="mono dim">{alias.target}</td>
              <td>
                {#if alias.enabled}<span class="badge ok">启用</span>
                {:else}<span class="badge mute">停用</span>{/if}
              </td>
              <td class="muted small nowrap">{formatTime(alias.created_at, { seconds: false })}</td>
              <td class="right">
                <div class="row-actions">
                  <button class="btn sm danger" onclick={() => openDelete(alias)}><Icon name="trash" size={13} /></button>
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
  <Modal title="新建别名" onclose={close}>
    <div class="field">
      <label for="al-address">收件地址</label>
      <input id="al-address" bind:value={form.address} placeholder="postmaster@example.com" />
      <span class="hint">域名必须是本机已配置的域。</span>
    </div>
    <div class="field">
      <label for="al-target">投递目标</label>
      <input id="al-target" bind:value={form.target} placeholder="admin 或 admin@example.com" />
      <span class="hint">本地用户名或完整邮件地址。</span>
    </div>
    <label class="flex small"><input type="checkbox" bind:checked={form.enabled} /> 启用</label>
    {#if formError}<div class="error-box">{formError}</div>{/if}
    <div class="between mt-2">
      <button class="btn ghost" onclick={close}>取消</button>
      <button class="btn primary" onclick={submitCreate} disabled={submitting}>
        {submitting ? '创建中…' : '创建'}
      </button>
    </div>
  </Modal>
{:else if modal === 'delete'}
  <Modal title="删除别名" onclose={close}>
    <p>确定删除 <strong class="mono">{selected?.address}</strong> → <span class="mono">{selected?.target}</span> 吗？</p>
    {#if formError}<div class="error-box">{formError}</div>{/if}
    <div class="between mt-2">
      <button class="btn ghost" onclick={close}>取消</button>
      <button class="btn danger" onclick={confirmDelete} disabled={submitting}>
        {submitting ? '删除中…' : '确认删除'}
      </button>
    </div>
  </Modal>
{/if}
