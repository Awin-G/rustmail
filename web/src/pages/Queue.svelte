<script>
  import { onMount } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import Pagination from '../components/Pagination.svelte';
  import { api } from '../lib/api.js';
  import { formatBytes, formatRelative, formatTime } from '../lib/format.js';
  import { notify, notifyError } from '../lib/toast.svelte.js';

  const STATES = [
    ['', '全部'],
    ['queued', '排队中'],
    ['deferred', '延迟'],
    ['delivering', '投递中'],
    ['failed', '失败']
  ];

  let items = $state([]);
  let total = $state(0);
  let page = $state(1);
  let perPage = $state(50);
  let stateFilter = $state('');
  let search = $state('');
  let loading = $state(true);
  let listError = $state('');

  let modal = $state(null); // retry | delete
  let selected = $state(null);
  let submitting = $state(false);
  let modalError = $state('');

  async function load() {
    loading = true;
    listError = '';
    try {
      const data = await api.queue({
        state: stateFilter || undefined,
        q: search,
        page,
        per_page: perPage
      });
      items = data.items;
      total = data.total;
    } catch (err) {
      listError = err.message || '加载失败';
      notifyError(err);
    } finally {
      loading = false;
    }
  }

  function setStateFilter(value) {
    stateFilter = value;
    page = 1;
    load();
  }

  function submitSearch(event) {
    event.preventDefault();
    page = 1;
    load();
  }

  function openRetry(item) {
    selected = item;
    modalError = '';
    modal = 'retry';
  }

  function openDelete(item) {
    selected = item;
    modalError = '';
    modal = 'delete';
  }

  function close() {
    modal = null;
    selected = null;
    submitting = false;
  }

  async function confirmRetry() {
    submitting = true;
    try {
      await api.retryQueue(selected.id);
      notify('已重新入队，下一次投递将立即尝试');
      close();
      await load();
    } catch (err) {
      modalError = err.message || '重投失败';
    } finally {
      submitting = false;
    }
  }

  async function confirmDelete() {
    submitting = true;
    try {
      await api.deleteQueue(selected.id);
      notify('队列项已删除');
      close();
      await load();
    } catch (err) {
      modalError = err.message || '删除失败';
    } finally {
      submitting = false;
    }
  }

  function stateBadge(item) {
    return { queued: 'mute', deferred: 'warn', delivering: 'info', failed: 'bad' }[item.state] || 'mute';
  }

  const stateLabels = { queued: '排队中', deferred: '延迟', delivering: '投递中', failed: '失败' };

  onMount(load);
</script>

<div class="page-head">
  <div>
    <h1>队列</h1>
    <p class="small muted">出站投递：查看、人工重投、删除；操作会写入审计日志</p>
  </div>
  <span class="spacer"></span>
  <button class="btn sm" onclick={load} disabled={loading}><Icon name="refresh" size={13} /> 刷新</button>
</div>

<div class="card">
  <div class="card-head">
    <div class="flex" role="group" aria-label="状态筛选">
      {#each STATES as [value, label]}
        <button class="btn sm" class:primary={stateFilter === value} onclick={() => setStateFilter(value)}>
          {label}
        </button>
      {/each}
    </div>
    <span class="spacer"></span>
    <form class="search" onsubmit={submitSearch}>
      <Icon name="search" size={14} />
      <input placeholder="发件人 / 收件人 / 主题" bind:value={search} />
    </form>
  </div>

  {#if listError}
    <div class="card-body"><div class="error-box">{listError}</div></div>
  {/if}

  {#if loading && items.length === 0}
    <div class="loading"><div class="spinner"></div><span>加载队列…</span></div>
  {:else if items.length === 0}
    <div class="empty">队列为空</div>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>收件人</th>
            <th>发件人</th>
            <th>主题</th>
            <th class="right">大小</th>
            <th class="right">尝试</th>
            <th>状态</th>
            <th>下次尝试</th>
            <th class="right">操作</th>
          </tr>
        </thead>
        <tbody>
          {#each items as item (item.id)}
            <tr>
              <td>
                <div class="mono ellipsis" style="max-width:230px">{item.to}</div>
                {#if item.last_error}
                  <div class="tiny muted ellipsis" style="max-width:230px" title={item.last_error}>{item.last_error}</div>
                {/if}
              </td>
              <td class="mono small dim ellipsis" style="max-width:180px">{item.from}</td>
              <td class="ellipsis" style="max-width:220px">{item.subject || '—'}</td>
              <td class="right mono small">{formatBytes(item.size_bytes)}</td>
              <td class="right mono small">{item.attempts}</td>
              <td><span class="badge {stateBadge(item)}">{stateLabels[item.state] || item.state}</span></td>
              <td class="small nowrap muted">
                {item.next_attempt_at ? formatRelative(item.next_attempt_at) : '立即'}
              </td>
              <td class="right">
                <div class="row-actions">
                  <button class="btn sm" onclick={() => openRetry(item)} title="立即重投">
                    <Icon name="refresh" size={13} /> 重投
                  </button>
                  <button class="btn sm danger" onclick={() => openDelete(item)} title="删除">
                    <Icon name="trash" size={13} />
                  </button>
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

{#if modal === 'retry'}
  <Modal title="人工重投" onclose={close}>
    <p>立即重投 <span class="mono">{selected?.to}</span>？</p>
    <div class="stack small muted">
      <div class="between"><span>队列项</span><span class="mono">{selected?.id}</span></div>
      <div class="between"><span>已尝试</span><span class="mono">{selected?.attempts} 次</span></div>
      <div class="between"><span>入队时间</span><span class="mono">{formatTime(selected?.created_at)}</span></div>
      {#if selected?.last_error}
        <div class="between"><span>上次错误</span><span class="mono ellipsis" style="max-width:240px">{selected.last_error}</span></div>
      {/if}
    </div>
    {#if modalError}<div class="error-box">{modalError}</div>{/if}
    <div class="between mt-2">
      <button class="btn ghost" onclick={close}>取消</button>
      <button class="btn primary" onclick={confirmRetry} disabled={submitting}>
        {submitting ? '提交中…' : '立即重投'}
      </button>
    </div>
  </Modal>
{:else if modal === 'delete'}
  <Modal title="删除队列项" onclose={close}>
    <p>删除 <span class="mono">{selected?.to}</span> 的待投邮件？</p>
    <p class="small" style="color:var(--warn)">删除后不会投递也不会退信，请确认这是预期操作。</p>
    {#if modalError}<div class="error-box">{modalError}</div>{/if}
    <div class="between mt-2">
      <button class="btn ghost" onclick={close}>取消</button>
      <button class="btn danger" onclick={confirmDelete} disabled={submitting}>
        {submitting ? '删除中…' : '确认删除'}
      </button>
    </div>
  </Modal>
{/if}
