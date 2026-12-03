<script>
  import { onMount } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import { api } from '../lib/api.js';
  import { formatTime } from '../lib/format.js';
  import { notify, notifyError } from '../lib/toast.svelte.js';

  let domains = $state([]);
  let loading = $state(true);
  let error = $state('');
  let byodName = $state('');
  let byodBusy = $state(false);
  let byodMessage = $state('');

  async function load() {
    loading = true;
    error = '';
    try {
      domains = await api.domains();
    } catch (err) {
      error = err.message || '加载失败';
      notifyError(err);
    } finally {
      loading = false;
    }
  }

  async function requestByod() {
    if (!byodName.trim()) return;
    byodBusy = true;
    byodMessage = '';
    try {
      await api.post('/domains', { name: byodName.trim() });
      byodMessage = '域名已提交';
      notify('域名已提交');
      byodName = '';
      await load();
    } catch (err) {
      byodMessage = `${err.message}（HTTP ${err.status || '—'}）`;
    } finally {
      byodBusy = false;
    }
  }

  function statusBadge(status) {
    return { active: 'ok', pending: 'warn', unverified: 'bad', planned: 'mute' }[status] || 'mute';
  }

  function statusLabel(status) {
    return { active: '生效中', pending: '待验证', unverified: '未验证', planned: '规划中' }[status] || status;
  }

  onMount(load);
</script>

<div class="page-head">
  <div>
    <h1>域名</h1>
    <p class="small muted">内置域来自配置 <span class="mono">server.domains</span>，只读；自带域名（BYOD）仅预留接口</p>
  </div>
  <span class="spacer"></span>
  <button class="btn sm" onclick={load} disabled={loading}><Icon name="refresh" size={13} /> 刷新</button>
</div>

{#if error}
  <div class="error-box" style="margin-bottom:14px">{error}</div>
{/if}

{#if loading && domains.length === 0}
  <div class="loading"><div class="spinner"></div><span>加载域名…</span></div>
{:else}
  <div class="grid half">
    {#each domains as domain (domain.name)}
      <div class="card">
        <div class="card-head">
          <Icon name="globe" size={15} />
          <h2 class="mono">{domain.name}</h2>
          {#if domain.is_primary}<span class="badge info plain">主域</span>{/if}
          <span class="spacer"></span>
          <span class="badge {statusBadge(domain.status)}">{statusLabel(domain.status)}</span>
        </div>
        <div class="card-body">
          <div class="stack small">
            <div class="between">
              <span class="muted">来源</span>
              <span>{domain.kind === 'builtin' ? '配置内置（只读）' : '用户自带（BYOD）'}</span>
            </div>
            <div class="between">
              <span class="muted">DKIM</span>
              <span class="mono">
                {domain.dkim_selector ? `${domain.dkim_selector}` : '未配置'}
                {#if domain.dkim_present}<span class="badge ok plain" style="margin-left:6px">已签名</span>{/if}
              </span>
            </div>
            <div class="between">
              <span class="muted">创建时间</span>
              <span class="mono">{formatTime(domain.created_at, { seconds: false })}</span>
            </div>
            {#if domain.note}
              <p class="muted tiny" style="margin-top:4px">{domain.note}</p>
            {/if}
          </div>
        </div>
      </div>
    {/each}
  </div>

  <div class="card mt-3">
    <div class="card-head">
      <Icon name="plus" size={15} />
      <h2>自带域名（BYOD）</h2>
      <span class="spacer"></span>
      <span class="badge mute">MVP 未启用</span>
    </div>
    <div class="card-body">
      <p class="small dim" style="margin-bottom:10px">
        架构已按多域建模（D18/D20），新增域名的写入接口已定义但返回 <span class="mono">501 not_implemented</span>；
        启用后需自动生成 SPF / DKIM / DMARC / MTA-STS 记录。
      </p>
      <div class="flex" style="max-width:520px">
        <input placeholder="example.org" bind:value={byodName} disabled={byodBusy} />
        <button class="btn" onclick={requestByod} disabled={byodBusy || !byodName.trim()}>
          {byodBusy ? '提交中…' : '申请'}
        </button>
      </div>
      {#if byodMessage}
        <div class="small muted mt-2"><span class="mono">API:</span> {byodMessage}</div>
      {/if}
    </div>
  </div>
{/if}
