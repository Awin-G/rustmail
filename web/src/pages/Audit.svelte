<script>
  import { onMount } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import Pagination from '../components/Pagination.svelte';
  import { api } from '../lib/api.js';
  import { formatTime } from '../lib/format.js';
  import { notifyError } from '../lib/toast.svelte.js';

  let entries = $state([]);
  let total = $state(0);
  let page = $state(1);
  let perPage = $state(50);
  let actor = $state('');
  let action = $state('');
  let result = $state('');
  let loading = $state(true);
  let listError = $state('');

  async function load() {
    loading = true;
    listError = '';
    try {
      const data = await api.audit({
        actor: actor.trim() || undefined,
        action: action.trim() || undefined,
        result: result || undefined,
        page,
        per_page: perPage
      });
      entries = data.items;
      total = data.total;
    } catch (err) {
      listError = err.message || '加载失败';
      notifyError(err);
    } finally {
      loading = false;
    }
  }

  function reset() {
    actor = '';
    action = '';
    result = '';
    page = 1;
    load();
  }

  function submitFilters(event) {
    event.preventDefault();
    page = 1;
    load();
  }

  onMount(load);
</script>

<div class="page-head">
  <div>
    <h1>审计日志</h1>
    <p class="small muted">登录、用户/域名/队列/过滤器变更均记录操作者与来源 IP</p>
  </div>
  <span class="spacer"></span>
  <button class="btn sm" onclick={load} disabled={loading}><Icon name="refresh" size={13} /> 刷新</button>
</div>

<div class="card">
  <div class="card-head">
    <form class="flex" onsubmit={submitFilters} style="flex-wrap:wrap">
      <input style="width:150px" placeholder="操作者" bind:value={actor} />
      <input style="width:170px" placeholder="动作（如 login）" bind:value={action} />
      <select style="width:130px" bind:value={result}>
        <option value="">全部结果</option>
        <option value="success">成功</option>
        <option value="failure">失败</option>
      </select>
      <button class="btn sm primary" type="submit">筛选</button>
      <button class="btn sm ghost" type="button" onclick={reset}>重置</button>
    </form>
  </div>

  {#if listError}
    <div class="card-body"><div class="error-box">{listError}</div></div>
  {/if}

  {#if loading && entries.length === 0}
    <div class="loading"><div class="spinner"></div><span>加载审计日志…</span></div>
  {:else if entries.length === 0}
    <div class="empty">没有匹配的审计记录</div>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>时间</th>
            <th>操作者</th>
            <th>动作</th>
            <th>目标</th>
            <th>结果</th>
            <th>来源 IP</th>
            <th>详情</th>
          </tr>
        </thead>
        <tbody>
          {#each entries as entry (entry.id)}
            <tr>
              <td class="mono small nowrap">{formatTime(entry.ts)}</td>
              <td class="mono">{entry.actor}</td>
              <td class="mono small">{entry.action}</td>
              <td class="mono small dim ellipsis" style="max-width:180px">{entry.target || '—'}</td>
              <td>
                {#if entry.result === 'success'}
                  <span class="badge ok">成功</span>
                {:else}
                  <span class="badge bad">失败</span>
                {/if}
              </td>
              <td class="mono small muted">{entry.peer_ip || '—'}</td>
              <td class="small dim ellipsis" style="max-width:320px" title={entry.detail || ''}>{entry.detail || '—'}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <Pagination {total} {page} perPage={perPage} onchange={(next) => { page = next; load(); }} />
  {/if}
</div>
