<script>
  import { onMount } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import { api } from '../lib/api.js';
  import { byodErrorText } from '../lib/byod.js';
  import { formatTime } from '../lib/format.js';
  import { notify, notifyError } from '../lib/toast.svelte.js';

  // 管理员：自带域名（BYOD）审批（`/api/admin/domains*`，`admin_domains.rs`）。
  // 列表只含 `pending_approval`（TXT 已校验通过）；批准立即生效（收信/发信/签名），
  // 驳回必须填原因（1–512 字节，展示给用户）。

  let items = $state([]);
  let loading = $state(true);
  let error = $state('');
  let busyId = $state('');

  let rejectTarget = $state(null);
  let reason = $state('');
  let rejectError = $state('');
  let rejecting = $state(false);

  async function load() {
    loading = true;
    error = '';
    try {
      const data = await api.pendingDomains();
      items = data.items || [];
    } catch (err) {
      error = byodErrorText(err);
      if (err?.code !== 'not_implemented') notifyError(err);
    } finally {
      loading = false;
    }
  }

  async function approve(item) {
    if (busyId) return;
    busyId = item.id;
    try {
      await api.approveDomain(item.id);
      notify(`已批准 ${item.domain}（对 ${item.username} 立即生效）`);
      await load();
    } catch (err) {
      notifyError(err);
    } finally {
      busyId = '';
    }
  }

  function openReject(item) {
    rejectTarget = item;
    reason = '';
    rejectError = '';
  }

  async function submitReject() {
    if (!rejectTarget) return;
    const value = reason.trim();
    if (!value) {
      rejectError = '请填写驳回原因（会展示给申请人）';
      return;
    }
    if (new TextEncoder().encode(value).length > 512) {
      rejectError = '驳回原因不能超过 512 字节';
      return;
    }
    rejecting = true;
    rejectError = '';
    try {
      const domain = rejectTarget.domain;
      await api.rejectDomain(rejectTarget.id, value);
      rejectTarget = null;
      notify(`已驳回 ${domain}`);
      await load();
    } catch (err) {
      rejectError = byodErrorText(err);
    } finally {
      rejecting = false;
    }
  }

  onMount(load);
</script>

<div class="page-head">
  <div>
    <h1>域名审批</h1>
    <p class="small muted">
      自带域名（BYOD）通过 TXT 校验后的待审批列表；批准后立即生效（收信/发信/独立 DKIM 签名）
    </p>
  </div>
  <span class="spacer"></span>
  <button class="btn" onclick={load} disabled={loading}>
    <Icon name="refresh" size={13} /> {loading ? '刷新中' : '刷新'}
  </button>
</div>

<div class="card">
  <div class="card-head">
    <Icon name="shield" size={14} />
    <h2>待审批域名</h2>
    <span class="spacer"></span>
    <span class="tiny muted">共 {items.length} 条</span>
  </div>

  {#if error}
    <div class="card-body"><div class="error-box">{error}</div></div>
  {:else if loading && items.length === 0}
    <div class="loading"><div class="spinner"></div><span>加载待审批域名…</span></div>
  {:else if items.length === 0}
    <div class="empty">暂无待审批域名</div>
  {:else}
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>域名</th>
            <th>申请人</th>
            <th>TXT 校验记录</th>
            <th>提交时间</th>
            <th class="right">操作</th>
          </tr>
        </thead>
        <tbody>
          {#each items as item (item.id)}
            <tr>
              <td>
                <div class="mono">{item.domain}</div>
                <div class="tiny muted">状态 {item.status}</div>
              </td>
              <td class="mono small">{item.username}</td>
              <td class="small">
                <div class="mono nowrap">{item.verify_name}</div>
                <div class="mono tiny muted ellipsis" style="max-width:260px" title={item.verify_token}>
                  {item.verify_token}
                </div>
              </td>
              <td class="nowrap muted small">{formatTime(item.created_at)}</td>
              <td class="right">
                <div class="row-actions">
                  <button class="btn sm primary" onclick={() => approve(item)} disabled={!!busyId}>
                    <Icon name="check" size={13} />
                    {busyId === item.id ? '批准中…' : '批准'}
                  </button>
                  <button class="btn sm danger" onclick={() => openReject(item)} disabled={!!busyId}>
                    <Icon name="x" size={13} /> 驳回
                  </button>
                </div>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
    <div class="tiny muted" style="padding:10px 14px">
      批准前可自行用 <span class="mono">dig TXT {items[0]?.verify_name || '<verify-name>'}</span> 复核 TXT 是否仍然存在；
      驳回原因会展示给申请人，用户删除后可以重新提交。
    </div>
  {/if}
</div>

{#if rejectTarget}
  <Modal title="驳回自有域名" onclose={() => (rejectTarget = null)}>
    <p>
      确定驳回 <strong class="mono">{rejectTarget.domain}</strong>（申请人
      <span class="mono">{rejectTarget.username}</span>）吗？
    </p>
    <div class="field">
      <label for="domain-reject-reason">驳回原因（1–512 字节，会展示给申请人）</label>
      <textarea
        id="domain-reject-reason"
        rows="3"
        bind:value={reason}
        placeholder="例如：TXT 记录未配置或与域名所有权不符"
      ></textarea>
      <span class="hint">用户删除该域名后可以修改 DNS 重新提交。</span>
    </div>
    {#if rejectError}<div class="error-box">{rejectError}</div>{/if}
    <div class="between mt-2">
      <button class="btn ghost" onclick={() => (rejectTarget = null)} disabled={rejecting}>取消</button>
      <button class="btn danger" onclick={submitReject} disabled={rejecting}>
        {rejecting ? '驳回中…' : '确认驳回'}
      </button>
    </div>
  </Modal>
{/if}
