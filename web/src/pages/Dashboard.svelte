<script>
  import { onMount } from 'svelte';
  import StatCard from '../components/StatCard.svelte';
  import TrendChart from '../components/TrendChart.svelte';
  import Donut from '../components/Donut.svelte';
  import Icon from '../components/Icon.svelte';
  import { api } from '../lib/api.js';
  import {
    formatBytes,
    formatDuration,
    formatMs,
    formatNumber,
    formatPercent,
    formatRelative,
    formatTime
  } from '../lib/format.js';
  import { notifyError } from '../lib/toast.svelte.js';

  let stats = $state(null);
  let history = $state(null);
  let queue = $state(null);
  let audit = $state(null);
  let loading = $state(true);
  let error = $state('');
  let range = $state('1h');
  let refreshing = $state(false);

  const RANGES = [
    ['15m', '15 分钟'],
    ['1h', '1 小时'],
    ['6h', '6 小时'],
    ['24h', '24 小时']
  ];

  async function load({ silent = false } = {}) {
    if (!silent) loading = true;
    refreshing = true;
    error = '';
    try {
      const [s, h, q, a] = await Promise.all([
        api.stats(),
        api.history(range),
        api.queue({ page: 1, per_page: 5 }),
        api.audit({ page: 1, per_page: 6 })
      ]);
      stats = s;
      history = h;
      queue = q;
      audit = a;
    } catch (err) {
      error = err.message || '加载失败';
      notifyError(err);
    } finally {
      loading = false;
      refreshing = false;
    }
  }

  async function changeRange(next) {
    range = next;
    try {
      history = await api.history(next);
    } catch (err) {
      notifyError(err);
    }
  }

  onMount(() => {
    load();
    const timer = setInterval(() => load({ silent: true }), 30000);
    return () => clearInterval(timer);
  });

  const memoryPoints = $derived(
    (history?.points || []).map((point) => point.memory_rss_bytes / 1024 / 1024)
  );
  const queuePoints = $derived((history?.points || []).map((point) => point.queue_depth));
  const successPoints = $derived(
    (history?.points || []).map((point) => point.delivery_success_rate * 100)
  );
  const startLabel = $derived(history?.points?.length ? formatTime(history.points[0].ts, { seconds: false }) : '');
  const endLabel = $derived(
    history?.points?.length ? formatTime(history.points[history.points.length - 1].ts, { seconds: false }) : ''
  );

  const memoryPercent = $derived(
    stats ? Math.min(100, (stats.memory.rss_bytes / Math.max(1, stats.memory.soft_limit_bytes)) * 100) : 0
  );
  const memoryTone = $derived(memoryPercent >= 90 ? 'bad' : memoryPercent >= 70 ? 'warn' : '');
  const connectionSegments = $derived(
    stats
      ? [
          { label: 'SMTP 活动', value: stats.connections.smtp_active, color: 'var(--accent)' },
          { label: 'SMTP 空闲', value: stats.connections.smtp_idle, color: 'var(--info)' },
          { label: 'IMAP', value: stats.connections.imap_active, color: 'var(--success)' },
          { label: 'POP3', value: stats.connections.pop3_active, color: 'var(--warn)' }
        ]
      : []
  );

  function stateClass(state) {
    return state === 'failed' ? 'bad' : state === 'deferred' ? 'warn' : state === 'delivering' ? 'info' : 'mute';
  }

  function stateLabel(state) {
    return { queued: '排队中', deferred: '延迟', delivering: '投递中', failed: '失败' }[state] || state;
  }
</script>

<div class="page-head">
  <div>
    <h1>概览</h1>
    <p class="small muted">运行状态每 30 秒自动刷新</p>
  </div>
  <span class="spacer"></span>
  <div class="flex">
    <span class="muted small">{stats ? `采样于 ${formatTime(stats.sampled_at)}` : ''}</span>
    <button class="btn sm" onclick={() => load()} disabled={refreshing}>
      <Icon name="refresh" size={13} />
      {refreshing ? '刷新中' : '刷新'}
    </button>
  </div>
</div>

{#if error}
  <div class="error-box" role="alert" style="margin-bottom:14px">{error}</div>
{/if}

{#if loading && !stats}
  <div class="loading"><div class="spinner"></div><span>加载运行数据…</span></div>
{:else if stats}
  <div class="grid kpi">
    <StatCard
      label="常驻内存（RSS）"
      value={formatBytes(stats.memory.rss_bytes)}
      icon="server"
      tone={memoryTone}
      foot={`软上限 ${formatBytes(stats.memory.soft_limit_bytes)} · 硬上限 ${formatBytes(stats.memory.hard_limit_bytes)}`}
    >
      <div class="bar {memoryTone}"><span style={`width:${memoryPercent.toFixed(1)}%`}></span></div>
    </StatCard>
    <StatCard
      label="活动连接"
      value={formatNumber(stats.connections.total)}
      icon="users"
      foot={`SMTP ${stats.connections.smtp_active} 活动 / ${stats.connections.smtp_idle} 空闲 · IMAP ${stats.connections.imap_active}`}
    />
    <StatCard
      label="队列深度"
      value={formatNumber(stats.queue.depth)}
      icon="queue"
      tone={stats.queue.failed > 0 ? 'warn' : ''}
      foot={`延迟 ${stats.queue.deferred} · 失败 ${stats.queue.failed} · 最老 ${formatDuration(stats.queue.oldest_secs)}`}
    />
    <StatCard
      label="投递成功率"
      value={formatPercent(stats.delivery.success_rate)}
      icon="check"
      foot={`尝试 ${formatNumber(stats.delivery.attempts_total)} · P95 ${formatMs(stats.delivery.latency_p95_ms)}`}
    >
      <div class="bar"><span style={`width:${(stats.delivery.success_rate * 100).toFixed(1)}%`}></span></div>
    </StatCard>
  </div>

  <div class="grid two mt-3">
    <div class="card">
      <div class="card-head">
        <h2>内存与队列趋势</h2>
        <span class="spacer"></span>
        <div class="flex" role="group" aria-label="时间范围">
          {#each RANGES as [value, label]}
            <button
              class="btn sm"
              class:primary={range === value}
              onclick={() => changeRange(value)}
            >{label}</button>
          {/each}
        </div>
      </div>
      <div class="card-body">
        <div class="between small muted" style="margin-bottom:6px">
          <span>RSS（MiB，蓝色面积）与队列深度（绿色虚线）</span>
          <span class="mono">峰值 {memoryPoints.length ? Math.max(...memoryPoints).toFixed(1) : '—'} MiB</span>
        </div>
        <TrendChart
          points={memoryPoints}
          secondary={queuePoints}
          height={168}
          formatValue={(v) => `${Number(v).toFixed(1)} MiB`}
          {startLabel}
          {endLabel}
        />
      </div>
    </div>

    <div class="card">
      <div class="card-head"><h2>连接构成</h2></div>
      <div class="card-body">
        <Donut segments={connectionSegments} centerValue={String(stats.connections.total)} centerLabel="连接总数" />
        <div class="stack mt-3 small muted">
          <div class="between"><span>投递 P50</span><span class="mono">{formatMs(stats.delivery.latency_p50_ms)}</span></div>
          <div class="between"><span>投递 P95</span><span class="mono">{formatMs(stats.delivery.latency_p95_ms)}</span></div>
          <div class="between"><span>已存邮件</span><span class="mono">{formatNumber(stats.storage.messages)} 封 / {formatBytes(stats.storage.bytes)}</span></div>
        </div>
      </div>
    </div>
  </div>

  <div class="grid half mt-3">
    <div class="card">
      <div class="card-head">
        <h2>投递成功率</h2>
        <span class="spacer"></span>
        <span class="pill tiny">近 {RANGES.find(([v]) => v === range)?.[1]}</span>
      </div>
      <div class="card-body">
        <TrendChart
          points={successPoints}
          height={130}
          color="var(--success)"
          formatValue={(v) => `${Number(v).toFixed(1)}%`}
          {startLabel}
          {endLabel}
        />
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <h2>队列预览</h2>
        <span class="spacer"></span>
        <a href="#/queue" class="small">查看全部</a>
      </div>
      <div class="card-body flush">
        {#if queue && queue.items.length > 0}
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>收件人</th><th>状态</th><th class="right">尝试</th><th class="right">时间</th></tr>
              </thead>
              <tbody>
                {#each queue.items as item (item.id)}
                  <tr>
                    <td class="ellipsis" style="max-width:220px">{item.to}</td>
                    <td><span class="badge {stateClass(item.state)}">{stateLabel(item.state)}</span></td>
                    <td class="right mono">{item.attempts}</td>
                    <td class="right muted small nowrap">{formatRelative(item.created_at)}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {:else}
          <div class="empty">队列为空，所有邮件已投递</div>
        {/if}
      </div>
    </div>
  </div>

  <div class="card mt-3">
    <div class="card-head">
      <h2>最近审计</h2>
      <span class="spacer"></span>
      <a href="#/audit" class="small">查看全部</a>
    </div>
    <div class="card-body flush">
      {#if audit && audit.items.length > 0}
        <div class="table-wrap">
          <table>
            <thead>
              <tr><th>时间</th><th>操作者</th><th>动作</th><th>结果</th><th>来源 IP</th></tr>
            </thead>
            <tbody>
              {#each audit.items as entry (entry.id)}
                <tr>
                  <td class="nowrap muted small">{formatTime(entry.ts)}</td>
                  <td class="mono">{entry.actor}</td>
                  <td class="mono small">{entry.action}</td>
                  <td><span class="badge {entry.result === 'success' ? 'ok' : 'bad'}">{entry.result === 'success' ? '成功' : '失败'}</span></td>
                  <td class="mono small muted">{entry.peer_ip || '—'}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {:else}
        <div class="empty">暂无审计记录</div>
      {/if}
    </div>
  </div>
{/if}
