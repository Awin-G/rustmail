<script>
  let { total = 0, page = 1, perPage = 50, onchange = () => {} } = $props();

  const pages = $derived(Math.max(1, Math.ceil(total / Math.max(1, perPage))));
  const from = $derived(total === 0 ? 0 : (page - 1) * perPage + 1);
  const to = $derived(Math.min(total, page * perPage));
</script>

<div class="pager">
  <span class="small muted">第 {from}–{to} 条，共 {total} 条</span>
  <span class="spacer"></span>
  <button class="btn sm" disabled={page <= 1} onclick={() => onchange(page - 1)}>上一页</button>
  <span class="small">{page} / {pages}</span>
  <button class="btn sm" disabled={page >= pages} onclick={() => onchange(page + 1)}>下一页</button>
</div>
