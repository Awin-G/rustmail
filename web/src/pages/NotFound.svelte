<script>
  import { navigate } from '../lib/router.svelte.js';
</script>

<div class="card" style="padding:40px; text-align:center">
  <h1 style="margin-bottom:8px">页面不存在</h1>
  <p class="muted" style="margin-bottom:16px">路由 <span class="mono">#/unknown</span> 未匹配到管理页面。</p>
  <button class="btn primary" onclick={() => navigate('/')}>返回概览</button>
</div>
