<script>
  import { onMount } from 'svelte';
  import { auth, bootSession } from './lib/auth.svelte.js';
  import { router, sync, navigate } from './lib/router.svelte.js';
  import { homePath, isPathAllowed } from './lib/roles.js';
  import Shell from './components/Shell.svelte';
  import ToastHost from './components/ToastHost.svelte';
  import Login from './pages/Login.svelte';
  import Dashboard from './pages/Dashboard.svelte';
  import Mailbox from './pages/Mailbox.svelte';
  import Users from './pages/Users.svelte';
  import Domains from './pages/Domains.svelte';
  import DomainApprovals from './pages/DomainApprovals.svelte';
  import Aliases from './pages/Aliases.svelte';
  import Queue from './pages/Queue.svelte';
  import Audit from './pages/Audit.svelte';
  import Filters from './pages/Filters.svelte';
  import NotFound from './pages/NotFound.svelte';

  const pages = {
    '/': Dashboard,
    '/me': Mailbox,
    '/users': Users,
    '/domains': Domains,
    '/domain-approvals': DomainApprovals,
    '/aliases': Aliases,
    '/queue': Queue,
    '/audit': Audit,
    '/filters': Filters
  };

  // 动态页面组件：必须在 runes 的 $derived 里，{@const} 在块内只求值一次，
  // 路由切换后不会重新渲染（真实浏览器测试暴露过这个坑）。
  // 普通账号访问仅管理员页面时直接渲染「我的邮箱」，避免管理页先发一轮 403 请求；
  // hash 本身由下面的 $effect 纠正。
  const Page = $derived.by(() => {
    if (auth.user && !isPathAllowed(router.path, auth.user.is_admin)) return Mailbox;
    return pages[router.path] || NotFound;
  });

  onMount(() => {
    sync();
    bootSession().then(() => {
      if (auth.user && !isPathAllowed(router.path, auth.user.is_admin)) {
        navigate(homePath(auth.user.is_admin));
      }
    });
  });

  // 会话恢复后 / 登录后 / 手改 hash 后：把控制台路径纠正为当前角色允许的落地页。
  $effect(() => {
    if (!auth.ready || !auth.user) return;
    if (!isPathAllowed(router.path, auth.user.is_admin)) {
      navigate(homePath(auth.user.is_admin));
    }
  });
</script>

{#if !auth.ready}
  <div class="login-wrap">
    <div class="loading">
      <div class="spinner"></div>
      <span>正在恢复会话…</span>
    </div>
  </div>
{:else if !auth.user}
  <Login />
{:else}
  <Shell>
    <Page />
  </Shell>
{/if}

<ToastHost />
