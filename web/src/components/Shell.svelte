<script>
  import Icon from './Icon.svelte';
  import { routesFor, router, navigate } from '../lib/router.svelte.js';
  import { auth, logout } from '../lib/auth.svelte.js';
  import { theme, toggleTheme } from '../lib/theme.svelte.js';
  import { notify } from '../lib/toast.svelte.js';

  let { children } = $props();

  const titles = {
    '/': ['概览', '系统状态、队列与投递健康度'],
    '/me': ['我的邮箱', '账号自助：档案、密码、配额与邮件客户端配置'],
    '/users': ['用户', '账号、配额与密码'],
    '/domains': ['域名', '本机内置收信域（只读）'],
    '/domain-approvals': ['域名审批', '自带域名（BYOD）TXT 校验通过后的待审批列表'],
    '/aliases': ['别名', '本地地址映射'],
    '/queue': ['队列', '出站投递重试与清理'],
    '/audit': ['审计日志', '登录、配置与队列人工操作'],
    '/filters': ['过滤器', '服务端收信规则']
  };

  // 双角色导航：普通账号只看到「我的邮箱」和「我的过滤器」。
  const isAdmin = $derived(!!auth.user?.is_admin);
  const navItems = $derived(routesFor(isAdmin));
  const meta = $derived(
    router.path === '/filters' && !isAdmin
      ? ['我的过滤器', '当前登录账号名下的收信规则']
      : titles[router.path] || ['rustmail', '管理面板']
  );

  let signingOut = $state(false);

  async function onLogout() {
    signingOut = true;
    try {
      await logout();
      notify('已退出登录');
      navigate('/');
    } catch (error) {
      notify(error.message || '退出失败', 'bad');
    } finally {
      signingOut = false;
    }
  }
</script>

<div class="shell">
  <aside class="sidebar">
    <div class="brand">
      <span class="brand-mark"><Icon name="mail" size={17} /></span>
      <span>
        <span class="brand-name">rustmail</span>
        <span class="brand-sub">{isAdmin ? 'admin' : 'mailbox'}</span>
      </span>
    </div>

    <nav class="nav" aria-label="主导航">
      {#each navItems as route (route.path)}
        <button
          class="nav-item"
          class:active={router.path === route.path}
          onclick={() => navigate(route.path)}
        >
          <Icon name={route.icon} size={15} />
          <span>{route.label}</span>
        </button>
      {/each}
    </nav>

    <div class="sidebar-foot">
      <div class="tiny muted" style="padding: 0 8px 6px">
        {auth.server.hostname || 'localhost'} · v{auth.server.version}
      </div>
      <button class="nav-item" onclick={toggleTheme}>
        <Icon name={theme.mode === 'dark' ? 'sun' : 'moon'} size={15} />
        <span>{theme.mode === 'dark' ? '亮色主题' : '暗色主题'}</span>
      </button>
      <button class="nav-item" onclick={onLogout} disabled={signingOut}>
        <Icon name="logout" size={15} />
        <span>退出登录</span>
      </button>
    </div>
  </aside>

  <div class="main">
    <header class="topbar">
      <div>
        <div class="topbar-title">{meta[0]}</div>
        <div class="topbar-sub">{meta[1]}</div>
      </div>
      <div class="topbar-actions">
        <span class="pill mono tiny" title={auth.user?.display_name || ''}>{auth.user?.username}</span>
        {#if isAdmin}<span class="badge info plain">管理员</span>{/if}
        <button class="btn ghost icon" aria-label="切换主题" onclick={toggleTheme}>
          <Icon name={theme.mode === 'dark' ? 'sun' : 'moon'} size={16} />
        </button>
      </div>
    </header>

    <main class="content">
      {@render children()}
    </main>
  </div>
</div>
