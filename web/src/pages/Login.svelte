<script>
  import { onMount } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import { login, auth } from '../lib/auth.svelte.js';
  import { navigate } from '../lib/router.svelte.js';
  import { homePath } from '../lib/roles.js';
  import { api } from '../lib/api.js';
  import { theme, toggleTheme } from '../lib/theme.svelte.js';

  let username = $state('');
  let password = $state('');
  let busy = $state(false);
  let error = $state('');
  let server = $state({ hostname: '', version: '' });

  onMount(async () => {
    try {
      server = await api.health();
    } catch {
      /* 健康检查失败不阻塞登录表单 */
    }
  });

  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    error = '';
    busy = true;
    try {
      await login(username.trim(), password);
      password = '';
      // 双角色：管理员回控制台，普通账号进「我的邮箱」。
      navigate(homePath(auth.user?.is_admin));
    } catch (err) {
      error = err.message || '登录失败';
    } finally {
      busy = false;
    }
  }
</script>

<div class="login-wrap">
  <div class="login-glow a"></div>
  <div class="login-glow b"></div>

  <div class="card login-card">
    <div class="login-brand">
      <span class="brand-mark"><Icon name="mail" size={20} /></span>
      <div>
        <div class="login-title">rustmail</div>
        <div class="login-sub">邮件面板{server.hostname ? ` · ${server.hostname}` : ''}</div>
      </div>
      <button class="btn ghost icon" style="margin-left:auto" aria-label="切换主题" onclick={toggleTheme}>
        <Icon name={theme.mode === 'dark' ? 'sun' : 'moon'} size={16} />
      </button>
    </div>

    <form class="login-form" onsubmit={submit}>
      <div class="field">
        <label for="username">用户名</label>
        <input
          id="username"
          name="username"
          autocomplete="username"
          bind:value={username}
          placeholder="admin"
          required
        />
      </div>
      <div class="field">
        <label for="password">密码</label>
        <input
          id="password"
          name="password"
          type="password"
          autocomplete="current-password"
          bind:value={password}
          placeholder="••••••••"
          required
        />
      </div>
      {#if error}
        <div class="error-box" role="alert">{error}</div>
      {/if}
      <button class="btn primary" type="submit" disabled={busy}>
        {busy ? '登录中…' : '登录'}
      </button>
    </form>

    <div class="login-foot">
      <span>{server.version ? `v${server.version}` : '管理 API'}</span>
      <span>会话仅存内存，重启即失效</span>
    </div>
  </div>
</div>
