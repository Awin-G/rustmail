<script>
  import { onMount } from 'svelte';
  import Icon from '../components/Icon.svelte';
  import Modal from '../components/Modal.svelte';
  import { api } from '../lib/api.js';
  import { auth, applySession } from '../lib/auth.svelte.js';
  import { copyText } from '../lib/clipboard.js';
  import { formatBytes, formatTime, quotaTone } from '../lib/format.js';
  import { notify, notifyError } from '../lib/toast.svelte.js';
  import {
    INACTIVE_NOTICE,
    activeNotice,
    byodErrorText,
    byodStatusLabel,
    byodStatusTone,
    canDelete,
    canVerify,
    domainLimitReached,
    normalizeDomainInput,
    validateDomainInput
  } from '../lib/byod.js';
  import {
    PASSWORD_HINT,
    displayNameErrorText,
    domainAddress,
    endpointLabel,
    loginNameErrorText,
    passwordErrorText,
    quotaPercent,
    remainingLoginNames,
    securityLabel,
    thunderbirdText,
    validateNewPassword
  } from '../lib/account.js';

  // 普通账号的主界面（管理员也可访问，见 `web-api.md` §12）：
  // 档案 / 改密 / 配额 / 客户端配置 / DNS 指引 / 登录名管理，全部走 `/api/me/*`。
  // 页面不展示、不存储任何密码或凭据；改密会撤销该账号的其它会话。

  let me = $state(null);
  let clientConfig = $state(null);
  let dnsRecords = $state([]);
  let loginNames = $state({ login_names: [], max_login_names: 0 });
  let loading = $state(true);
  let loadError = $state('');
  let configError = $state('');
  let dnsError = $state('');
  let namesError = $state('');

  // —— 我的域名（自带域名 BYOD；`/api/me/domains` 501 时整块隐藏） ——
  let byod = $state({
    enabled: false,
    items: [],
    max: 1,
    prefix: '',
    error: ''
  });
  let domainInput = $state('');
  let addingDomain = $state(false);
  let domainAddError = $state('');
  let verifyingId = $state('');
  let verifyErrors = $state({});
  let pendingDomainDelete = $state(null);
  let deletingDomain = $state(false);
  let domainDeleteError = $state('');

  // —— 展示名 ——
  let displayName = $state('');
  let savingName = $state(false);
  let nameError = $state('');

  // —— 改密 ——
  let passwords = $state({ current: '', next: '', confirm: '' });
  let pwdError = $state('');
  let changingPwd = $state(false);

  // —— 客户端配置 ——
  let selectedDomainIndex = $state(0);
  const selectedDomain = $derived(clientConfig?.domains?.[selectedDomainIndex] ?? null);
  const address = $derived(
    selectedDomain ? domainAddress(me?.username, selectedDomain.domain) : me?.username || ''
  );
  const connectRows = $derived(
    clientConfig
      ? [
          { key: 'imap', label: 'IMAP', endpoint: clientConfig.imap },
          { key: 'smtp', label: 'SMTP', endpoint: clientConfig.smtp },
          { key: 'smtp_ssl', label: 'SMTP-SSL', endpoint: clientConfig.smtp_ssl }
        ]
      : []
  );
  const thunderbird = $derived(
    clientConfig ? thunderbirdText(clientConfig, selectedDomain?.domain) : ''
  );

  // —— 登录名 ——
  let newLoginName = $state('');
  let loginNameError = $state('');
  let addingName = $state(false);
  let pendingDelete = $state(null);
  let deleteError = $state('');
  let deletingName = $state(false);
  const remaining = $derived(remainingLoginNames(loginNames));

  // —— 配额 ——
  const quotaTotalBytes = $derived(Number(me?.quota_mib || 0) * 1024 * 1024);
  const quotaPct = $derived(quotaPercent(me?.quota_used_bytes, me?.quota_mib));
  const quotaClass = $derived(quotaTone(me?.quota_used_bytes, quotaTotalBytes));
  const byodLimitReached = $derived(domainLimitReached(byod.items, byod.max));

  async function load() {
    loading = true;
    loadError = '';
    configError = '';
    dnsError = '';
    namesError = '';
    const [meRes, configRes, dnsRes, namesRes, domainsRes] = await Promise.allSettled([
      api.me(),
      api.clientConfig(),
      api.dnsGuide(),
      api.loginNames(),
      api.myDomains()
    ]);

    if (meRes.status === 'fulfilled') {
      me = meRes.value;
      displayName = me.display_name || '';
      // 刷新全局会话（`/api/me` 是扁平响应，applySession 会归一化）。
      applySession(me);
    } else {
      loadError = meRes.reason?.message || '加载账号信息失败';
      notifyError(meRes.reason);
    }

    if (configRes.status === 'fulfilled') {
      clientConfig = configRes.value;
      const index = clientConfig.domains?.findIndex((domain) => domain.selected) ?? 0;
      selectedDomainIndex = Math.max(0, index);
    } else {
      configError = configRes.reason?.message || '加载客户端配置失败';
    }

    if (dnsRes.status === 'fulfilled') {
      dnsRecords = dnsRes.value.records || [];
    } else {
      dnsError = dnsRes.reason?.message || '加载域名解析记录失败';
    }

    if (namesRes.status === 'fulfilled') {
      loginNames = namesRes.value;
    } else if (me) {
      loginNames = {
        login_names: me.login_names?.length ? me.login_names : [me.username],
        max_login_names: 0
      };
      namesError = loginNameErrorText(namesRes.reason);
    }

    if (domainsRes.status === 'fulfilled') {
      const data = domainsRes.value;
      byod = {
        enabled: true,
        items: data.items || [],
        max: data.max_domains_per_user ?? 1,
        prefix: data.verify_txt_prefix || '',
        error: ''
      };
    } else if (domainsRes.reason?.code === 'not_implemented') {
      // BYOD 未开启（501）：整块隐藏，普通账号看不到任何入口。
      byod = { enabled: false, items: [], max: 1, prefix: '', error: '' };
    } else {
      byod = {
        enabled: true,
        items: [],
        max: 1,
        prefix: '',
        error: byodErrorText(domainsRes.reason)
      };
    }

    loading = false;
  }

  async function copy(value, label) {
    const ok = await copyText(value);
    if (ok) notify(`${label}已复制`);
    else notify('复制失败，请手动选择后复制', 'bad');
  }

  async function saveDisplayName(event) {
    event?.preventDefault();
    nameError = '';
    const value = String(displayName || '').trim();
    if (!value) {
      nameError = '展示名不能为空';
      return;
    }
    savingName = true;
    try {
      const updated = await api.updateMe({ display_name: value });
      me = updated;
      displayName = updated.display_name || '';
      applySession(updated);
      notify('展示名已更新');
    } catch (error) {
      nameError = displayNameErrorText(error);
    } finally {
      savingName = false;
    }
  }

  async function submitPassword(event) {
    event?.preventDefault();
    pwdError = '';
    const problem = validateNewPassword(passwords.next, passwords.confirm);
    if (problem) {
      pwdError = problem;
      return;
    }
    if (!passwords.current) {
      pwdError = '请填写当前密码';
      return;
    }
    changingPwd = true;
    try {
      await api.changePassword(passwords.current, passwords.next);
      passwords = { current: '', next: '', confirm: '' };
      notify('密码已修改；其它设备上的会话已失效（当前会话保留）', 'ok', 6000);
    } catch (error) {
      pwdError = passwordErrorText(error);
    } finally {
      changingPwd = false;
    }
  }

  async function addLoginName(event) {
    event?.preventDefault();
    loginNameError = '';
    const name = String(newLoginName || '').trim();
    if (!name) {
      loginNameError = '请填写登录名';
      return;
    }
    addingName = true;
    try {
      const data = await api.addLoginName(name);
      loginNames = data;
      newLoginName = '';
      if (me) me = { ...me, login_names: data.login_names };
      notify(`登录名 ${name} 已添加`);
    } catch (error) {
      loginNameError = loginNameErrorText(error);
    } finally {
      addingName = false;
    }
  }

  function askRemove(name) {
    pendingDelete = name;
    deleteError = '';
  }

  async function confirmRemove() {
    if (!pendingDelete) return;
    deletingName = true;
    deleteError = '';
    try {
      await api.removeLoginName(pendingDelete);
      const removed = pendingDelete;
      pendingDelete = null;
      loginNames = await api.loginNames();
      if (me) me = { ...me, login_names: loginNames.login_names };
      notify(`登录名 ${removed} 已删除`);
    } catch (error) {
      deleteError = loginNameErrorText(error);
    } finally {
      deletingName = false;
    }
  }

  // —— 我的域名（BYOD）操作 ——

  async function addDomain(event) {
    event?.preventDefault();
    domainAddError = '';
    const problem = validateDomainInput(domainInput);
    if (problem) {
      domainAddError = problem;
      return;
    }
    addingDomain = true;
    try {
      const created = await api.addMyDomain(normalizeDomainInput(domainInput));
      byod = { ...byod, items: [...byod.items, created] };
      domainInput = '';
      notify(`域名 ${created.domain} 已提交：按 5 条 DNS 记录配置后点“验证”`, 'ok', 6000);
    } catch (error) {
      domainAddError = byodErrorText(error);
    } finally {
      addingDomain = false;
    }
  }

  async function verifyDomain(domain) {
    verifyingId = domain.id;
    verifyErrors = { ...verifyErrors, [domain.id]: '' };
    try {
      const updated = await api.verifyMyDomain(domain.id);
      byod = {
        ...byod,
        items: byod.items.map((item) => (item.id === updated.id ? updated : item))
      };
      notify('TXT 校验通过，等待管理员审批', 'ok', 5000);
    } catch (error) {
      verifyErrors = { ...verifyErrors, [domain.id]: byodErrorText(error) };
      notifyError(error);
    } finally {
      verifyingId = '';
    }
  }

  function askDeleteDomain(domain) {
    pendingDomainDelete = domain;
    domainDeleteError = '';
  }

  async function confirmDomainDelete() {
    if (!pendingDomainDelete) return;
    deletingDomain = true;
    domainDeleteError = '';
    try {
      await api.deleteMyDomain(pendingDomainDelete.id);
      byod = {
        ...byod,
        items: byod.items.filter((item) => item.id !== pendingDomainDelete.id)
      };
      pendingDomainDelete = null;
      notify('自有域名已删除');
    } catch (error) {
      domainDeleteError = byodErrorText(error);
    } finally {
      deletingDomain = false;
    }
  }

  onMount(load);
</script>

<div class="page-head">
  <div>
    <h1>我的邮箱</h1>
    <p class="small muted">账号档案、密码、配额与邮件客户端配置</p>
  </div>
  <span class="spacer"></span>
  {#if auth.user?.is_admin}
    <span class="badge info plain">管理员账号</span>
  {:else}
    <span class="badge mute plain">普通账号</span>
  {/if}
  <button class="btn" onclick={load} disabled={loading}>
    <Icon name="refresh" size={13} /> {loading ? '刷新中' : '刷新'}
  </button>
</div>

{#if loadError}
  <div class="error-box" role="alert" style="margin-bottom:14px">{loadError}</div>
{/if}

{#if loading && !me}
  <div class="loading"><div class="spinner"></div><span>加载账号信息…</span></div>
{:else if me}
  <div class="grid half">
    <div class="card">
      <div class="card-head">
        <Icon name="user" size={14} />
        <h2>账号信息</h2>
        <span class="spacer"></span>
        <span class="pill tiny">{me.is_admin ? '管理员' : '普通账号'}</span>
      </div>
      <div class="card-body stack">
        <div class="between small">
          <span class="muted">主登录名</span>
          <span class="mono">{me.username}</span>
        </div>
        <div class="between small">
          <span class="muted">账号创建</span>
          <span>{formatTime(me.created_at, { seconds: false })}</span>
        </div>
        <form class="field" onsubmit={saveDisplayName}>
          <label for="mb-display-name">显示名</label>
          <div class="flex">
            <input
              id="mb-display-name"
              bind:value={displayName}
              maxlength="128"
              placeholder="例如 Alice Chen"
            />
            <button class="btn primary" type="submit" disabled={savingName}>
              {savingName ? '保存中…' : '保存'}
            </button>
          </div>
        </form>
        {#if nameError}<div class="error-box">{nameError}</div>{/if}
        <div class="tiny muted">显示名只用于面板展示，不影响登录地址与邮件投递。</div>
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <Icon name="server" size={14} />
        <h2>邮箱配额</h2>
        <span class="spacer"></span>
        <span class="tiny muted">由管理员调整</span>
      </div>
      <div class="card-body stack">
        <div class="between">
          <span class="quota-pct" class:warn={quotaClass === 'warn'} class:bad={quotaClass === 'bad'}>
            {quotaPct.toFixed(1)}%
          </span>
          <span class="small muted">
            已用 {formatBytes(me.quota_used_bytes)} / {formatBytes(quotaTotalBytes)}
          </span>
        </div>
        <div class="bar lg {quotaClass}"><span style={`width:${quotaPct}%`}></span></div>
        <div class="between tiny muted">
          <span>总量 {me.quota_mib} MiB</span>
          <span>剩余 {formatBytes(Math.max(0, quotaTotalBytes - Number(me.quota_used_bytes || 0)))}</span>
        </div>
      </div>
    </div>
  </div>

  <div class="card mt-3">
    <div class="card-head">
      <Icon name="mail" size={14} />
      <h2>邮件客户端配置</h2>
      <span class="spacer"></span>
      <button class="btn sm" onclick={() => copy(thunderbird, 'Thunderbird 配置')} disabled={!thunderbird}>
        <Icon name="copy" size={13} /> 复制为 Thunderbird 配置文本
      </button>
    </div>
    <div class="card-body stack">
      {#if configError}
        <div class="error-box">{configError}</div>
      {:else if clientConfig}
        <div class="between small">
          <span class="muted">登录地址（选择域名）</span>
          <span class="mono">{address}</span>
        </div>
        {#if clientConfig.domains?.length}
          <div class="chips" role="group" aria-label="域名选择">
            {#each clientConfig.domains as domain, index (domain.domain)}
              <button
                class="chip"
                class:active={index === selectedDomainIndex}
                aria-pressed={index === selectedDomainIndex}
                onclick={() => (selectedDomainIndex = index)}
              >
                {domain.domain}
                {#if domain.kind === 'byod'}<span class="tiny muted">自有域</span>{/if}
              </button>
            {/each}
          </div>
        {/if}
        <div class="endpoint-list">
          {#each connectRows as row (row.key)}
            <div class="endpoint-row">
              <span class="endpoint-label">{row.label}</span>
              <span class="endpoint-value mono">{endpointLabel(row.endpoint)}</span>
              <span class="badge {row.endpoint.security === 'ssl' ? 'ok' : 'info'} plain">
                {securityLabel(row.endpoint.security)}
              </span>
              <span class="spacer"></span>
              <button
                class="btn sm"
                onclick={() => copy(endpointLabel(row.endpoint), `${row.label} 服务器`)}
              >
                <Icon name="copy" size={13} /> 复制
              </button>
            </div>
          {/each}
        </div>
        <div class="tiny muted">
          不展示密码：客户端使用当前面板密码做密码认证（PLAIN/LOGIN）；启用两步验证前请勿在公共设备保存。
        </div>
      {/if}
    </div>
  </div>

  {#if byod.enabled}
    <div class="card mt-3">
      <div class="card-head">
        <Icon name="globe" size={14} />
        <h2>我的域名</h2>
        <span class="badge mute plain">自带域名（BYOD）</span>
        <span class="spacer"></span>
        <span class="tiny muted">最多 {byod.max} 个 · 需管理员审批</span>
      </div>
      <div class="card-body stack">
        {#if byod.error}
          <div class="error-box">{byod.error}</div>
        {:else if byod.items.length === 0}
          <p class="small muted">
            把你拥有的域名接进来，作为
            <span class="mono">{me.username}@你的域名</span>
            这个发件地址；收信仍由本机 MTA 承担。提交后按 5 条 DNS 记录配置，TXT 校验通过后由管理员审批。
          </p>
        {/if}

        <div class="domain-list">
          {#each byod.items as domain (domain.id)}
            <div class="domain-card">
              <div class="domain-head">
                <span class="domain-name mono">{domain.domain}</span>
                <span class="badge {byodStatusTone(domain.status)} plain">
                  {byodStatusLabel(domain.status)}
                </span>
                <span class="tiny muted">提交于 {formatTime(domain.created_at, { seconds: false })}</span>
                <span class="spacer"></span>
                <div class="domain-actions">
                  {#if canVerify(domain)}
                    <button
                      class="btn sm primary"
                      onclick={() => verifyDomain(domain)}
                      disabled={verifyingId === domain.id}
                    >
                      {verifyingId === domain.id ? '验证中…' : '验证'}
                    </button>
                  {/if}
                  {#if canDelete(domain)}
                    <button class="btn sm danger" onclick={() => askDeleteDomain(domain)}>
                      <Icon name="trash" size={13} /> 删除
                    </button>
                  {:else}
                    <span class="tiny muted">已生效域名不可自行删除，请联系管理员</span>
                  {/if}
                </div>
              </div>

              {#if domain.status !== 'active'}
                <div class="notice warn">
                  {INACTIVE_NOTICE}
                  {#if domain.status === 'pending_approval'}
                    · TXT 已验证，等待管理员审批
                  {:else if domain.status === 'pending_verify'}
                    · 配置完下方 5 条 DNS 记录后点“验证”（DNS 生效可能有延迟）
                  {/if}
                </div>
              {:else}
                <div class="notice ok">
                  {activeNotice(clientConfig?.imap?.host)}；发件地址为
                  <span class="mono">{me.username}@{domain.domain}</span>。
                </div>
              {/if}

              {#if domain.status === 'rejected' && domain.reject_reason}
                <div class="notice bad">驳回原因：{domain.reject_reason}</div>
              {/if}

              {#if verifyErrors[domain.id]}
                <div class="error-box">{verifyErrors[domain.id]}</div>
              {/if}

              <div class="table-wrap">
                <table class="dns-table">
                  <thead>
                    <tr>
                      <th>类型</th>
                      <th>主机名</th>
                      <th>值</th>
                      <th>说明</th>
                      <th class="right">操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {#each domain.dns as record, index (index)}
                      <tr>
                        <td><span class="badge mute plain mono">{record.type}</span></td>
                        <td class="mono nowrap small">
                          {record.name}
                          {#if record.priority}
                            <span class="pill tiny">优先级 {record.priority}</span>
                          {/if}
                        </td>
                        <td class="mono small dns-value">
                          {#if record.value}
                            <span class="ellipsis" title={record.value}>{record.value}</span>
                          {:else}
                            <span class="muted">暂不可用</span>
                          {/if}
                        </td>
                        <td class="small muted nowrap">{record.note}</td>
                        <td class="right">
                          <button
                            class="btn sm"
                            disabled={!record.value}
                            title={record.value ? '复制记录值' : '该值暂不可用'}
                            onclick={() => copy(record.value, `${record.type} 记录值`)}
                          >
                            <Icon name="copy" size={13} /> 复制
                          </button>
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
              <div class="tiny muted">
                所有权验证记录：<span class="mono">{domain.verify_name}</span> 的 TXT 值必须是
                <span class="mono">{domain.verify_token}</span>。
              </div>
            </div>
          {/each}
        </div>

        <form class="field" onsubmit={addDomain}>
          <label for="mb-domain">添加自有域名</label>
          <div class="flex">
            <input
              id="mb-domain"
              bind:value={domainInput}
              placeholder="example.org（只填域名，不带 https://）"
              autocomplete="off"
              disabled={addingDomain || byodLimitReached}
            />
            <button class="btn primary" type="submit" disabled={addingDomain || byodLimitReached}>
              {addingDomain ? '提交中…' : '添加域名'}
            </button>
          </div>
          <span class="hint">
            小写域名，最多 {byod.max} 个；提交后按 5 条 DNS 记录配置，再点“验证”。校验通过后还需管理员审批才能收信/发信。
          </span>
        </form>
        {#if byodLimitReached && byod.items.length > 0}
          <div class="tiny muted">
            已达到自有域名上限（{byod.max} 个，含未生效记录）；删除未生效的域名后可重新提交。
          </div>
        {/if}
        {#if domainAddError}<div class="error-box">{domainAddError}</div>{/if}
      </div>
    </div>
  {/if}

  <div class="card mt-3">
    <div class="card-head">
      <Icon name="globe" size={14} />
      <h2>域名解析教程</h2>
      <span class="spacer"></span>
      <span class="tiny muted">按记录逐条添加；值暂时取不到的行会标注“暂不可用”</span>
    </div>
    <div class="card-body flush">
      {#if dnsError}
        <div class="card-body"><div class="error-box">{dnsError}</div></div>
      {:else if dnsRecords.length === 0}
        <div class="empty">暂无解析记录</div>
      {:else}
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>类型</th>
                <th>主机名</th>
                <th>值</th>
                <th>说明</th>
                <th class="right">操作</th>
              </tr>
            </thead>
            <tbody>
              {#each dnsRecords as record, index (index)}
                <tr>
                  <td><span class="badge mute plain mono">{record.type}</span></td>
                  <td class="mono nowrap small">
                    {record.name}
                    {#if record.priority}
                      <span class="pill tiny">优先级 {record.priority}</span>
                    {/if}
                  </td>
                  <td class="mono small dns-value">
                    {#if record.value}
                      <span class="ellipsis" title={record.value}>{record.value}</span>
                    {:else}
                      <span class="muted">暂不可用</span>
                    {/if}
                  </td>
                  <td class="small muted nowrap">{record.note}</td>
                  <td class="right">
                    <button
                      class="btn sm"
                      disabled={!record.value}
                      title={record.value ? '复制记录值' : '该值暂不可用'}
                      onclick={() => copy(record.value, `${record.type} 记录值`)}
                    >
                      <Icon name="copy" size={13} /> 复制
                    </button>
                  </td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/if}
    </div>
  </div>

  <div class="grid half mt-3">
    <div class="card">
      <div class="card-head">
        <Icon name="at" size={14} />
        <h2>登录名管理</h2>
        <span class="spacer"></span>
        <span class="tiny muted">剩余名额 {remaining} / {loginNames.max_login_names || '—'}</span>
      </div>
      <div class="card-body stack">
        <div class="login-name-list">
          {#each loginNames.login_names as name, index (name)}
            <div class="login-name-row">
              <span class="mono">{name}</span>
              {#if index === 0}
                <span class="badge info plain">主登录名 · 不可删除</span>
              {:else}
                <span class="badge mute plain">附加</span>
                <span class="spacer"></span>
                <button class="btn sm danger" onclick={() => askRemove(name)}>
                  <Icon name="trash" size={13} /> 删除
                </button>
              {/if}
            </div>
          {/each}
        </div>
        <form class="field" onsubmit={addLoginName}>
          <label for="mb-login-name">添加登录名</label>
          <div class="flex">
            <input
              id="mb-login-name"
              bind:value={newLoginName}
              placeholder="例如 alice-alt"
              autocomplete="off"
              disabled={remaining <= 0}
            />
            <button class="btn" type="submit" disabled={addingName || remaining <= 0}>
              {addingName ? '添加中…' : '添加'}
            </button>
          </div>
          <span class="hint">
            1–64 字节，仅小写字母/数字/._+-，以字母或数字开头；所有登录名共用同一收件箱。
          </span>
        </form>
        {#if loginNameError}<div class="error-box">{loginNameError}</div>{/if}
        {#if remaining <= 0}
          <div class="tiny muted">已达到登录名上限（含主名），删除附加登录名后可再添加。</div>
        {/if}
        {#if namesError}<div class="tiny muted">{namesError}</div>{/if}
      </div>
    </div>

    <div class="card">
      <div class="card-head">
        <Icon name="key" size={14} />
        <h2>修改密码</h2>
      </div>
      <div class="card-body stack">
        <form class="stack" onsubmit={submitPassword} style="gap:10px">
          <div class="field">
            <label for="mb-pwd-current">当前密码</label>
            <input
              id="mb-pwd-current"
              type="password"
              autocomplete="current-password"
              bind:value={passwords.current}
            />
          </div>
          <div class="field">
            <label for="mb-pwd-next">新密码</label>
            <input
              id="mb-pwd-next"
              type="password"
              autocomplete="new-password"
              bind:value={passwords.next}
            />
          </div>
          <div class="field">
            <label for="mb-pwd-confirm">确认新密码</label>
            <input
              id="mb-pwd-confirm"
              type="password"
              autocomplete="new-password"
              bind:value={passwords.confirm}
            />
          </div>
          <span class="hint">{PASSWORD_HINT}</span>
          {#if pwdError}<div class="error-box">{pwdError}</div>{/if}
          <button class="btn primary" type="submit" disabled={changingPwd}>
            {changingPwd ? '提交中…' : '修改密码'}
          </button>
        </form>
        <div class="tiny muted">修改成功后，本账号在其它设备上的会话会全部失效（当前会话保留）。</div>
      </div>
    </div>
  </div>
{/if}

{#if pendingDomainDelete}
  <Modal title="删除自有域名" onclose={() => (pendingDomainDelete = null)}>
    <p>确定删除自有域名 <strong class="mono">{pendingDomainDelete.domain}</strong> 吗？</p>
    <p class="small muted mt-2">
      删除后该域名的记录与独立 DKIM 密钥会被移除，域名可重新提交；已生效域名不能由用户删除。
    </p>
    {#if domainDeleteError}<div class="error-box mt-2">{domainDeleteError}</div>{/if}
    <div class="between mt-3">
      <button class="btn ghost" onclick={() => (pendingDomainDelete = null)} disabled={deletingDomain}>
        取消
      </button>
      <button class="btn danger" onclick={confirmDomainDelete} disabled={deletingDomain}>
        {deletingDomain ? '删除中…' : '确认删除'}
      </button>
    </div>
  </Modal>
{/if}

{#if pendingDelete}
  <Modal title="删除登录名" onclose={() => (pendingDelete = null)}>
    <p>确定删除登录名 <strong class="mono">{pendingDelete}</strong> 吗？</p>
    <p class="small muted mt-2">
      删除后该名字将无法再用于登录；邮箱内容与主登录名不受影响。
    </p>
    {#if deleteError}<div class="error-box mt-2">{deleteError}</div>{/if}
    <div class="between mt-3">
      <button class="btn ghost" onclick={() => (pendingDelete = null)}>取消</button>
      <button class="btn danger" onclick={confirmRemove} disabled={deletingName}>
        {deletingName ? '删除中…' : '确认删除'}
      </button>
    </div>
  </Modal>
{/if}
