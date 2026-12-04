<script>
  import Icon from './Icon.svelte';

  let {
    label = '',
    value = '',
    unit = '',
    icon = 'dot',
    foot = '',
    tone = '',
    children = null
  } = $props();
</script>

<div class="card kpi-card">
  <div class="kpi-label">
    <Icon name={icon} size={13} />
    <span>{label}</span>
  </div>
  <div class="kpi-value" class:warn={tone === 'warn'} class:bad={tone === 'bad'}>
    {value}{#if unit}<small>{unit}</small>{/if}
  </div>
  {#if children}
    {@render children()}
  {/if}
  {#if foot}
    <div class="kpi-foot">{foot}</div>
  {/if}
</div>

<style>
  .kpi-value.warn { color: var(--warn); }
  .kpi-value.bad { color: var(--danger); }
</style>
