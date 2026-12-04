<script>
  import Icon from './Icon.svelte';

  let { title = '', wide = false, onclose = () => {}, children, footer = null } = $props();

  function onBackdrop(event) {
    if (event.target === event.currentTarget) onclose();
  }

  function onKeydown(event) {
    if (event.key === 'Escape') onclose();
  }
</script>

<svelte:window onkeydown={onKeydown} />

<div class="modal-backdrop" role="presentation" onclick={onBackdrop}>
  <div class="modal" class:wide role="dialog" aria-modal="true" aria-label={title}>
    <div class="modal-head">
      <h2>{title}</h2>
      <div style="margin-left:auto">
        <button class="btn ghost icon" aria-label="关闭" onclick={onclose}>
          <Icon name="x" size={15} />
        </button>
      </div>
    </div>
    <div class="modal-body">{@render children()}</div>
    {#if footer}
      <div class="modal-foot">{@render footer()}</div>
    {/if}
  </div>
</div>
