<script>
  import Icon from './Icon.svelte';
  import { toasts, dismiss } from '../lib/toast.svelte.js';
</script>

<div class="toasts" aria-live="polite">
  {#each toasts as toast (toast.id)}
    <div class="toast" class:ok={toast.kind === 'ok'} class:bad={toast.kind === 'bad'}>
      <Icon name={toast.kind === 'bad' ? 'alert' : 'check'} size={15} />
      <span>{toast.message}</span>
      <button class="btn ghost icon sm" aria-label="关闭通知" onclick={() => dismiss(toast.id)}>
        <Icon name="x" size={13} />
      </button>
    </div>
  {/each}
</div>
