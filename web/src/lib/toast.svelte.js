// 轻量 toast 通知。
export const toasts = $state([]);

let seq = 0;

export function notify(message, kind = 'ok', ttl = 3800) {
  const id = ++seq;
  toasts.push({ id, message, kind });
  setTimeout(() => dismiss(id), ttl);
  return id;
}

export function notifyError(error) {
  const suffix = error?.requestId ? `（request_id: ${error.requestId}）` : '';
  return notify((error?.message || '操作失败') + suffix, 'bad', 6000);
}

export function dismiss(id) {
  const index = toasts.findIndex((toast) => toast.id === id);
  if (index >= 0) toasts.splice(index, 1);
}
