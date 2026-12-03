// 剪贴板复制：优先 `navigator.clipboard`，不可用（非安全上下文/权限被拒）时
// 退回 `document.execCommand('copy')`。不引入任何依赖。
//
// 注意：面板经 http 回环访问时 `navigator.clipboard` 可能不可用（非 secure
// context），生产走 TLS 才有；因此兜底路径必须真实可用（headless Chrome 实测）。

function legacyCopy(value) {
  if (typeof document === 'undefined') return false;
  const active = document.activeElement;
  const textarea = document.createElement('textarea');
  textarea.value = value;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.top = '-1000px';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  try {
    textarea.select();
    textarea.setSelectionRange(0, value.length);
    return document.execCommand('copy');
  } catch {
    return false;
  } finally {
    document.body.removeChild(textarea);
    if (active && typeof active.focus === 'function') active.focus();
  }
}

/** 复制文本；返回是否成功。空值直接返回 false（调用方负责提示）。 */
export async function copyText(value) {
  const text = String(value ?? '');
  if (!text) return false;

  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      /* 权限被拒 / 非安全上下文：走兜底 */
    }
  }
  return legacyCopy(text);
}
