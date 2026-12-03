// 主题（暗/亮）：localStorage 持久化 + 跟随系统。
export const theme = $state({ mode: initialTheme() });

function initialTheme() {
  if (typeof localStorage !== 'undefined') {
    const saved = localStorage.getItem('rustmail.theme');
    if (saved === 'dark' || saved === 'light') return saved;
  }
  if (typeof matchMedia !== 'undefined' && matchMedia('(prefers-color-scheme: light)').matches) {
    return 'light';
  }
  return 'dark';
}

export function applyTheme() {
  if (typeof document === 'undefined') return;
  document.documentElement.dataset.theme = theme.mode;
  document.documentElement.style.colorScheme = theme.mode;
  try {
    localStorage.setItem('rustmail.theme', theme.mode);
  } catch {
    /* 私密模式忽略 */
  }
}

export function toggleTheme() {
  theme.mode = theme.mode === 'dark' ? 'light' : 'dark';
  applyTheme();
}

applyTheme();
