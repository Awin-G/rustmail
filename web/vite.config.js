import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

// 产物直接内嵌进 rustmail-web 二进制（include_dir），因此：
// - base 固定 '/'（SPA 由 axum 在根路径提供）；
// - 关闭 sourcemap / 压缩体积；
// - 不引任何外部 CDN 资源（CSP 只允许 'self'）。
export default defineConfig({
  base: '/',
  plugins: [svelte()],
  build: {
    target: 'es2022',
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    cssMinify: true,
    minify: true,
    assetsInlineLimit: 4096,
    reportCompressedSize: false,
    chunkSizeWarningLimit: 300
  },
  server: {
    port: 5173,
    strictPort: true,
    // 开发时把 /api 代理到本机 axum（默认 127.0.0.1:8443）
    proxy: {
      '/api': 'http://127.0.0.1:8443',
      '/metrics': 'http://127.0.0.1:8443'
    }
  }
});
