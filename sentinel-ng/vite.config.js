import { resolve } from 'node:path';
import { defineConfig, loadEnv } from 'vite';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const core = env.VITE_PROXY_CORE || 'http://localhost:8000';
  const edge = env.VITE_PROXY_EDGE || 'http://localhost:8081';

  return {
    build: {
      // Multi-page app: the public site and the analyst console
      rollupOptions: {
        input: {
          main: resolve(import.meta.dirname, 'index.html'),
          console: resolve(import.meta.dirname, 'admin.html'),
        },
      },
    },
    server: {
      port: 5173,
      // Same-origin API in development, mirroring the production gateway
      proxy: {
        '/v1': { target: core, changeOrigin: true },
        '/ws': { target: core, ws: true, changeOrigin: true },
        '/ingest': { target: edge, changeOrigin: true, rewrite: (p) => p.replace(/^\/ingest/, '/v1') },
      },
    },
    preview: { port: 4173 },
  };
});
