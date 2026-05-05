import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig } from 'vite';

const loopbackHost = process.env.FUN_BACKEND_WEB_HOST ?? '127.0.0.1';

if (loopbackHost === '0.0.0.0' || loopbackHost === '::') {
  throw new Error('Refusing to bind the fun-backend web dev server to a non-loopback host.');
}

export default defineConfig({
  plugins: [svelte()],
  build: {
    outDir: 'dist',
    emptyOutDir: true
  },
  server: {
    host: loopbackHost,
    strictPort: true,
    allowedHosts: ['localhost', '127.0.0.1'],
    proxy: {
      '/api': 'http://127.0.0.1:8787'
    }
  },
  preview: {
    host: '127.0.0.1',
    strictPort: true,
    allowedHosts: ['localhost', '127.0.0.1']
  }
});
