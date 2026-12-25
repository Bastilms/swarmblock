/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Dev server: /api/v1 is forwarded to the master admin listener
// (Ziel per Umgebungsvariable SWARMBLOCK_API, Standard http://127.0.0.1:8443).
const target = process.env.SWARMBLOCK_API ?? 'http://127.0.0.1:8443';

export default defineConfig({
  plugins: [react()],
  build: { sourcemap: false, target: 'es2022' },
  server: {
    host: true,
    // The scenarios page includes ../scenarios/default.toml; nothing else outside web/ is served.
    fs: { allow: ['.', '../scenarios'] },
    proxy: { '/api/v1': { target, changeOrigin: false } },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
  },
});
