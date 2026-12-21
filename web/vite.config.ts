/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Dev-Server: /api/v1 wird an den Master-Admin-Listener weitergereicht
// (Ziel per Umgebungsvariable SWARMBLOCK_API, Standard http://127.0.0.1:8443).
const target = process.env.SWARMBLOCK_API ?? 'http://127.0.0.1:8443';

export default defineConfig({
  plugins: [react()],
  build: { sourcemap: false, target: 'es2022' },
  server: {
    host: true,
    proxy: { '/api/v1': { target, changeOrigin: false } },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
  },
});
