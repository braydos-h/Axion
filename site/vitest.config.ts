import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const root = path.dirname(fileURLToPath(import.meta.url));
const rawBase = process.env.BASE_PATH ?? '';
const base = rawBase && rawBase !== '/' ? `/${rawBase.replace(/^\/+|\/+$/g, '')}` : '';
const siteOrigin = (process.env.SITE_ORIGIN ?? '').trim().replace(/\/+$/, '');

export default defineConfig({
  resolve: {
    alias: {
      '#lib': path.join(root, 'src/lib')
    }
  },
  define: {
    __BASE_PATH__: JSON.stringify(base),
    __SITE_ORIGIN__: JSON.stringify(siteOrigin),
    __PUBLIC_DEMO_URL__: JSON.stringify('')
  },
  test: {
    include: ['tests/unit/**/*.test.ts'],
    environment: 'node'
  }
});
