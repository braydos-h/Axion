import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

const rawBase = process.env.BASE_PATH ?? '';
const base = rawBase && rawBase !== '/' ? (`/${rawBase.replace(/^\/+|\/+$/g, '')}` as `/${string}`) : '';
const siteOrigin = (process.env.SITE_ORIGIN ?? '').trim().replace(/\/+$/, '');
const publicDemoUrl = (process.env.PUBLIC_DEMO_URL ?? '').trim();

export default defineConfig({
  plugins: [
    sveltekit({
      adapter: adapter({
        pages: 'build',
        assets: 'build',
        precompress: false,
        strict: true
      }),
      paths: {
        base,
        relative: false
      }
    })
  ],
  define: {
    __BASE_PATH__: JSON.stringify(base),
    __SITE_ORIGIN__: JSON.stringify(siteOrigin),
    __PUBLIC_DEMO_URL__: JSON.stringify(publicDemoUrl)
  }
});
