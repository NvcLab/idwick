import path from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, type HtmlTagDescriptor, type Plugin } from 'vite'

/**
 * Emits CSP-safe `<link rel="modulepreload">` for entry JS chunks and
 * `<link rel="preload" as="font">` for the primary Geist Latin variable font
 * subset so `/login` fetches JS and primary typography in parallel with CSS
 * without introducing any inline scripts.
 */
function startupPreloadPlugin(): Plugin {
  return {
    name: 'idwick-startup-preload',
    apply: 'build',
    transformIndexHtml: {
      order: 'post',
      handler(html, ctx) {
        if (!ctx.bundle) return html
        const tags: HtmlTagDescriptor[] = []
        const base = '/'

        for (const output of Object.values(ctx.bundle)) {
          if (output.type === 'chunk' && output.isEntry) {
            const href = `${base}${output.fileName}`
            if (!html.includes(`rel="modulepreload"`) || !html.includes(href)) {
              tags.push({
                tag: 'link',
                attrs: {
                  rel: 'modulepreload',
                  crossorigin: true,
                  href,
                },
                injectTo: 'head',
              })
            }
          } else if (
            output.type === 'asset' &&
            output.fileName.endsWith('.woff2') &&
            output.fileName.includes('geist-latin-wght-normal')
          ) {
            tags.push({
              tag: 'link',
              attrs: {
                rel: 'preload',
                as: 'font',
                type: 'font/woff2',
                crossorigin: true,
                href: `${base}${output.fileName}`,
              },
              injectTo: 'head',
            })
          }
        }

        return tags.length > 0 ? { html, tags } : html
      },
    },
  }
}

export default defineConfig({
  plugins: [react(), tailwindcss(), startupPreloadPlugin()],
  build: {
    modulePreload: {
      polyfill: false,
    },
  },
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, './src'),
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8080',
      '/oauth': 'http://127.0.0.1:8080',
      '/.well-known': 'http://127.0.0.1:8080',
      '/openapi.json': 'http://127.0.0.1:8080',
    },
  },
})
