import fs from 'node:fs/promises'
import path from 'node:path'
import zlib from 'node:zlib'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig, type HtmlTagDescriptor, type Plugin, type ResolvedConfig } from 'vite'

/**
 * Emits CSP-safe `<link rel="modulepreload">` for entry JS chunks and
 * `<link rel="preload" as="font">` for the primary Geist Latin variable font
 * subset so `/login` fetches JS and primary typography in parallel with CSS
 * without introducing any inline scripts.
 */
function startupPreloadPlugin(): Plugin {
  let base = '/'

  return {
    name: 'idwick-startup-preload',
    apply: 'build',
    configResolved(config: ResolvedConfig) {
      base = config.base.endsWith('/') ? config.base : `${config.base}/`
    },
    transformIndexHtml: {
      order: 'post',
      handler(html, ctx) {
        if (!ctx.bundle) return html
        const tags: HtmlTagDescriptor[] = []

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

const COMPRESSIBLE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.css',
  '.html',
  '.svg',
  '.json',
  '.webmanifest',
])

async function collectFiles(dir: string): Promise<string[]> {
  const entries = await fs.readdir(dir, { withFileTypes: true })
  const files: string[] = []
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      files.push(...(await collectFiles(fullPath)))
    } else if (entry.isFile()) {
      files.push(fullPath)
    }
  }
  return files
}

function precompressAssets(): Plugin {
  let rootDir = process.cwd()
  let outDir = 'dist'

  return {
    name: 'idwick-precompress-assets',
    apply: 'build',
    configResolved(config: ResolvedConfig) {
      rootDir = config.root
      outDir = config.build.outDir
    },
    async closeBundle() {
      const targetDir = path.resolve(rootDir, outDir)
      const files = await collectFiles(targetDir)

      await Promise.all(
        files.map(async (filePath) => {
          const ext = path.extname(filePath).toLowerCase()
          if (!COMPRESSIBLE_EXTENSIONS.has(ext)) {
            return
          }

          const raw = await fs.readFile(filePath)
          if (raw.length === 0) {
            return
          }

          const brotli = zlib.brotliCompressSync(raw, {
            params: {
              [zlib.constants.BROTLI_PARAM_QUALITY]: zlib.constants.BROTLI_MAX_QUALITY,
              [zlib.constants.BROTLI_PARAM_MODE]: zlib.constants.BROTLI_MODE_TEXT,
              [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.length,
            },
          })
          const gzip = zlib.gzipSync(raw, {
            level: zlib.constants.Z_BEST_COMPRESSION,
          })

          const writes: Promise<void>[] = []
          if (brotli.length < raw.length) {
            writes.push(fs.writeFile(`${filePath}.br`, brotli))
          }
          if (gzip.length < raw.length) {
            writes.push(fs.writeFile(`${filePath}.gz`, gzip))
          }
          await Promise.all(writes)
        }),
      )
    },
  }
}

export default defineConfig({
  plugins: [react(), tailwindcss(), startupPreloadPlugin(), precompressAssets()],
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, './src'),
    },
  },
  build: {
    modulePreload: {
      polyfill: false,
    },
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'vendor-react',
              test: /[\\/]node_modules[\\/](react|react-dom|scheduler|react-router|use-sync-external-store)[\\/]/,
              priority: 30,
            },
            {
              name: 'vendor-uqr',
              test: /[\\/]node_modules[\\/]uqr[\\/]/,
              priority: 20,
            },
            {
              name: 'vendor-date-fns',
              test: /[\\/]node_modules[\\/]date-fns[\\/]/,
              priority: 20,
            },
            {
              name: 'vendor-table',
              test: /[\\/]node_modules[\\/]@tanstack[\\/](react-table|table-core)[\\/]/,
              priority: 20,
              includeDependenciesRecursively: false,
            },
            {
              name: 'vendor-webauthn',
              test: /[\\/]node_modules[\\/]@simplewebauthn[\\/]browser[\\/]/,
              priority: 20,
            },
            {
              name: 'vendor-motion',
              test: /[\\/]node_modules[\\/](motion|motion-dom|motion-utils|framer-motion)[\\/]/,
              priority: 10,
            },
            {
              name: 'vendor-i18n',
              test: /[\\/]node_modules[\\/](i18next|react-i18next|i18next-browser-languagedetector)[\\/]/,
              priority: 10,
            },
            {
              name: 'vendor-query',
              test: /[\\/]node_modules[\\/]@tanstack[\\/](react-query|query-core)[\\/]/,
              priority: 10,
            },
            {
              name: 'vendor-forms',
              test: /[\\/]node_modules[\\/](zod|react-hook-form|@hookform[\\/]resolvers)[\\/]/,
              priority: 10,
            },
          ],
        },
      },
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
