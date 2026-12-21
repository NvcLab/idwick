import fs from 'node:fs/promises'
import path from 'node:path'
import zlib from 'node:zlib'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'
import type { Plugin, ResolvedConfig } from 'vite'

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
  plugins: [react(), tailwindcss(), precompressAssets()],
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
