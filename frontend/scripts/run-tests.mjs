import fs from 'node:fs'
import path from 'node:path'
import { spawnSync } from 'node:child_process'

const srcDir = path.resolve(import.meta.dirname, '..', 'src')

function collectTests(dir) {
  const results = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      results.push(...collectTests(full))
    } else if (entry.isFile() && entry.name.endsWith('.test.ts')) {
      results.push(full)
    }
  }
  return results.sort()
}

const testFiles = collectTests(srcDir)
if (testFiles.length === 0) {
  console.error('Error: no *.test.ts files discovered under src/')
  process.exit(1)
}

const res = spawnSync(process.execPath, ['--test', ...testFiles], {
  stdio: 'inherit',
})
process.exit(res.status ?? 1)
