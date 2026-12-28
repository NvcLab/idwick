import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { describe, it } from 'node:test'

const SRC_ROOT = path.resolve(import.meta.dirname, '..')
const EN_PATH = path.resolve(import.meta.dirname, './locales/en.json')
const RU_PATH = path.resolve(import.meta.dirname, './locales/ru.json')

function flattenLocale(obj: Record<string, unknown>, prefix = ''): Map<string, string> {
  const result = new Map<string, string>()
  for (const [key, value] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${key}` : key
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      for (const [childKey, childVal] of flattenLocale(value as Record<string, unknown>, fullKey)) {
        result.set(childKey, childVal)
      }
    } else if (typeof value === 'string') {
      result.set(fullKey, value)
    }
  }
  return result
}

function extractPlaceholders(template: string): string[] {
  const matches = template.match(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g) ?? []
  return Array.from(new Set(matches.map((m) => m.replace(/^\{\{\s*|\s*\}\}$/g, '')))).sort()
}

function collectSourceFiles(dir: string): string[] {
  const files: string[] = []
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      files.push(...collectSourceFiles(fullPath))
    } else if (
      entry.isFile() &&
      (entry.name.endsWith('.ts') || entry.name.endsWith('.tsx')) &&
      !entry.name.endsWith('.test.ts') &&
      fullPath !== path.join(SRC_ROOT, 'api', 'generated.ts')
    ) {
      files.push(fullPath)
    }
  }
  return files
}

const enFlat = flattenLocale(JSON.parse(fs.readFileSync(EN_PATH, 'utf8')) as Record<string, unknown>)
const ruFlat = flattenLocale(JSON.parse(fs.readFileSync(RU_PATH, 'utf8')) as Record<string, unknown>)

describe('i18n locale parity', () => {
  it('has exact 1:1 leaf key parity between en.json and ru.json', () => {
    const missingInRu = [...enFlat.keys()].filter((k) => !ruFlat.has(k))
    const missingInEn = [...ruFlat.keys()].filter((k) => !enFlat.has(k))
    assert.deepEqual(missingInRu, [], `Keys present in en.json but missing in ru.json: ${missingInRu.join(', ')}`)
    assert.deepEqual(missingInEn, [], `Keys present in ru.json but missing in en.json: ${missingInEn.join(', ')}`)
  })

  it('has matching {{placeholder}} sets for every key across en.json and ru.json', () => {
    const mismatches: string[] = []
    for (const [key, enVal] of enFlat.entries()) {
      const ruVal = ruFlat.get(key)
      if (ruVal === undefined) continue
      const enVars = extractPlaceholders(enVal)
      const ruVars = extractPlaceholders(ruVal)
      if (JSON.stringify(enVars) !== JSON.stringify(ruVars)) {
        mismatches.push(`${key}: en=${JSON.stringify(enVars)} ru=${JSON.stringify(ruVars)}`)
      }
    }
    assert.deepEqual(mismatches, [], `Placeholder mismatches:\n${mismatches.join('\n')}`)
  })

  it('resolves every literal t(...) key used in src/**/*.{ts,tsx} in both en.json and ru.json', () => {
    const missing: string[] = []
    const literalTRegex = /(?<![A-Za-z0-9_$.])t\(\s*(['"])([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_-]+)+)\1/g

    for (const filePath of collectSourceFiles(SRC_ROOT)) {
      const content = fs.readFileSync(filePath, 'utf8')
      const rel = path.relative(SRC_ROOT, filePath)
      for (const match of content.matchAll(literalTRegex)) {
        const key = match[2]
        if (!key) continue
        if (!enFlat.has(key) || !ruFlat.has(key)) {
          missing.push(`${rel}: ${key}`)
        }
      }
    }

    assert.deepEqual(missing, [], `Missing translation keys referenced in source:\n${missing.join('\n')}`)
  })
})
