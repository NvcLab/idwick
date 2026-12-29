import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { normalizeLocationLabel } from './location.ts'

describe('normalizeLocationLabel', () => {
  it('returns trimmed label when GeoIP location is present', () => {
    assert.equal(normalizeLocationLabel('Berlin, DE'), 'Berlin, DE')
    assert.equal(normalizeLocationLabel('  Берлин, DE  '), 'Берлин, DE')
  })

  it('returns null when GeoIP location is absent or blank', () => {
    assert.equal(normalizeLocationLabel(undefined), null)
    assert.equal(normalizeLocationLabel(null), null)
    assert.equal(normalizeLocationLabel(''), null)
    assert.equal(normalizeLocationLabel('   '), null)
  })
})
