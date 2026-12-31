import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { buildFieldHelpAriaProps, toggleFieldHelpOpen } from './field-help-utils.ts'

describe('FieldHelp helpers', () => {
  it('toggles open state cleanly on tap/click', () => {
    assert.equal(toggleFieldHelpOpen(false), true)
    assert.equal(toggleFieldHelpOpen(true), false)
  })

  it('builds accessible aria props with trimmed label fallback', () => {
    assert.deepEqual(buildFieldHelpAriaProps('  About STARTTLS  ', true), {
      'aria-label': 'About STARTTLS',
      'aria-expanded': true,
    })
    assert.deepEqual(buildFieldHelpAriaProps('   ', false), {
      'aria-label': 'Help',
      'aria-expanded': false,
    })
  })
})
