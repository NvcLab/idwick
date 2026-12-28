import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { validateDisplayNameInput, validateUsernameInput } from './profile-validation.ts'

describe('validateUsernameInput', () => {
  it('allows empty or whitespace values (clears username) and valid handles', () => {
    assert.equal(validateUsernameInput(undefined), null)
    assert.equal(validateUsernameInput('   '), null)
    assert.equal(validateUsernameInput('alice'), null)
    assert.equal(validateUsernameInput('alice.dev_01-ok'), null)
  })

  it('enforces length, charset, edge alnum, punctuation, and reserved list rules', () => {
    assert.equal(validateUsernameInput('ab'), 'profile.validation.usernameLength')
    assert.equal(validateUsernameInput('a'.repeat(65)), 'profile.validation.usernameLength')
    assert.equal(validateUsernameInput('alice@home'), 'profile.validation.usernameChars')
    assert.equal(validateUsernameInput('.alice'), 'profile.validation.usernameEdges')
    assert.equal(validateUsernameInput('alice-'), 'profile.validation.usernameEdges')
    assert.equal(validateUsernameInput('al..ice'), 'profile.validation.usernameConsecutivePunct')
    assert.equal(validateUsernameInput('al_-ice'), 'profile.validation.usernameConsecutivePunct')
    assert.equal(validateUsernameInput('Admin'), 'profile.validation.usernameReserved')
    assert.equal(validateUsernameInput('well-known'), 'profile.validation.usernameReserved')
  })
})

describe('validateDisplayNameInput', () => {
  it('allows empty values and standard Unicode display names up to 100 code points', () => {
    assert.equal(validateDisplayNameInput(undefined), null)
    assert.equal(validateDisplayNameInput('  '), null)
    assert.equal(validateDisplayNameInput('Alice O’Connor'), null)
    assert.equal(validateDisplayNameInput('😀'.repeat(100)), null)
  })

  it('rejects overly long names, control/BiDi chars, and invalid whitespace', () => {
    assert.equal(
      validateDisplayNameInput('😀'.repeat(101)),
      'profile.validation.displayNameLength',
    )
    assert.equal(
      validateDisplayNameInput('Alice\u202EAdmin'),
      'profile.validation.displayNameForbiddenChars',
    )
    assert.equal(
      validateDisplayNameInput('Alice\u200BSmith'),
      'profile.validation.displayNameForbiddenChars',
    )
    assert.equal(
      validateDisplayNameInput('Alice  Smith'),
      'profile.validation.displayNameWhitespace',
    )
    assert.equal(
      validateDisplayNameInput('Alice\u00A0Smith'),
      'profile.validation.displayNameWhitespace',
    )
  })
})
