import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { detectEnvironment } from './environment.ts'

describe('detectEnvironment', () => {
  it('classifies localhost and local domains as development', () => {
    assert.equal(detectEnvironment('http://localhost:8080'), 'development')
    assert.equal(detectEnvironment('http://127.0.0.1:5173'), 'development')
    assert.equal(detectEnvironment('https://auth.local'), 'development')
    assert.equal(detectEnvironment('https://dev.example.com'), 'development')
    assert.equal(detectEnvironment(''), 'development')
  })

  it('classifies staging and preview hosts as staging', () => {
    assert.equal(detectEnvironment('https://staging.example.com'), 'staging')
    assert.equal(detectEnvironment('https://stg-id.example.com'), 'staging')
    assert.equal(detectEnvironment('https://auth.staging.example.com'), 'staging')
    assert.equal(detectEnvironment('https://preview.example.com'), 'staging')
    assert.equal(detectEnvironment('https://sandbox.example.com'), 'staging')
  })

  it('classifies standard public hosts as production', () => {
    assert.equal(detectEnvironment('https://id.example.com'), 'production')
    assert.equal(detectEnvironment('https://auth.acme.org'), 'production')
    assert.equal(detectEnvironment('https://sso.company.io'), 'production')
  })
})
