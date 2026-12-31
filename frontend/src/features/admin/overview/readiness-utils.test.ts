import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateProductionReadiness,
  isHttpsIssuer,
} from './readiness-utils.ts'

describe('Production Readiness Checklist', () => {
  it('validates HTTPS issuer URLs strictly', () => {
    assert.equal(isHttpsIssuer('https://id.example.com'), true)
    assert.equal(isHttpsIssuer('http://localhost:8080'), false)
    assert.equal(isHttpsIssuer('not-a-url'), false)
  })

  it('reports 5/5 passed for a fully hardened deployment', () => {
    const res = evaluateProductionReadiness({
      issuer: 'https://id.example.com',
      smtpEnabled: true,
      passkeysEnabled: true,
      stepUpEnabled: true,
      securityAlertsEnabled: true,
      antiAbuseProvider: 'pow',
      impersonationMode: 'admin_request',
    })
    assert.equal(res.passedCount, 5)
    assert.equal(res.totalCount, 5)
    assert.ok(res.checks.every((c) => c.status === 'pass'))
  })

  it('flags insecure or incomplete production settings with action links', () => {
    const res = evaluateProductionReadiness({
      issuer: 'http://localhost:8080',
      smtpEnabled: false,
      passkeysEnabled: false,
      stepUpEnabled: false,
      securityAlertsEnabled: false,
      antiAbuseProvider: 'none',
      impersonationMode: 'direct',
    })
    assert.equal(res.passedCount, 0)
    assert.equal(res.totalCount, 5)
    assert.equal(res.checks.find((c) => c.id === 'smtp_configured')?.actionTo, '/admin/email')
    assert.equal(res.checks.find((c) => c.id === 'https_issuer')?.status, 'warn')
  })
})
