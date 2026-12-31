import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  SMTP_PROVIDER_PRESETS,
  detectSmtpPresetId,
  getSmtpPreset,
} from './smtp-presets.ts'

describe('SMTP provider presets', () => {
  it('defines all expected presets with standard ports and TLS modes', () => {
    const ids = SMTP_PROVIDER_PRESETS.map((p) => p.id)
    assert.deepEqual(ids, [
      'resend',
      'postmark',
      'aws_ses',
      'mailgun',
      'google_workspace',
      'custom',
    ])

    const resend = getSmtpPreset('resend')
    assert.equal(resend.host, 'smtp.resend.com')
    assert.equal(resend.port, 587)
    assert.equal(resend.tlsMode, 'starttls')
    assert.equal(resend.defaultUsername, 'resend')

    const gws = getSmtpPreset('google_workspace')
    assert.equal(gws.host, 'smtp.gmail.com')
    assert.equal(gws.port, 465)
    assert.equal(gws.tlsMode, 'smtps')
  })

  it('detects active preset from host, port, and tls mode', () => {
    assert.equal(detectSmtpPresetId('smtp.resend.com', 587, 'starttls'), 'resend')
    assert.equal(detectSmtpPresetId('SMTP.POSTMARKAPP.COM', '587', 'STARTTLS'), 'postmark')
    assert.equal(detectSmtpPresetId('smtp.gmail.com', 465, 'smtps'), 'google_workspace')
    assert.equal(detectSmtpPresetId('mail.internal.local', 1025, 'none'), 'custom')
    assert.equal(detectSmtpPresetId('smtp.resend.com', 465, 'smtps'), 'custom')
  })
})
