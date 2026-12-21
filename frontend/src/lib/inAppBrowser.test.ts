import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  detectInAppBrowser,
  hasTelegramWebViewBridge,
  isWebAuthnSupported,
} from './inAppBrowser.ts'

describe('detectInAppBrowser', () => {
  it('returns false for empty or whitespace User-Agents', () => {
    assert.deepEqual(detectInAppBrowser(''), { isInApp: false, app: null, label: null })
    assert.deepEqual(detectInAppBrowser('   '), { isInApp: false, app: null, label: null })
  })

  describe('embedded WebViews (true positives)', () => {
    const webViewCases: Array<{ name: string; ua: string; expectedApp: string; expectedLabel: string | null }> = [
      {
        name: 'Telegram Android in-app WebView',
        ua: 'Mozilla/5.0 (Linux; Android 14; Pixel 8; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/124.0.6367.82 Mobile Safari/537.36 Telegram-Android/10.12.0',
        expectedApp: 'telegram',
        expectedLabel: 'Telegram',
      },
      {
        name: 'TelegramWebView marker',
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 TelegramWebView',
        expectedApp: 'telegram',
        expectedLabel: 'Telegram',
      },
      {
        name: 'Telegram iOS generic WKWebView (no Safari token)',
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148',
        expectedApp: 'ios-webview',
        expectedLabel: null,
      },
      {
        name: 'Instagram iOS in-app browser',
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/21E219 Instagram 327.0.0.21.91 (iPhone15,2; iOS 17_4; en_US; en; scale=3.00; 1179x2556; 585948272)',
        expectedApp: 'instagram',
        expectedLabel: 'Instagram',
      },
      {
        name: 'Instagram Android in-app browser',
        ua: 'Mozilla/5.0 (Linux; Android 14; SM-S918B Build/UP1A.231005.007; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/123.0.6312.118 Mobile Safari/537.36 Instagram 327.0.0.32.91 Android',
        expectedApp: 'instagram',
        expectedLabel: 'Instagram',
      },
      {
        name: 'Facebook iOS (FBAN/FBAV)',
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/21E219 [FBAN/FBIOS;FBAV/459.0.0.41.108;FBBV/583921011;FBDV/iPhone15,2;FBMD/iPhone;FBSN/iOS;FBSV/17.4;FBSS/3;FBID/phone;FBLC/en_US;FBOP/5]',
        expectedApp: 'facebook',
        expectedLabel: 'Facebook',
      },
      {
        name: 'Facebook Android (FB_IAB / FB4A)',
        ua: 'Mozilla/5.0 (Linux; Android 14; Pixel 7 Build/AP1A.240305.019.A1; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/124.0.6367.82 Mobile Safari/537.36 [FB_IAB/FB4A;FBAV/460.0.0.34.89;]',
        expectedApp: 'facebook',
        expectedLabel: 'Facebook',
      },
      {
        name: 'LINE in-app browser',
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Safari/604.1 Line/14.5.0',
        expectedApp: 'line',
        expectedLabel: 'LINE',
      },
      {
        name: 'TikTok BytedanceWebview',
        ua: 'Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP1A.240305.019.A1; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/124.0.6367.82 Mobile Safari/537.36 BytedanceWebview/d8a21c6',
        expectedApp: 'tiktok',
        expectedLabel: 'TikTok',
      },
      {
        name: 'TikTok Musical_ly iOS',
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/21E219 musical_ly_34.1.0 JsSdk/2.0',
        expectedApp: 'tiktok',
        expectedLabel: 'TikTok',
      },
      {
        name: 'TikTok token',
        ua: 'Mozilla/5.0 (Linux; Android 13; SM-G991B; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/122.0.0.0 Mobile Safari/537.36 TikTok 33.8.4',
        expectedApp: 'tiktok',
        expectedLabel: 'TikTok',
      },
      {
        name: 'Generic Android WebView (; wv)',
        ua: 'Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/UQ1A.240205.002; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/124.0.6367.82 Mobile Safari/537.36',
        expectedApp: 'android-webview',
        expectedLabel: null,
      },
      {
        name: 'Android WebView (Version/4.0 Chrome Mobile without wv)',
        ua: 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/120.0.6099.144 Mobile Safari/537.36',
        expectedApp: 'android-webview',
        expectedLabel: null,
      },
    ]

    for (const tc of webViewCases) {
      it(`detects ${tc.name}`, () => {
        const result = detectInAppBrowser(tc.ua)
        assert.equal(result.isInApp, true)
        assert.equal(result.app, tc.expectedApp)
        assert.equal(result.label, tc.expectedLabel)
      })
    }
  })

  describe('standard browsers (zero false positives)', () => {
    const standardBrowsers: Array<{ name: string; ua: string }> = [
      {
        name: 'Chrome Desktop (macOS)',
        ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
      },
      {
        name: 'Chrome Desktop (Windows)',
        ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
      },
      {
        name: 'Chrome Desktop (Linux)',
        ua: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
      },
      {
        name: 'Chrome Android',
        ua: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36',
      },
      {
        name: 'Chrome iOS (CriOS)',
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/124.0.6367.88 Mobile/15E148 Safari/604.1',
      },
      {
        name: 'Safari Desktop (macOS)',
        ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15',
      },
      {
        name: 'Safari Mobile (iOS)',
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1',
      },
      {
        name: 'Safari iPadOS',
        ua: 'Mozilla/5.0 (iPad; CPU OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1',
      },
      {
        name: 'Firefox Desktop (Linux)',
        ua: 'Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0',
      },
      {
        name: 'Firefox Android',
        ua: 'Mozilla/5.0 (Android 14; Mobile; rv:125.0) Gecko/125.0 Firefox/125.0',
      },
      {
        name: 'Firefox iOS (FxiOS)',
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/125.0 Mobile/15E148 Safari/605.1.15',
      },
      {
        name: 'Edge Desktop (Windows)',
        ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0',
      },
      {
        name: 'Edge Android (EdgA)',
        ua: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.82 Mobile Safari/537.36 EdgA/124.0.2478.50',
      },
      {
        name: 'Edge iOS (EdgiOS)',
        ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 EdgiOS/124.0.2478.50 Mobile/15E148 Safari/605.1.15',
      },
      {
        name: 'Samsung Internet Android',
        ua: 'Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36',
      },
      {
        name: 'TelegramBot crawler (not an in-app WebView)',
        ua: 'TelegramBot (like TwitterBot)',
      },
    ]

    for (const tc of standardBrowsers) {
      it(`does not flag ${tc.name}`, () => {
        const result = detectInAppBrowser(tc.ua)
        assert.deepEqual(result, { isInApp: false, app: null, label: null })
      })
    }
  })
})

describe('hasTelegramWebViewBridge', () => {
  it('detects native Telegram WebView JS bridge globals', () => {
    assert.equal(hasTelegramWebViewBridge({ TelegramWebviewProxy: { postEvent() {} } }), true)
    assert.equal(hasTelegramWebViewBridge({ TelegramWebview: {} }), true)
    assert.equal(hasTelegramWebViewBridge({ TelegramWebviewProxyProto: {} }), true)
  })

  it('returns false when no Telegram WebView bridge is present', () => {
    assert.equal(hasTelegramWebViewBridge(undefined), false)
    assert.equal(hasTelegramWebViewBridge(null), false)
    assert.equal(hasTelegramWebViewBridge({}), false)
    assert.equal(hasTelegramWebViewBridge({ Telegram: {} }), false)
  })
})

describe('isWebAuthnSupported', () => {
  it('returns false when window is undefined (Node/SSR runtime)', () => {
    assert.equal(isWebAuthnSupported(), false)
  })
})
