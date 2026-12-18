import { z } from 'zod'

/**
 * Disable Zod v4's `new Function()` JIT probe so strict CSP (`script-src 'self'`
 * without `'unsafe-eval'`) never emits a `securitypolicyviolation` error.
 */
z.config({ jitless: true })
