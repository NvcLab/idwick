import { defineConfig } from 'orval'

export default defineConfig({
  idwick: {
    input: {
      target: process.env.OPENAPI_SPEC ?? '/tmp/idwick-openapi.json',
    },
    output: {
      target: './src/api/generated.ts',
      mode: 'single',
      client: 'fetch',
      clean: false,
      prettier: false,
      override: {
        mutator: {
          path: './src/api/mutator.ts',
          name: 'customFetch',
        },
      },
    },
  },
})
