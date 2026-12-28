import { defineConfig } from 'orval'

export default defineConfig({
  idwick: {
    input: {
      target: process.env.OPENAPI_SPEC ?? '/tmp/idwick-openapi.json',
    },
    output: {
      schemas: {
        path: './src/generated/openapi.ts',
        mode: 'single',
      },
      clean: false,
      prettier: false,
    },
  },
})
