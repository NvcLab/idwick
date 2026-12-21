import path from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, './src'),
    },
  },
  build: {
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: 'vendor-react',
              test: /[\\/]node_modules[\\/](react|react-dom|scheduler|react-router)[\\/]/,
              priority: 30,
            },
            {
              name: 'vendor-uqr',
              test: /[\\/]node_modules[\\/]uqr[\\/]/,
              priority: 20,
            },
            {
              name: 'vendor-date-fns',
              test: /[\\/]node_modules[\\/]date-fns[\\/]/,
              priority: 20,
            },
            {
              name: 'vendor-table',
              test: /[\\/]node_modules[\\/]@tanstack[\\/](react-table|table-core)[\\/]/,
              priority: 20,
            },
            {
              name: 'vendor-webauthn',
              test: /[\\/]node_modules[\\/]@simplewebauthn[\\/]browser[\\/]/,
              priority: 20,
            },
            {
              name: 'vendor-motion',
              test: /[\\/]node_modules[\\/](motion|motion-dom|motion-utils|framer-motion)[\\/]/,
              priority: 10,
            },
            {
              name: 'vendor-i18n',
              test: /[\\/]node_modules[\\/](i18next|react-i18next|i18next-browser-languagedetector)[\\/]/,
              priority: 10,
            },
            {
              name: 'vendor-data',
              test: /[\\/]node_modules[\\/](@tanstack[\\/](react-query|query-core)|openapi-fetch|zod|react-hook-form|@hookform[\\/]resolvers)[\\/]/,
              priority: 10,
            },
          ],
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8080',
      '/oauth': 'http://127.0.0.1:8080',
      '/.well-known': 'http://127.0.0.1:8080',
      '/openapi.json': 'http://127.0.0.1:8080',
    },
  },
})
