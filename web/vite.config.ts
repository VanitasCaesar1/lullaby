import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { resolve } from 'path'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { '@': resolve(__dirname, 'src') },
  },
  build: {
    outDir: '../static',
    emptyOutDir: false,
    // Fonts are always files. The hosted pages' Content Security Policy allows fonts from this origin only
    // (`font-src 'self'`), so a small font subset inlined as a data: URL was refused and logged on every load.
    assetsInlineLimit: (file: string) => (/\.(woff2?|ttf|otf)$/.test(file) ? false : undefined),
    rollupOptions: {
      output: {
        // react-dom was landing in the entry chunk (the object form only follows each package's main file), so
        // every deploy re-downloaded it. One stable vendor chunk is cached across deploys.
        manualChunks(id: string) {
          if (/node_modules\/(react|react-dom|scheduler|react-router)\//.test(id)) return 'react-vendor'
          // The flow code (the hook and the definitions) is one chunk, loaded with the first page that runs a flow.
          // Rollup adds to a manual chunk the modules only it imports (the step components, a few helpers), so the
          // built chunk is larger than the flow code: `check:size` measures the flow code itself
          // (docs/designs/flows-and-contracts.md, Non-Functional Requirements, and scripts/check-flow-size.mjs).
          if (/\/src\/flows\//.test(id)) return 'flows'
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://localhost:3005',
      '/login': 'http://localhost:3005',
      '/register': 'http://localhost:3005',
      '/refresh': 'http://localhost:3005',
      '/logout': 'http://localhost:3005',
      '/profile': 'http://localhost:3005',
      '/password': 'http://localhost:3005',
      '/2fa': 'http://localhost:3005',
      '/sessions': 'http://localhost:3005',
      '/apps': 'http://localhost:3005',
      '/account': 'http://localhost:3005',
      '/email': 'http://localhost:3005',
      '/phone': 'http://localhost:3005',
      '/identify': 'http://localhost:3005',
      '/reset-password': 'http://localhost:3005',
      '/switch-org': 'http://localhost:3005',
      '/admin': 'http://localhost:3005',
      '/clients': 'http://localhost:3005',
      '/health': 'http://localhost:3005',
      '/security': 'http://localhost:3005',
      '/authorize': 'http://localhost:3005',
      '/token': 'http://localhost:3005',
      '/userinfo': 'http://localhost:3005',
      '/.well-known': 'http://localhost:3005',
      '/organizations': 'http://localhost:3005',
      '/groups': 'http://localhost:3005',
      '/scopes': 'http://localhost:3005',
      '/sso': 'http://localhost:3005',
      '/device': 'http://localhost:3005',
      '/recovery': 'http://localhost:3005',
      '/otp': 'http://localhost:3005',
      '/csrf': 'http://localhost:3005',
      '/credentials': 'http://localhost:3005',
      '/merge': 'http://localhost:3005',
      '/metrics': 'http://localhost:3005',
      '/par': 'http://localhost:3005',
      '/docs': 'http://localhost:3005',
    },
  },
})
