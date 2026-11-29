import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { rscKit } from '@rsc-kit/core/vite'
import { nitro } from 'nitro/vite'
import { fileURLToPath } from 'node:url'

export default defineConfig({
  // APP_URL's port: passkeys are bound to the origin the browser is on, in
  // development as in production.
  server: { port: 3000, strictPort: true },
  plugins: [
    nitro({ preset: 'node', serveStatic: 'inline' }),
    rscKit({
      sourceDir: 'resources/js',
      // Go writes what it offers - the actions, and every name rpc() may
      // call - as dev and every build start, and again when rsc/ changes.
      hostManifest: { command: ['go', 'run', '.', '-manifest', 'rsc-host.json'], watch: ['rsc', 'main.go'] },
      // What the browser reaches on Go directly: the passkey ceremonies and
      // the link in a verification email.
      backendPaths: ['/auth', '/passkeys', '/user/passkeys'],
    }),
    react({ compiler: true }),
    tailwindcss(),
  ],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./resources/js', import.meta.url)),
    },
  },
})
