import { defineConfig } from 'vite'
import { svelte } from '@sveltejs/vite-plugin-svelte'

export default defineConfig({
  plugins: [svelte()],
  build: {
    // Everything is embedded in the executable: no external resource at runtime.
    assetsInlineLimit: 100000,
    sourcemap: false
  }
})
