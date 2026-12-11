import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Build output goes to web/dist, which the Go binary embeds via go:embed.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
  server: {
    proxy: {
      '/api': 'http://127.0.0.1:8090',
    },
  },
});
