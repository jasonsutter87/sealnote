import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: 'e2e',
  use: { baseURL: 'http://127.0.0.1:8799', permissions: ['clipboard-read', 'clipboard-write'] },
  webServer: {
    command: 'SEALNOTE_DATA=./test-results/e2e-data PORT=8799 node --no-warnings server.js',
    url: 'http://127.0.0.1:8799/healthz',
    reuseExistingServer: false,
  },
});
