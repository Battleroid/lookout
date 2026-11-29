// Playwright config for the e2e suite. It runs inside deploy/e2e/compose.yml (scripts/e2e.sh,
// `make e2e-isolated`), which shares lookout's network namespace, so lookout is on localhost.
import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: '.',
  testMatch: '*.spec.ts',
  outputDir: 'test-results',
  // One signed-in browser walks the pages in order: TOTP codes are single-use and the
  // virtual authenticator lives in that browser, so nothing runs in parallel or retries.
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: !!process.env.CI,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [['list'], ['html', { open: 'never', outputFolder: 'playwright-report' }]],
  use: {
    baseURL: process.env.E2E_BASE_URL || 'http://localhost:8080',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
