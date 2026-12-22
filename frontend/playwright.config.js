import { defineConfig } from '@playwright/test'

const production = process.env.WEBGUARD_TEST_BUILD === 'yes'

export default defineConfig({
  testDir: './tests',
  use: {
    baseURL: 'http://127.0.0.1:5174',
    channel: process.platform === 'win32' ? 'msedge' : undefined
  },
  webServer: [{
    command: (production
      ? 'npm run build -- --outDir dist/qa && npm exec -- vite preview --outDir dist/qa'
      : 'npm run dev --') + ' --host 127.0.0.1 --port 5174 --strictPort',
    env: { VITE_API_URL:'http://127.0.0.1:8017', VITE_TEST_FIXTURES:'yes' },
    url: 'http://127.0.0.1:5174'
  }, {
    cwd: '../backend',
    command: (process.platform === 'win32' ? '.venv\\Scripts\\python.exe' : '.venv/bin/python') +
      ' -m uvicorn browser_api:app --app-dir tests --host 127.0.0.1 --port 8017 --no-access-log --no-proxy-headers',
    env: { GOOGLE_SAFE_BROWSING_API_KEY:' ' },
    url: 'http://127.0.0.1:8017/api/health'
  }]
})
