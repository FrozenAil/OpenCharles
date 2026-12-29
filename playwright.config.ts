import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  reporter: "list",
  use: {
    baseURL: "http://127.0.0.1:1420",
    locale: "en-US",
  },
  projects: [
    {
      name: "webkit",
      use: {
        browserName: "webkit",
        viewport: { width: 1400, height: 880 },
      },
    },
  ],
  webServer: {
    command: "corepack pnpm dev --host 127.0.0.1 --port 1420",
    env: {
      COREPACK_ENABLE_DOWNLOAD_PROMPT: "0",
    },
    url: "http://127.0.0.1:1420",
    reuseExistingServer: !process.env.CI,
    timeout: 30_000,
  },
});
