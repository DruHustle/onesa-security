// Browser workflow and accessibility checks against the local e2e fixture (e2e/fixture/start.mjs).
// They prove behaviour on fixture data only; they are not staging or production qualification.
import {defineConfig, devices} from "@playwright/test";
import {WEB} from "./e2e/fixture/config.mjs";

export default defineConfig({
  testDir: "./e2e",
  workers: 1,
  // An accessibility test walks every section with axe; give it room on slower runners.
  timeout: 120_000,
  fullyParallel: false,
  forbidOnly: Boolean(process.env.CI),
  reporter: process.env.CI ? [["list"], ["html", {open: "never", outputFolder: "playwright-report"}]] : "list",
  use: {
    ...devices["Desktop Chrome"],
    baseURL: WEB,
    trace: "retain-on-failure",
    launchOptions: process.env.E2E_CHROME ? {executablePath: process.env.E2E_CHROME} : {},
  },
  webServer: {
    command: "node e2e/fixture/start.mjs",
    url: WEB + "/api/healthz",
    timeout: 120_000,
    reuseExistingServer: false,
    stdout: "pipe",
    gracefulShutdown: {signal: "SIGTERM", timeout: 5_000},
  },
});
