import AxeBuilder from "@axe-core/playwright";
import {expect} from "@playwright/test";
import {WEB} from "./fixture/config.mjs";

export const sections = ["", "ai-security", "ai-agent-traces", "threat-detection", "security-operations", "assets-endpoints",
  "vulnerabilities", "cloud-app-security", "security-upgrades", "compliance-reports", "integrations", "administration"];
export const phone = {width: 375, height: 812};

/** Sign in through the fixture provider's page. mfa: "fresh" | "stale" | "none". */
export async function signIn(page, user, {mfa = "fresh", returnTo = "/"} = {}) {
  await page.goto("/auth/login?" + new URLSearchParams({returnTo}));
  await expect(page.getByRole("heading", {name: "Fixture sign-in"})).toBeVisible();
  await page.getByLabel("Complete a multi-factor check").setChecked(mfa === "fresh");
  await page.getByLabel("The last multi-factor check was 10 minutes ago").setChecked(mfa === "stale");
  await page.getByRole("button", {name: user, exact: true}).click();
  await page.waitForURL(url => url.origin === WEB && !url.pathname.startsWith("/auth/"));
}

/** WCAG 2.2 A/AA checks with axe, plus no sideways scrolling at the current width. */
export async function expectAccessible(page, what) {
  const result = await new AxeBuilder({page}).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  const violations = result.violations.map(v => `${v.id} (${v.nodes.length}): ${v.nodes[0]?.target.join(" ")}`);
  expect(violations, `${what}: axe violations`).toEqual([]);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow, `${what}: page scrolls sideways`).toBeLessThanOrEqual(0);
}

/** The polite live region that confirms a saved action. */
export function announcement(page) {
  return page.locator(".toast-region");
}
