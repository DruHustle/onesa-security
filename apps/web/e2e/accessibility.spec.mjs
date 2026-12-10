// Every page, for each kind of member, at desktop width and on a 375 px phone, in light
// and dark mode: WCAG 2.2 A/AA checks with axe and no sideways scrolling. Fixture data only.
import {expect, test} from "@playwright/test";
import {expectAccessible, phone, sections, signIn} from "./helpers.mjs";

for (const colorScheme of ["light", "dark"]) {
  test(`signed-out pages are accessible (${colorScheme})`, async ({browser}) => {
    for (const viewport of [{width: 1280, height: 800}, phone]) {
      const context = await browser.newContext({viewport, colorScheme});
      const page = await context.newPage();
      for (const path of ["/", "/?sign-in=denied", "/?registration=review", "/no-such-page"]) {
        await page.goto(path);
        await expect(page.locator("h1")).toBeVisible();
        await expectAccessible(page, `${path} at ${viewport.width}px`);
      }
      await context.close();
    }
  });
}

const members = [
  {user: "viewer", mfa: "none", colorScheme: "light"},
  {user: "analyst", mfa: "fresh", colorScheme: "light"},
  {user: "owner1", mfa: "fresh", colorScheme: "light"},
  {user: "admin", mfa: "fresh", colorScheme: "dark"},
];
for (const {user, mfa, colorScheme} of members) {
  for (const viewport of [{width: 1440, height: 900}, phone]) {
    test(`${user}: every section is accessible at ${viewport.width}px (${colorScheme})`, async ({browser}) => {
      const context = await browser.newContext({viewport, colorScheme});
      const page = await context.newPage();
      await signIn(page, user, {mfa});
      for (const section of sections) {
        await page.goto("/" + section);
        await expect(page.locator("h1")).toBeVisible();
        await expectAccessible(page, `${user} /${section} at ${viewport.width}px`);
      }
      await context.close();
    });
  }
}

test("accounts without access get an accessible explanation", async ({browser}) => {
  for (const user of ["nogrant", "outsider"]) {
    const context = await browser.newContext({viewport: phone});
    const page = await context.newPage();
    await signIn(page, user, {mfa: "fresh"});
    await expect(page.locator("h1")).toBeVisible();
    await expectAccessible(page, user);
    await context.close();
  }
});
