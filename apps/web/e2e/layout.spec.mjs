// The first view and the phone layouts: what a person can see and reach without scrolling.
import {expect, test} from "@playwright/test";
import {phone, signIn} from "./helpers.mjs";

const smallScreens = [{width: 390, height: 844}, {width: 375, height: 667}, {width: 320, height: 568}];

test("sign-in is in the first view on every phone size, also below a notice", async ({browser}) => {
  for (const viewport of smallScreens) {
    for (const path of ["/", "/?sign-in=denied", "/?registration=review"]) {
      const context = await browser.newContext({viewport, reducedMotion: "reduce"});
      const page = await context.newPage();
      await page.goto(path);
      const link = page.getByRole("link", {name: "Sign in", exact: true});
      const box = await link.boundingBox();
      const what = `${path} at ${viewport.width}x${viewport.height}`;
      expect(box.height, what).toBeGreaterThanOrEqual(44);
      expect(box.y + box.height, what).toBeLessThanOrEqual(viewport.height);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth), what).toBeLessThanOrEqual(0);
      await context.close();
    }
  }
});

test("the opening shows one picture, sized for the screen, and stands still on request", async ({browser}) => {
  for (const [viewport, file] of [[phone, /security-rack-upright/], [{width: 1280, height: 800}, /security-rack-1536/]]) {
    const context = await browser.newContext({viewport, reducedMotion: "reduce"});
    const page = await context.newPage();
    const pictures = new Set();
    page.on("request", request => { if (/\.webp$/.test(request.url())) pictures.add(request.url()); });
    await page.goto("/");
    const art = page.locator(".opening-art img");
    await expect.poll(() => art.evaluate(image => image.complete && image.naturalWidth)).toBeGreaterThan(0);
    expect(await art.evaluate(image => image.currentSrc)).toMatch(file);
    expect([...pictures]).toHaveLength(1);
    expect(await art.evaluate(image => getComputedStyle(image).animationName)).toBe("none");
    await context.close();
  }
});

test("the first page keeps its honesty statements", async ({page}) => {
  await page.goto("/");
  await expect(page.getByText("Onesa Security never shows sample or simulated data: an empty page means nothing has been reported yet. Features that are not ready are marked Planned.")).toBeVisible();
  await expect(page.getByText("Fixes are planned and approved here. Nothing changes on your systems automatically.")).toBeVisible();
  await expect(page.getByText("Sign in with an approved Onesa account.")).toBeVisible();
});

test("a page that does not exist says so in the tab as well", async ({page}) => {
  await page.goto("/no-such-page");
  await expect(page.getByRole("heading", {level: 1, name: "Page not found"})).toBeVisible();
  await expect(page).toHaveTitle(/^Page not found/);
});

test("tables become labelled cards on a phone and stay tables for assistive technology", async ({browser}) => {
  const context = await browser.newContext({viewport: phone});
  const page = await context.newPage();
  await signIn(page, "analyst", {returnTo: "/assets-endpoints"});
  const table = page.getByRole("table");
  await expect(table.getByRole("columnheader")).toHaveCount(4);
  const row = table.getByRole("row").filter({hasText: "finance-07"});
  const cells = row.getByRole("cell");
  await expect(cells).toHaveCount(4);
  // The name is the card's title; every other value carries its column name.
  expect(await cells.evaluateAll(all => all.map(cell => getComputedStyle(cell, "::before").content.split(" / ")[0]))).toEqual(["none", '"Type"', '"Operating system"', '"Last reported"']);
  const boxes = await Promise.all((await cells.all()).map(cell => cell.boundingBox()));
  for (const box of boxes) expect(box.x + box.width).toBeLessThanOrEqual(phone.width);
  expect(boxes[1].y).toBeGreaterThan(boxes[0].y);
  await context.close();
});
