// The core jobs, pressing the same buttons a member would, against the real API on fixture data.
import {readFile} from "node:fs/promises";
import {expect, test} from "@playwright/test";
import {announcement, expectAccessible, phone, signIn} from "./helpers.mjs";

test.describe.configure({mode: "serial"});

test("a first visit explains the product and offers sign-in", async ({page}) => {
  await page.goto("/");
  await expect(page.getByRole("heading", {level: 1})).toBeVisible();
  await expect(page.getByRole("heading", {name: "Four ways to stay in control"})).toBeVisible();
  await expect(page.getByRole("link", {name: "Sign in", exact: true})).toHaveAttribute("href", /\/auth\/login/);
  await expect(page.getByRole("link", {name: "Create an account"})).toBeVisible();
});

test("an analyst sees what needs attention and goes straight to it", async ({page}) => {
  await signIn(page, "analyst");
  await expect(page.getByRole("heading", {name: "Security overview"})).toBeVisible();
  await expect(page.getByText("3 alerts need action", {exact: true})).toBeVisible();
  await expect(page.getByText("4 weaknesses to review", {exact: true})).toBeVisible();
  await expect(page.getByRole("link", {name: "7 waiting for you: open the overview"})).toBeVisible();
  // warehouse-02 was added again every week: three entries, but one computer.
  await page.getByRole("link", {name: /^Reported systems\s*4\s*All systems/}).click();
  await expect(page).toHaveURL(/\/assets-endpoints$/);
  await expect(page.getByText("finance-07").first()).toBeVisible();
  await expect(page.getByRole("row").filter({hasText: "warehouse-02"})).toHaveCount(3);
  await expect(page.getByText("4 systems", {exact: true})).toBeVisible();
  await page.goto("/assets-endpoints?q=warehouse");
  await expect(page.getByText("1 of 4 systems", {exact: true})).toBeVisible();
});

test("everyone is told that a system went quiet, and only administrators that its collector ended", async ({browser}) => {
  for (const [user, mfa] of [["viewer", "none"], ["analyst", "fresh"]]) {
    const context = await browser.newContext();
    const page = await context.newPage();
    await signIn(page, user, {mfa});
    const quiet = page.getByRole("listitem").filter({hasText: "warehouse-02 has not reported for 3 days"});
    await expect(quiet).toContainText(/Last report \d{1,2} \w+ \d{4}, \d{2}:\d{2} UTC\./);
    await expect(page.getByText(/Warehouse(,| collector)/)).toHaveCount(0);
    await quiet.getByRole("link", {name: /^View system.*warehouse-02 has not reported for 3 days$/}).click();
    await expect(page).toHaveURL(/\/assets-endpoints$/);
    // Quiet systems come first, and no other system carries the mark.
    await expect(page.getByRole("row").nth(1)).toContainText(/warehouse-02\s*Quiet/);
    await expect(page.getByRole("row").filter({hasText: "Quiet"})).toHaveCount(1);
    await context.close();
  }
});

test("an admin retires a system with one revoke, and the overview stops mentioning it", async ({page}) => {
  await signIn(page, "admin");
  await expect(page.getByText("warehouse-02 has not reported for 3 days", {exact: true})).toBeVisible();
  await page.getByRole("link", {name: /^Open Integrations.*“Warehouse collector” has ended$/}).click();
  await expect(page).toHaveURL(/\/integrations$/);
  // It is the only one to replace or revoke, so it comes before newer collectors.
  await expect(page.getByText("Those to replace or revoke come first. Credentials are")).toBeVisible();
  await expect(page.locator(".collector-item")).toContainText([/^Warehouse collector.*Replace or revoke/, /^e2e-linux-collector/, /^Warehouse, a week before/, /^Warehouse, two weeks before/]);
  await expect(page.getByText("Replace or revoke", {exact: true})).toHaveCount(1);
  const ended = page.getByRole("listitem").filter({hasText: "Warehouse collector"});
  await expect(ended).toContainText("Expired");
  await ended.getByRole("button", {name: "Revoke"}).click();
  await expect(ended).toContainText("It has already ended. Revoke it if you no longer need it. This can’t be undone");
  await ended.getByRole("button", {name: "Revoke now"}).press("Enter");
  await expect(announcement(page)).toContainText("Collector “Warehouse collector” revoked.");
  await expect(page.getByText("Newest first. Credentials are")).toBeVisible();
  await expect(page.getByText("Replace or revoke", {exact: true})).toHaveCount(0);
  // The button is gone. Whoever uses the keyboard goes on at the list, not at the top of the page.
  await expect(page.getByRole("heading", {name: "Collectors", exact: true})).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(page.locator(".collector-item").first().getByRole("button", {name: "Revoke"})).toBeFocused();
  await page.goto("/");
  await expect(page.getByText("3 alerts need action", {exact: true})).toBeVisible();
  await expect(page.getByText(/warehouse/i)).toHaveCount(0);
  await page.goto("/assets-endpoints");
  await expect(page.getByRole("row").filter({hasText: "warehouse-02"})).toContainText(["No longer watched", "Older entry", "Older entry"]);
});

test("empty history tabs distinguish active work from an empty workspace", async ({page}) => {
  await signIn(page, "analyst", {returnTo: "/security-operations?view=closed"});
  await expect(page.getByRole("heading", {name: "No closed alerts in this view"})).toBeVisible();
  await page.getByRole("link", {name: "Review active alerts"}).click();
  await expect(page.getByRole("article").first()).toBeVisible();
  await page.goto("/vulnerabilities?view=reviewed");
  await expect(page.getByRole("heading", {name: "No reviewed weaknesses in this view"})).toBeVisible();
  await page.getByRole("link", {name: "See pending reviews"}).click();
  await expect(page.getByRole("article").first()).toBeVisible();
});

test("an analyst investigates and closes an alert, and finds it under Closed", async ({page}) => {
  await signIn(page, "analyst", {returnTo: "/security-operations"});
  await expect(page.getByRole("link", {name: /Needs action/})).toHaveAttribute("aria-current", "page");
  const alert = page.getByRole("article").filter({hasText: "Repeated authentication failures"});
  await alert.getByRole("button", {name: "Start investigation"}).click();
  await expect(announcement(page)).toContainText("Investigation started. You are the investigator.");
  await expect(alert).toContainText("Investigator: you");
  await expect(alert).toContainText("Across 2 systems: db-01 and web-01 (some events name no system)");
  await alert.locator("summary", {hasText: /evidence event/}).click();
  await expect(alert.getByText("Failed sign-in").first()).toBeVisible();
  await expect(alert.getByRole("listitem").filter({hasText: "db-01"}).first()).toBeVisible();
  await expectAccessible(page, "alert with evidence open");
  await expect(alert.getByRole("button", {name: "Close alert"})).toBeDisabled();
  await alert.getByLabel("What did you find?").fill("Password spraying from one address; account locked and reset.");
  await alert.getByRole("button", {name: "Close alert"}).click();
  await expect(announcement(page)).toContainText("Alert closed. Find it under Closed.");
  await page.getByRole("link", {name: /^Closed/}).click();
  const closed = page.getByRole("article").filter({hasText: "Repeated authentication failures"});
  await expect(closed).toContainText("Outcome: Password spraying from one address");
  await expect(closed.getByRole("button", {name: "Reopen investigation"})).toBeVisible();
});

test("an analyst records a weakness review without a preselected outcome", async ({page}) => {
  await signIn(page, "analyst", {returnTo: "/vulnerabilities"});
  const finding = page.getByRole("article").filter({hasText: "Outdated OpenSSL package"});
  await expect(finding.getByText("System: web-01", {exact: true})).toBeVisible();
  await finding.locator("summary", {hasText: "Record a review"}).click();
  for (const radio of await finding.getByRole("radio").all()) await expect(radio).not.toBeChecked();
  await expectAccessible(page, "review form open");
  await finding.locator("summary", {hasText: "Record a review"}).hover();
  await expectAccessible(page, "review form open, pointer on its button");
  const save = finding.getByRole("button", {name: "Save review"});
  await expect(save).toBeDisabled();
  await finding.getByRole("radio", {name: /Risk accepted/}).check();
  await finding.getByLabel("Evidence reference").fill("ticket-4411");
  await finding.getByLabel("Note", {exact: true}).fill("Vendor patch is scheduled for the January window.");
  await save.click();
  await expect(announcement(page)).toContainText("Review recorded: Risk accepted for “Outdated OpenSSL package”.");
  await page.getByRole("link", {name: /^Reviewed/}).click();
  await expect(page.getByRole("article").filter({hasText: "Outdated OpenSSL package"})).toBeVisible();
});

test("a fix plan goes from analyst to owner, and the owner's note survives the multi-factor check", async ({browser}) => {
  const analystContext = await browser.newContext();
  const analyst = await analystContext.newPage();
  await signIn(analyst, "analyst", {returnTo: "/security-upgrades"});
  await expectAccessible(analyst, "propose form");
  await analyst.getByLabel("Weakness to fix").selectOption({label: "CRITICAL · Remote desktop exposed without network level authentication"});
  await analyst.getByLabel("Type of change").selectOption("configuration_hardening");
  await analyst.getByLabel("What would change").fill("Require network level authentication for RDP on finance-07.");
  await analyst.getByLabel("Impact and maintenance window").fill("One reboot in the Tuesday maintenance window; users reconnect.");
  await analyst.getByLabel("How to undo it").fill("Revert the policy link and reboot; restore takes ten minutes.");
  await analyst.getByRole("button", {name: "Submit for owner review"}).click();
  await expect(announcement(analyst)).toContainText("Plan submitted.");
  await analystContext.close();

  // The owner last verified 10 minutes ago: reading works, deciding needs a fresh check.
  const ownerContext = await browser.newContext();
  const owner = await ownerContext.newPage();
  await signIn(owner, "owner1", {mfa: "stale"});
  await expect(owner.getByText("1 fix plan waits for your decision", {exact: true})).toBeVisible();
  await owner.getByRole("link", {name: /^Decide/}).click();
  await expect(owner).toHaveURL(/\/security-upgrades$/);
  const plan = owner.getByRole("article").filter({hasText: "Require network level authentication for RDP"});
  await expect(plan).toContainText("Fixes: Remote desktop exposed without network level authentication");
  await expect(plan).toContainText("Proposed by Ana Analyst");
  await expect(plan).not.toContainText("auth0|");
  const reason = "Checked impact and rollback with the IT lead.";
  await plan.getByLabel("Reason for your decision").fill(reason);
  await plan.getByRole("button", {name: "Approve plan"}).click();
  await plan.getByRole("link", {name: "Verify with multi-factor authentication"}).click();
  await expect(owner.getByText("Multi-factor check requested")).toBeVisible();
  await owner.getByRole("button", {name: "owner1", exact: true}).click();
  await expect(owner).toHaveURL(/\/security-upgrades$/);
  const back = owner.getByRole("article").filter({hasText: "Require network level authentication for RDP"});
  await expect(back.getByLabel("Reason for your decision")).toHaveValue(reason);
  await back.getByRole("button", {name: "Approve plan"}).click();
  await expect(announcement(owner)).toContainText("Plan approved.");
  const decided = owner.locator("section").filter({has: owner.getByRole("heading", {name: "Decided plans"})});
  await expect(decided).toContainText(`Approved by you: ${reason}`);
  await ownerContext.close();
});

test("an analyst searches weaknesses and downloads alerts as a spreadsheet file", async ({page}) => {
  await signIn(page, "analyst", {returnTo: "/vulnerabilities"});
  await page.getByLabel("Search weaknesses").fill("openssh");
  await page.getByLabel("Search weaknesses").press("Enter");
  await expect(page).toHaveURL(/\/vulnerabilities\?q=openssh$/);
  await expect(page.getByRole("article").filter({hasText: "OpenSSH allows password authentication"})).toBeVisible();
  await expect(page.getByRole("article").filter({hasText: "Remote desktop exposed"})).toHaveCount(0);
  await page.getByRole("link", {name: /^All/}).click();
  await expect(page).toHaveURL(/view=all&q=openssh$/);
  await expect(page.getByLabel("Search weaknesses")).toHaveValue("openssh");
  await expectAccessible(page, "weakness search results");
  await page.getByLabel("Search weaknesses").fill("no such weakness");
  await page.getByLabel("Search weaknesses").press("Enter");
  await expect(page.getByRole("heading", {name: "No matches"})).toBeVisible();
  await page.getByRole("link", {name: "Clear the search"}).click();
  await expect(page).toHaveURL(/\/vulnerabilities\?view=all$/);

  await page.goto("/security-operations");
  const download = page.waitForEvent("download");
  await page.getByRole("link", {name: "Download CSV"}).click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/^onesa-security-alerts-\d{4}-\d{2}-\d{2}\.csv$/);
  const csv = (await readFile(await file.path())).toString("utf8");
  expect(csv.startsWith("\ufeffRaised (UTC),Severity,Status,Alert,")).toBe(true);
  expect(csv).toContain("Repeated authentication failures");
  expect(csv.split("\r\n")[0].endsWith(",Alert ID,Systems")).toBe(true);
  expect(csv).toContain(",db-01; web-01; some events name no system\r\n");
});

test("an AI check explains its decision in plain words", async ({page}) => {
  await signIn(page, "analyst", {returnTo: "/ai-security"});
  await page.getByRole("button", {name: "Prompt injection"}).click();
  await page.getByRole("button", {name: "Run check"}).click();
  await expect(page.getByText("Blocked", {exact: true})).toBeVisible();
  await expect(page.getByText(/attempt to override the AI’s instructions/)).toBeVisible();
  await expectAccessible(page, "AI check result");
  await expect(page.getByText("Only administrators and owners can change this policy.")).toBeVisible();
  await expect(page.getByRole("button", {name: "Save policy"})).toHaveCount(0);
});

test("an admin changes the AI guardrail policy, and the choice survives the multi-factor check", async ({page}) => {
  await signIn(page, "admin", {mfa: "stale", returnTo: "/ai-security"});
  const policy = page.locator(".panel").filter({has: page.getByRole("heading", {name: "Your guardrail policy"})});
  await expect(policy.getByRole("button", {name: "Save policy"})).toBeDisabled();
  await policy.getByRole("checkbox", {name: /Mask email addresses/}).uncheck();
  await expect(policy.getByText("Warning: email addresses will reach the model unmasked.")).toBeVisible();
  await expectAccessible(page, "policy editor with a change");
  await policy.getByRole("button", {name: "Save policy"}).click();
  await policy.getByRole("link", {name: "Verify with multi-factor authentication"}).click();
  await expect(page.getByText("Multi-factor check requested")).toBeVisible();
  await page.getByRole("button", {name: "admin", exact: true}).click();
  await expect(page).toHaveURL(/\/ai-security$/);
  const back = page.locator(".panel").filter({has: page.getByRole("heading", {name: "Your guardrail policy"})});
  await expect(back.getByRole("checkbox", {name: /Mask email addresses/})).not.toBeChecked();
  await back.getByRole("button", {name: "Save policy"}).click();
  await expect(announcement(page)).toContainText("Guardrail policy saved.");
  await expect(back.locator(".info-list")).toContainText("Policy version1");
  await expect(back.locator(".info-list")).toContainText("Mask email addressesOff");
  await expect(back.getByRole("button", {name: "Save policy"})).toBeDisabled();
});

test("an admin adds a collector, copies its one-time credential, and revokes it", async ({page}) => {
  await signIn(page, "admin", {mfa: "stale", returnTo: "/integrations"});
  await expect(page.getByRole("heading", {name: "Integrations", level: 1})).toBeVisible();
  await expect(page.getByRole("listitem").filter({hasText: "e2e-linux-collector"})).toContainText("Active");
  await page.getByLabel("Collector name").fill("Head office servers");
  await page.getByRole("button", {name: "Add collector"}).click();
  await page.getByRole("link", {name: "Verify with multi-factor authentication"}).click();
  await expect(page.getByText("Multi-factor check requested")).toBeVisible();
  await page.getByRole("button", {name: "admin", exact: true}).click();
  await expect(page).toHaveURL(/\/integrations$/);
  await expect(page.getByLabel("Collector name")).toHaveValue("Head office servers");
  await page.getByRole("button", {name: "Add collector"}).click();
  await expect(page.getByRole("heading", {name: "Copy the credential for “Head office servers” now"})).toBeVisible();
  await expect(page.getByLabel("Collector credential")).toHaveValue(/^[0-9a-f-]{36}\.[A-Za-z0-9_-]{40,}$/);
  await expectAccessible(page, "one-time collector credential");
  await page.getByRole("button", {name: "I have stored it"}).click();
  const added = page.getByRole("listitem").filter({hasText: "Head office servers"});
  await expect(added).toContainText("Active");
  await expect(page.getByLabel("Collector credential")).toHaveCount(0);
  await added.getByRole("button", {name: "Revoke"}).click();
  await expect(added).toContainText("Its credential stops working at once, and its systems may no longer be watched. This can’t be undone");
  await added.getByRole("button", {name: "Revoke now"}).click();
  await expect(announcement(page)).toContainText("Collector “Head office servers” revoked.");
  await expect(added).toContainText("Revoked");
  await expect(added.getByRole("button", {name: "Revoke"})).toHaveCount(0);
});

test("a viewer is told what they can do instead of meeting dead ends", async ({page}) => {
  await signIn(page, "viewer", {mfa: "none", returnTo: "/security-operations"});
  await expect(page.getByText("You have view-only access.")).toBeVisible();
  await expect(page.getByRole("button", {name: "Start investigation"})).toHaveCount(0);
  await page.goto("/ai-agent-traces");
  await expect(page.getByRole("heading", {name: "Your role can’t open this section"})).toBeVisible();
  await expect(page.getByText("analysts, administrators and owners")).toBeVisible();
  await page.getByRole("link", {name: "Go to the overview"}).click();
  await expect(page.getByRole("heading", {name: "Security overview"})).toBeVisible();
});

test("an account without the product grant can request access", async ({page}) => {
  await page.setViewportSize(phone);
  await signIn(page, "nogrant");
  await expect(page.getByRole("heading", {name: "Onesa Security access needed"})).toBeVisible();
  await expect(page.getByRole("link", {name: "Request Onesa Security access"})).toHaveAttribute("href", "https://account.onesa.eu/account#product-access");
});

test("signing out confirms it and offers sign-in again", async ({page}) => {
  await signIn(page, "analyst");
  await page.getByRole("link", {name: "Sign out"}).click();
  await expect(page.getByText("You have signed out of Onesa Security.")).toBeVisible();
  await expect(page.getByRole("link", {name: "Sign in", exact: true})).toBeVisible();
});

test("signing out sticks even when a late response writes the old session back", async ({page, context}) => {
  await signIn(page, "analyst");
  const session = (await context.cookies()).filter(cookie => /^__session(__\d+)?$/.test(cookie.name));
  expect(session.length).toBeGreaterThan(0);
  await page.getByRole("link", {name: "Sign out"}).click();
  await expect(page.getByText("You have signed out of Onesa Security.")).toBeVisible();
  // A link prefetch that was in flight during sign-out answers late and restores the old cookie.
  await context.addCookies(session);
  await page.goto("/security-operations");
  await expect(page.getByRole("heading", {name: "Fixture sign-in"})).toBeVisible();
  expect((await context.cookies()).filter(cookie => /^__session(__\d+)?$/.test(cookie.name))).toEqual([]);
  // Signing in again is a new session: the ended-session marker is still set, and it is unaffected.
  await signIn(page, "analyst", {returnTo: "/security-operations"});
  await expect(page.getByRole("heading", {name: "Security Operations"})).toBeVisible();
  await page.reload();
  await expect(page.getByRole("heading", {name: "Security Operations"})).toBeVisible();
});

test("the Onesa Security lockup reads as one name and keeps one line", async ({browser}) => {
  async function expectLockup(page, lockup) {
    const word = lockup.locator(".lockup-word");
    const small = word.locator("small");
    await expect(word).toHaveText("onesa security");
    expect(await small.evaluate(e => [getComputedStyle(e).display, getComputedStyle(e).verticalAlign])).toEqual(["inline", "baseline"]);
    const [mark, wordBox, smallBox] = await Promise.all([lockup.locator(".lockup-mark").boundingBox(), word.boundingBox(), small.boundingBox()]);
    // Mark, "onesa" and "security" left to right on one line, without overflowing the screen.
    expect(mark.x + mark.width).toBeLessThanOrEqual(wordBox.x + 1);
    expect(smallBox.y).toBeGreaterThanOrEqual(wordBox.y - 1);
    expect(smallBox.y + smallBox.height).toBeLessThanOrEqual(wordBox.y + wordBox.height + 1);
    expect(smallBox.x + smallBox.width).toBeLessThanOrEqual(page.viewportSize().width);
    expect(await lockup.evaluate(e => e.scrollWidth <= e.clientWidth + 1)).toBe(true);
  }
  const narrow = {width: 320, height: 640};
  for (const viewport of [{width: 1440, height: 900}, phone, narrow]) {
    for (const textSize of ["100%", "200%"]) {
      const context = await browser.newContext({viewport});
      const page = await context.newPage();
      await page.goto("/");
      await page.addStyleTag({content: `html { font-size: ${textSize} !important; }`});
      await expectLockup(page, page.locator(".lockup"));
      await signIn(page, "analyst");
      await page.addStyleTag({content: `html { font-size: ${textSize} !important; }`});
      const header = page.getByRole("link", {name: "Onesa Security", exact: true});
      await expect(header).toHaveAttribute("href", "/");
      await expectLockup(page, header);
      await context.close();
    }
  }
});
