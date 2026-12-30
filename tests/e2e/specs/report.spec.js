// Host reports: the dialog on the dashboard, the page that shows the
// report, the way back, and the same report saved as a file.
const fs = require("node:fs");
const { test, expect } = require("@playwright/test");
const { signedIn, field, watchConsole } = require("../helpers");

const NAME = "edge <b>gw</b>";

test.describe("host report @e2e", () => {
  test("a period is chosen, the report opens in the application, and there is a way back", async ({ page, context }) => {
    const acc = await signedIn(page, "report");
    const prof = await (await page.request.post("/api/profiles", { data: { name: "Rapid", interval_s: 5, ping_count: 3, packet_size: 56, is_default: false } })).json();
    const folder = await (await page.request.post("/api/nodes", { data: { kind: "folder", name: "Uplinks" } })).json();
    const created = await page.request.post("/api/nodes", { data: { kind: "host", name: NAME, host: "127.0.0.1", description: "<i>report</i> test", parent_id: folder.id, profile_id: prof.id } });
    expect(created.ok(), await created.text()).toBeTruthy();
    const host = await created.json();
    await page.reload();

    // a report is about one host: a folder has no button for it
    await page.locator(".tree-row", { hasText: "Uplinks" }).first().click();
    await expect(page.locator(".pill", { hasText: "Route" })).toBeHidden();
    await expect(page.locator(".pill", { hasText: "Report" })).toBeHidden();
    await page.locator(".tree-row", { hasText: NAME }).click();
    await expect(page.locator(".pill", { hasText: "Report" })).toBeVisible();
    await expect.poll(async () => (await (await page.request.get("/api/status")).json()).length, { timeout: 45_000, message: "no probe cycle stored" }).toBeGreaterThan(0);
    // a period ends at a whole second: a cycle stored in the current one is not in it yet
    await page.waitForTimeout(1500);

    const errors = watchConsole(page);
    await page.locator(".pill", { hasText: "Report" }).click();
    const modal = page.locator(".modal");
    await expect(modal.locator("h3")).toHaveText("Report for " + NAME);
    const create = modal.locator("button", { hasText: "Create report" });

    // a range that ends before it starts is stopped in the dialog
    await field(modal, "From").fill("2026-06-02T10:00");
    await field(modal, "To").fill("2026-06-01T10:00");
    await create.click();
    await expect(modal.locator(".error-text")).toHaveText("Pick a valid From / To range");

    // a period the host has no measurements in: the dialog stays and says so
    await modal.locator(".report-presets button", { hasText: "Previous month" }).click();
    await expect(modal.locator(".error-text")).toHaveText("");
    await create.click();
    await expect(modal.locator(".error-text")).toHaveText("this host has no measurements in that period");
    await expect(create).toBeEnabled();
    await expect(page).toHaveURL(/#\/dashboard|\/$/);

    // the report opens as a page of the application, the way back above it
    await modal.locator(".report-presets button", { hasText: "Last 24 hours" }).click();
    await create.click();
    await expect(page).toHaveURL(new RegExp(`#/report\\?host=${host.id}&from=\\d+&to=\\d+$`));
    await expect(page.locator(".modal")).toHaveCount(0);
    const report = page.locator(".report-page .report");
    await expect(report.locator("h1")).toHaveText(NAME);
    await expect(page.locator(".nav-links a.active")).toHaveText("Dashboard");
    await expect(page.locator(".report-bar button").first()).toHaveText("Back to dashboard");
    // the bar comes first, the report under it
    expect(await page.evaluate(() => document.querySelector(".report-bar").getBoundingClientRect().bottom <= document.querySelector(".report-page").getBoundingClientRect().top)).toBe(true);
    await expect(report.locator(".meta")).toContainText("127.0.0.1");
    await expect(report.locator(".meta")).toContainText(acc.org);
    await expect(report.locator(".meta")).toContainText("<i>report</i> test");
    await expect(report.locator("#summary")).not.toBeEmpty();
    await expect(report.locator(".tiles .tile")).toHaveCount(5);
    await expect(report.locator(".chart svg")).toBeVisible();
    await expect(report.locator("#breakdown tbody tr").first()).toBeVisible();
    await expect(report.locator("h2", { hasText: "How to read this report" })).toBeVisible();
    // stored names are text, and the report is styled by the application
    expect(await report.locator("h1 b, .meta i, script, style, [style]").count()).toBe(0);
    expect(await report.locator(".tile").first().evaluate((el) => getComputedStyle(el).borderTopStyle)).toBe("solid");
    expect(await report.locator(".chart .b-med, .chart .b-dot").first().evaluate((el) => getComputedStyle(el).stroke + getComputedStyle(el).fill)).toMatch(/rgb/);

    // both themes
    const ink = () => report.locator("h1").evaluate((el) => getComputedStyle(el).color);
    const dark = await ink();
    await page.locator('.nav-right button[title="Toggle theme"]').click();
    await expect.poll(ink).not.toBe(dark);
    await expect(report.locator("h1")).toHaveText(NAME); // the report survives the switch

    // the same report as a file that stands on its own
    const [download] = await Promise.all([page.waitForEvent("download"), page.locator(".report-bar button", { hasText: "Save as file" }).click()]);
    const filename = download.suggestedFilename();
    expect(filename).toMatch(/^driftband-report-edge-b-gw-b-\d{8}-\d{8}\.html$/);
    await expect(page.locator(".toast.ok", { hasText: "Report saved: " + filename })).toBeVisible();
    const path = test.info().outputPath(filename);
    await download.saveAs(path);
    const doc = fs.readFileSync(path, "utf8");
    expect(doc).toContain("edge &lt;b&gt;gw&lt;/b&gt;");
    for (const bad of ["<script", "<b>gw", "<link", "<img", "http://", "https://"]) {
      expect(doc.toLowerCase(), bad).not.toContain(bad);
    }
    const file = await context.newPage();
    const requests = [];
    file.on("request", (r) => requests.push(r.url()));
    const fileErrors = watchConsole(file);
    await file.goto("file://" + path);
    await expect(file.locator("h1")).toHaveText(NAME);
    await expect(file.locator(".chart svg")).toBeVisible();
    expect(await file.locator(".tile").first().evaluate((el) => getComputedStyle(el).borderTopStyle)).toBe("solid");
    expect(requests.filter((u) => !u.startsWith("file://"))).toEqual([]);
    expect(fileErrors).toEqual([]);
    await file.close();

    // the address names the report: after a reload it is built again, once
    // the reader asks for it (an address alone starts no work)
    let built = 0;
    page.on("request", (rq) => { if (rq.method() === "POST" && /\/api\/nodes\/\d+\/report$/.test(rq.url())) built++; });
    await page.reload();
    await expect(page.locator("#report-create")).toBeVisible();
    await expect(page.locator(".report-bar button", { hasText: "Print" })).toBeDisabled();
    expect(built).toBe(0);
    await page.locator("#report-create").click();
    await expect(page.locator(".report-page .report h1")).toHaveText(NAME);
    expect(built).toBe(1);
    await expect(page.locator(".report-bar button", { hasText: "Print" })).toBeEnabled();

    // back to the dashboard, to the host the report was about
    await page.locator(".report-bar button", { hasText: "Back to dashboard" }).click();
    await expect(page).toHaveURL(/#\/dashboard$/);
    await expect(page.locator(".chart-card .label-line").first()).toContainText(NAME);
    await page.goBack();
    await expect(page.locator(".report-page .report h1")).toHaveText(NAME);

    // an address that names no report, or somebody else's host
    await page.goto("/#/report?host=999999999&from=1&to=2");
    await page.locator("#report-create").click();
    await expect(page.locator(".report-page .error-text")).toHaveText(/host not found|period/);
    await expect(page.locator(".report-bar button", { hasText: "Print" })).toBeDisabled();
    await page.goto("/#/report?host=abc");
    await expect(page.locator(".report-page .error-text")).toHaveText("This address does not name a report.");
    await page.locator(".report-bar button", { hasText: "Back to dashboard" }).click();
    await expect(page.locator(".tree-head h2")).toContainText("Hosts");

    // nothing was refused by the content policy; the refused requests above are the only errors
    expect(errors.filter((e) => !/status of (404|400)/.test(e))).toEqual([]);

    // who took which report is in the audit log
    const audit = await (await page.request.get("/api/audit?limit=10")).json();
    const entry = audit.items.find((i) => i.action === "host.report");
    expect(entry, JSON.stringify(audit.items)).toBeTruthy();
    expect(entry.detail).toContain(NAME + " (127.0.0.1)");
  });
});
