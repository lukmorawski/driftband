// The host menu of the dashboard: collapsed until asked for, the branch
// visited last opens again, sorting, filtering, the three layouts and their
// settings, and dialogs that stay open until they are closed on purpose.
const { test, expect } = require("@playwright/test");
const { signedIn, field, settingsTab, watchConsole } = require("../helpers");

const names = (page) => page.locator(".tree-row .tname");
const row = (page, name) => page.locator(".tree-row").filter({ has: page.locator(".tname", { hasText: new RegExp(`^${name}$`) }) });
const menuCard = (page) => page.locator(".card").filter({ has: page.locator("h2", { hasText: "Host menu" }) });

// Core (Routers: rtr-10, rtr-2; sw-1), Branch (Geneva, Porto), solo: in
// that order of creation, which is "My order".
async function seed(page) {
  const mk = async (d) => (await (await page.request.post("/api/nodes", { data: d })).json()).id;
  const core = await mk({ kind: "folder", name: "Core" });
  const routers = await mk({ kind: "folder", name: "Routers", parent_id: core });
  await mk({ kind: "host", name: "rtr-10", host: "192.0.2.10", parent_id: routers });
  await mk({ kind: "host", name: "rtr-2", host: "192.0.2.2", parent_id: routers, description: "uplink to the exchange" });
  await mk({ kind: "host", name: "sw-1", host: "192.0.2.20", parent_id: core });
  const branch = await mk({ kind: "folder", name: "Branch" });
  await mk({ kind: "host", name: "Porto", host: "198.51.100.19", parent_id: branch });
  await mk({ kind: "host", name: "Geneva", host: "198.51.100.7", parent_id: branch });
  await mk({ kind: "host", name: "solo", host: "192.0.2.53" });
}

test.describe("host menu @e2e", () => {
  test("folders start closed; the branch visited last opens again", async ({ page }) => {
    const errors = watchConsole(page);
    await signedIn(page, "menu");
    await seed(page);
    await page.reload();
    // everything closed: the top level only, each folder with its host count
    await expect(names(page)).toHaveText(["Core", "Branch", "solo"]);
    await expect(row(page, "Core").locator(".tcount")).toHaveText("3");
    await expect(row(page, "Branch").locator(".tcount")).toHaveText("2");
    await expect(row(page, "Core")).toHaveAttribute("aria-expanded", "false");
    // every host keeps its health dot, folders have one for their worst host
    await expect(row(page, "solo").locator(".hdot")).toBeVisible();
    await expect(row(page, "Core").locator(".hdot")).toBeVisible();

    // the chevron opens without selecting; a click on the name selects
    await row(page, "Core").locator(".tchev").click();
    await expect(names(page)).toHaveText(["Core", "Routers", "sw-1", "Branch", "solo"]);
    await expect(page.locator(".tree-row.selected")).toHaveCount(0);
    await row(page, "Routers").click();
    await expect(names(page)).toHaveText(["Core", "Routers", "rtr-10", "rtr-2", "sw-1", "Branch", "solo"]);
    await expect(page.locator(".chart-card")).toHaveCount(2);
    await row(page, "rtr-2").click();
    await expect(row(page, "rtr-2")).toHaveClass(/selected/);
    await expect(page.locator(".chart-card .label").first()).toHaveText("rtr-2");

    // "collapse all" closes the menu, the selection stays
    await page.locator(".menu-tools button[title='Collapse all']").click();
    await expect(names(page)).toHaveText(["Core", "Branch", "solo"]);

    // a new visit (new browser session): the branch of the last host is open
    // again, that host is selected and its charts are shown; nothing else is
    await page.evaluate(() => sessionStorage.clear());
    await page.reload();
    await expect(names(page)).toHaveText(["Core", "Routers", "rtr-10", "rtr-2", "sw-1", "Branch", "solo"]);
    await expect(row(page, "rtr-2")).toHaveClass(/selected/);
    await expect(row(page, "Branch")).toHaveAttribute("aria-expanded", "false");
    await expect(page.locator(".chart-card .label").first()).toHaveText("rtr-2");
    expect(errors).toEqual([]);
  });

  test("sorting and filtering", async ({ page }) => {
    await signedIn(page, "menusort");
    await seed(page);
    await page.reload();
    await row(page, "Core").click();
    await row(page, "Routers").click();
    const sort = page.locator(".menu-sort");
    await expect(sort).toHaveValue("manual");
    await expect(names(page)).toHaveText(["Core", "Routers", "rtr-10", "rtr-2", "sw-1", "Branch", "solo"]);
    await expect(row(page, "rtr-10")).toHaveAttribute("draggable", "true");

    await sort.selectOption("name");
    await expect(names(page)).toHaveText(["Branch", "Core", "Routers", "rtr-2", "rtr-10", "sw-1", "solo"]);
    // arranging by hand belongs to "My order"
    await expect(row(page, "rtr-10")).not.toHaveAttribute("draggable", "true");
    await expect(page.locator(".menu-hint")).toContainText("My order");
    await sort.selectOption("name_desc");
    await expect(names(page)).toHaveText(["Core", "Routers", "rtr-10", "rtr-2", "sw-1", "Branch", "solo"]);
    await sort.selectOption("address");
    await expect(names(page)).toHaveText(["Branch", "Core", "Routers", "rtr-2", "rtr-10", "sw-1", "solo"]);
    // the order picked in the menu holds for the session
    await page.reload();
    await expect(sort).toHaveValue("address");
    await sort.selectOption("manual");

    // the filter looks at names, addresses and descriptions, and opens what matches
    await page.locator(".menu-tools button[title='Collapse all']").click();
    const filter = page.locator(".menu-filter");
    await filter.fill("RTR");
    await expect(names(page)).toHaveText(["Core", "Routers", "rtr-10", "rtr-2"]);
    await filter.fill("198.51.100.7");
    await expect(names(page)).toHaveText(["Branch", "Geneva"]);
    await filter.fill("exchange");
    await expect(names(page)).toHaveText(["Core", "Routers", "rtr-2"]);
    await filter.fill("nothing-like-this");
    await expect(page.locator(".tree-empty")).toHaveText('No host matches "nothing-like-this".');
    await filter.fill("");
    await expect(names(page)).toHaveText(["Core", "Branch", "solo"]);
  });

  test("layout and default order are settings of the account", async ({ page }) => {
    const acc = await signedIn(page, "menuprefs");
    await seed(page);
    await settingsTab(page, "Account");
    const card = menuCard(page);
    await expect(card.locator("input[type=radio]:checked")).toHaveValue("tree");
    await card.locator("label.choice", { hasText: "List" }).click();
    await field(card, "Default sorting").selectOption("name");
    await card.locator("button", { hasText: "Save" }).click();
    await expect(page.locator(".toast.ok", { hasText: "Menu settings saved" }).last()).toBeVisible();
    expect((await (await page.request.get("/api/me")).json()).prefs).toEqual({ menu_style: "list", menu_sort: "name" });

    // the list: top-level hosts first, then one group per folder under its path
    await page.goto("/#/dashboard");
    await expect(page.locator(".tree-panel")).toHaveClass(/menu-list/);
    await expect(page.locator(".menu-sort")).toHaveValue("name");
    await expect(names(page)).toHaveText(["solo", "Branch", "Core", "Core / Routers"]);
    await row(page, "Core / Routers").click();
    await expect(names(page)).toHaveText(["solo", "Branch", "Core", "Core / Routers", "rtr-2", "rtr-10"]);
    await expect(row(page, "rtr-2").locator(".thost")).toHaveText("192.0.2.2");
    await expect(row(page, "rtr-2").locator(".hdot")).toBeVisible();

    // the accordion: opening a folder closes the one next to it
    await page.request.post("/api/account/prefs", { data: { menu_style: "accordion", menu_sort: "manual" } });
    await page.evaluate(() => sessionStorage.clear());
    await page.reload();
    await expect(page.locator(".tree-panel")).toHaveClass(/menu-accordion/);
    await page.locator(".menu-tools button[title='Collapse all']").click();
    await row(page, "Core").click();
    await expect(names(page)).toHaveText(["Core", "Routers", "sw-1", "Branch", "solo"]);
    await row(page, "Branch").click();
    await expect(names(page)).toHaveText(["Core", "Branch", "Porto", "Geneva", "solo"]);

    // the settings follow the account to another browser
    const other = await page.context().browser().newContext({ baseURL: new URL(page.url()).origin });
    const p2 = await other.newPage();
    expect((await p2.request.post("/api/auth/login", { data: { email: acc.email, password: acc.password } })).ok()).toBeTruthy();
    await p2.goto("/#/dashboard");
    await expect(p2.locator(".tree-panel")).toHaveClass(/menu-accordion/);
    await other.close();
  });

  test("a dialog stays open until it is closed on purpose", async ({ page }) => {
    await signedIn(page, "menumodal");
    await page.locator(".tree-head button", { hasText: "Add" }).click();
    const modal = page.locator(".modal");
    await field(modal, "Name").fill("half typed");
    // a click next to the dialog: it stays, and so does what was typed
    await page.mouse.click(8, 300);
    await page.mouse.click(600, 880);
    await expect(modal).toBeVisible();
    await expect(field(modal, "Name")).toHaveValue("half typed");
    // the cross, Cancel and Escape close it
    await modal.locator(".modal-x").click();
    await expect(modal).toHaveCount(0);
    await page.locator(".tree-head button", { hasText: "Add" }).click();
    await page.keyboard.press("Escape");
    await expect(modal).toHaveCount(0);
    await page.locator(".tree-head button", { hasText: "Add" }).click();
    await modal.locator("button", { hasText: "Cancel" }).click();
    await expect(modal).toHaveCount(0);
    await expect(page.locator(".tree-empty")).toBeVisible();
  });

  test("a new host shows up where it was added; moving by drag and drop", async ({ page }) => {
    await signedIn(page, "menudnd");
    await seed(page);
    await page.reload();
    await expect(names(page)).toHaveText(["Core", "Branch", "solo"]);
    // adding into a closed folder opens it
    await row(page, "Branch").hover();
    await row(page, "Branch").locator('.trow-actions button[title="Add host"]').click({ force: true });
    await field(page.locator(".modal"), "Name").fill("Lyon");
    await field(page.locator(".modal"), "Address (IP or hostname)").fill("198.51.100.42");
    await page.locator(".modal button", { hasText: "Create" }).click();
    await expect(names(page)).toHaveText(["Core", "Branch", "Porto", "Geneva", "Lyon", "solo"]);
    await expect(row(page, "Branch").locator(".tcount")).toHaveText("3");
    // drag "solo" onto the folder "Core": it moves inside, and Core opens
    await row(page, "solo").dragTo(row(page, "Core"));
    await expect(names(page)).toHaveText(["Core", "Routers", "sw-1", "solo", "Branch", "Porto", "Geneva", "Lyon"]);
    const tree = await (await page.request.get("/api/tree")).json();
    expect(tree.map((n) => n.name)).toEqual(["Core", "Branch"]);
  });
});
