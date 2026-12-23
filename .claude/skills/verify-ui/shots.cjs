const { chromium } = require("playwright");
const out = process.argv[2] ?? ".";
const url = process.argv[3] ?? "http://127.0.0.1:8790/";
const wide = { viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 };
const first = (page) => page.locator(".strip").first().click();
const VIEWS = {
  board: [wide, first],
  "board-dark": [{ ...wide, colorScheme: "dark" }, first],
  check: [wide, (page) => page.click('nav a[href="#check"]')],
  sources: [wide, (page) => page.click('nav a[href="#sources"]')],
  medium: [{ viewport: { width: 1100, height: 760 } }, first],
  phone: [{ viewport: { width: 390, height: 844 } }, async () => {}],
  "phone-detail": [{ viewport: { width: 390, height: 844 } }, first],
};

(async () => {
  const browser = await chromium.launch();
  await Promise.all(Object.entries(VIEWS).map(async ([name, [options, prepare]]) => {
    const page = await (await browser.newContext(options)).newPage();
    const fail = (text) => { console.error(`${name}: ${text}`); process.exitCode = 1; };
    page.on("pageerror", (error) => fail(error.message));
    page.on("console", (message) => message.type() === "error" && fail(message.text()));
    await page.goto(url);
    await page.waitForSelector(".strip");
    await page.waitForSelector(".land");
    await prepare(page);
    await page.waitForTimeout(300);
    const extra = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    if (extra > 0) fail(`scrolls sideways by ${extra}px`);
    await page.screenshot({ path: `${out}/${name}.png` });
  }));
  await browser.close();
})();
