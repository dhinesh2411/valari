// Captures documentation screenshots from a running Valari server seeded with
// `./scripts/seed_demo.sh` (DEMO - Northwind Portal).
//
// Usage (from browser-bridge/, after `npm ci`):
//   VALARI_URL=http://127.0.0.1:8080 VALARI_USER=admin VALARI_PASSWORD=... \
//     node capture_screenshots.mjs
import { chromium } from "playwright-core"
import { mkdir } from "node:fs/promises"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

const base = (process.env.VALARI_URL || "http://127.0.0.1:8080").replace(/\/+$/, "")
const user = process.env.VALARI_USER || "admin"
const password = process.env.VALARI_PASSWORD || ""
const chrome = process.env.CHROME_PATH || "/usr/bin/chromium"
const theme = process.env.VALARI_SCREENSHOT_THEME || "light"
const here = dirname(fileURLToPath(import.meta.url))
const outDir = process.env.VALARI_SCREENSHOT_DIR || join(here, "..", "docs", "screenshots")
if (!password) {
  console.error("Set VALARI_PASSWORD")
  process.exit(2)
}
await mkdir(outDir, { recursive: true })

const browser = await chromium.launch({ executablePath: chrome, headless: true, args: ["--no-sandbox", "--disable-dev-shm-usage"] })
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 })
await ctx.addInitScript((t) => {
  try { localStorage.setItem("valari_theme", t) } catch {}
}, theme)
const page = await ctx.newPage()
const shot = async (name) => {
  await page.screenshot({ path: join(outDir, name) })
  console.log("captured", name)
}

await page.goto(base + "/", { waitUntil: "domcontentloaded" })
await page.evaluate((t) => { try { localStorage.setItem("valari_theme", t) } catch {} document.documentElement.dataset.theme = t; document.documentElement.style.colorScheme = t }, theme)
await page.reload({ waitUntil: "networkidle" })
await page.waitForTimeout(300)
await shot("01-login.png")
await page.getByLabel("Username").fill(user)
await page.getByLabel("Password").fill(password)
await page.getByRole("button", { name: /Sign in/i }).click()
await page.waitForTimeout(900)

await page.goto(base + "/engagements", { waitUntil: "networkidle" })
await page.waitForTimeout(500)
await shot("02-engagements-consent.png")

await page.goto(base + "/tasks", { waitUntil: "networkidle" })
await page.waitForTimeout(500)
const taskHref = await page.locator('a[href*="/tasks/detail"]').first().getAttribute("href")
if (!taskHref) throw new Error("DEMO task not found; run ./scripts/seed_demo.sh first")
await page.goto(base + taskHref, { waitUntil: "networkidle" })
await page.waitForTimeout(700)
await shot("03-task-overview.png")
// Scroll to the session tree + live events.
await page.evaluate(() => window.scrollTo(0, 1280))
await page.waitForTimeout(500)
await shot("04-task-sessions.png")
// Switch to the exploration graph tab and capture the graph.
await page.getByText("Exploration graph", { exact: false }).first().click()
await page.waitForTimeout(800)
await page.evaluate(() => window.scrollTo(0, 1280))
await page.waitForTimeout(500)
await shot("05-task-graph.png")

await page.goto(base + "/findings", { waitUntil: "networkidle" })
await page.waitForTimeout(500)
await shot("06-findings.png")
const findingHref = await page.locator('a[href*="/findings/detail"]').first().getAttribute("href")
if (findingHref) {
  await page.goto(base + findingHref, { waitUntil: "networkidle" })
  await page.waitForTimeout(700)
  await shot("07-finding-detail.png")
}

await page.goto(base + "/coverage-matrix", { waitUntil: "networkidle" })
await page.waitForTimeout(700)
await shot("08-coverage-matrix.png")

await page.goto(base + "/recon", { waitUntil: "networkidle" })
await page.waitForTimeout(700)
await shot("09-recon-ledger.png")

await page.goto(base + "/traffic", { waitUntil: "networkidle" })
await page.waitForTimeout(500)
await shot("10-evidence-traffic.png")

await browser.close()
