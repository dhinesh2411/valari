import test from "node:test"
import assert from "node:assert/strict"
import { readFile } from "node:fs/promises"
import { fileURLToPath } from "node:url"
import { dirname, join } from "node:path"
import { spawnSync } from "node:child_process"

const here = dirname(fileURLToPath(import.meta.url))

test("browser bridge refuses to start without VALARI_BROWSER_TOKEN", () => {
  const res = spawnSync(process.execPath, ["server.js"], {
    cwd: here,
    env: { ...process.env, VALARI_BROWSER_TOKEN: "", VALARI_BROWSER_INSECURE: "", PORT: "0" },
    encoding: "utf8",
    timeout: 5000,
  })
  assert.notEqual(res.status, 0, "bridge must refuse to start without a token")
  assert.match(String(res.stderr || ""), /VALARI_BROWSER_TOKEN is required/)
})

test("browser bridge has session close endpoint, idle reaper, browser cleanup and signal handlers", async () => {
  const src = await readFile(join(here, "server.js"), "utf8")
  assert.match(src, /req\.url === "\/close"/)
  assert.match(src, /VALARI_BROWSER_IDLE_MS/)
  assert.match(src, /closeSession\s*\(/)
  assert.match(src, /closeMatching\s*\(/)
  assert.match(src, /_valariBrowser\.close\(\)/)
  assert.match(src, /process\.on\("SIGTERM"/)
  assert.match(src, /process\.on\("SIGINT"/)
})
