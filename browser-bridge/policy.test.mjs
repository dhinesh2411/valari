import test from "node:test"
import assert from "node:assert/strict"
import { isFatalBlock, fatalBlocksSince, actionOutcome } from "./policy.mjs"

test("subresource scope blocks do not fail the page action", () => {
  const blocked = [
    { url: "https://cdn.example.net/analytics.js", resource_type: "script", reason: "out of scope" },
    { url: "https://fonts.example.net/f.woff2", resource_type: "font", reason: "out of scope" },
  ]
  assert.equal(blocked.every(b => !isFatalBlock(b)), true)
  const outcome = actionOutcome({ blocked, blockedBefore: 0, url: "https://app.example.com/" })
  assert.equal(outcome.ok, true)
  assert.equal(outcome.url, "https://app.example.com/")
  assert.equal(outcome.blocked.length, 2)
})

test("document and post-action blocks fail the action", () => {
  const doc = [{ url: "https://evil.example.net/", resource_type: "document", reason: "host denied" }]
  assert.equal(isFatalBlock(doc[0]), true)
  const outcome = actionOutcome({ blocked: doc, blockedBefore: 0, url: "https://evil.example.net/" })
  assert.equal(outcome.ok, false)
  assert.match(outcome.error, /scope blocked/)

  const before = [{ url: "https://old.example.net/x", resource_type: "image", reason: "old" }]
  const post = [...before, { url: "https://evil.example.net/", resource_type: "document", fatal: true, source: "post_action_url_check", reason: "post-action denied" }]
  assert.equal(fatalBlocksSince(post, before.length).length, 1)
  const outcome2 = actionOutcome({ blocked: post, blockedBefore: before.length, url: "https://evil.example.net/" })
  assert.equal(outcome2.ok, false)
})

test("pre-existing subresource blocks do not fail later actions", () => {
  const blocked = [{ url: "https://cdn.example.net/a.js", resource_type: "script", reason: "blocked earlier" }]
  const outcome = actionOutcome({ blocked, blockedBefore: blocked.length, url: "https://app.example.com/" })
  assert.equal(outcome.ok, true)
})
