import assert from "node:assert/strict"
import { test } from "node:test"
import { createTestApp } from "tui"

import { createAuditApp, reportScreen } from "../src/app.ts"
import type { Report } from "../src/core.ts"

function report(): Report {
  return {
    schema: 1,
    host: "linux-box",
    os: "linux",
    generatedAt: "2026-12-06T00:00:00Z",
    sources: [{ harness: "opencode", path: "/tmp/x", scope: "global", error: "" }],
    servers: [{
      harness: "opencode", name: "firefox", scope: "global", enabled: true,
      transport: "local", command: "npx", args: [], url: "", envKeys: [], headerKeys: [], approval: "",
    }],
    findings: [{
      code: "unpinned", severity: "high", harness: "opencode", server: "firefox",
      detail: "npm pkg (canal móvel)",
    }],
    summary: { harnesses: 1, sources: 1, servers: 1, high: 1, medium: 0, low: 0, info: 0 },
  }
}

test("tui: cabeçalho, achado e detalhe", () => {
  const app = createTestApp({
    ...createAuditApp({ load: () => reportScreen(report()), onQuit: () => {} }),
    columns: 100,
    rows: 30,
  })
  app.settle()
  const screen = app.screen().join("\n")
  assert.ok(screen.includes("mcp-audit"))
  assert.ok(screen.includes("unpinned"))
  assert.ok(screen.includes("1 high"))

  app.press("enter")
  app.settle()
  const detail = app.screen().join("\n")
  assert.ok(detail.includes("regra:"))
  assert.ok(detail.includes("versão fixa"))

  app.press("escape")
  app.settle()
  assert.ok(app.screen().join("\n").includes("enter detalhe"))
})

test("tui: terminal pequeno não quebra", () => {
  const app = createTestApp({
    ...createAuditApp({ load: () => reportScreen(report()), onQuit: () => {} }),
    columns: 20,
    rows: 4,
  })
  app.settle()
  assert.ok(app.screen().join("\n").includes("pequeno"))
})
