import assert from "node:assert/strict"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"

import { describeDestinations, destinationsText } from "../src/destinations.ts"
import { loadPolicy } from "../src/policy.ts"
import type { Report } from "../src/core.ts"

const POLICY = `
[[destination]]
name = "jira"
kind = "ticket"
server = "jira"
profile = "ops"

[[destination]]
name = "github"
kind = "ticket"
command = "sh -c true"

[[destination]]
name = "tracker"
kind = "ticket"
note = "bloqueado"

[[destination]]
name = "file"
kind = "note"
note = "peça o caminho"
`

function report(): Report {
  return {
    schema: 1, host: "x", os: "linux", generatedAt: "2026-12-07T00:00:00Z",
    sources: [], findings: [],
    servers: [
      { harness: "opencode", name: "jira", scope: "global", enabled: true, transport: "remote", command: "", args: [], url: "http://x", envKeys: [], headerKeys: [], approval: "" },
      { harness: "claude", name: "jira", scope: "global", enabled: true, transport: "remote", command: "", args: [], url: "http://x", envKeys: [], headerKeys: [], approval: "" },
      { harness: "opencode", name: "firefox", scope: "global", enabled: true, transport: "local", command: "/bin/f", args: [], url: "", envKeys: [], headerKeys: [], approval: "" },
    ],
    summary: { harnesses: 2, sources: 0, servers: 3, high: 0, medium: 0, low: 0, info: 0 },
  }
}

test("destinations: server carregado, CLI, bloqueado e manual", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-dest-"))
  try {
    const path = join(dir, "policy.toml")
    writeFileSync(path, POLICY)
    const rows = describeDestinations(loadPolicy(path), report())
    const jira = rows.find((row) => row.name === "jira")
    assert.equal(jira?.available, true)
    assert.match(jira?.detail ?? "", /claude, opencode/)

    assert.equal(rows.find((row) => row.name === "github")?.available, true)
    assert.equal(rows.find((row) => row.name === "tracker")?.available, false)
    assert.match(rows.find((row) => row.name === "tracker")?.detail ?? "", /bloqueado/)
    assert.equal(rows.find((row) => row.name === "file")?.how, "manual")

    const text = destinationsText(rows)
    assert.match(text, /^ticket/m)
    assert.match(text, /fila|queue|note/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
