import assert from "node:assert/strict"
import { test } from "node:test"

import type { Report } from "../src/core.ts"
import { instructionsBlock, profilesText } from "../src/session.ts"
import type { Policy } from "../src/policy.ts"

const policy: Policy = {
  version: 1,
  defaults: { requirePinned: true, allowLiteralSecrets: false, reportMissing: false },
  pins: {},
  profiles: [
    { name: "dev", trust: "personal", harnesses: ["opencode"], allow: ["playwright"], deny: [] },
    { name: "ops", trust: "company", harnesses: ["claude"], allow: ["jira", "aws"], deny: [] },
  ],
  servers: {},
  destinations: [],
}

const report: Report = {
  schema: 1, host: "x", os: "linux", generatedAt: "2026-12-06T00:00:00Z",
  sources: [], findings: [],
  servers: [
    { harness: "opencode", name: "playwright", scope: "global", enabled: true, transport: "local", command: "/bin/p", args: [], url: "", envKeys: [], headerKeys: [], approval: "" },
    { harness: "claude", name: "jira", scope: "global", enabled: true, transport: "local", command: "/bin/j", args: [], url: "", envKeys: [], headerKeys: [], approval: "" },
  ],
  summary: { harnesses: 2, sources: 0, servers: 2, high: 0, medium: 0, low: 0, info: 0 },
}

test("profiles mostra nomes, servidores e carregados", () => {
  const text = profilesText(policy, report)
  assert.match(text, /dev · personal · opencode/)
  assert.match(text, /ops · company · claude/)
  assert.match(text, /jira, aws/)
  assert.match(text, /opencode 1/)
})

test("instructions tem marcador e regra de pedir, não habilitar", () => {
  const block = instructionsBlock(policy)
  assert.match(block, /mcp-profiles:start/)
  assert.match(block, /\*\*ops\*\*/)
  assert.match(block, /browser.*perfil `dev`/s)
  assert.match(block, /não habilite por conta própria/)
  assert.match(block, /profile use ops/)
})
