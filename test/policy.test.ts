import assert from "node:assert/strict"
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"

import type { Report } from "../src/core.ts"
import { applyProfile, checkAll, checkPolicy, loadPolicy, renderProfile } from "../src/policy.ts"

const POLICY = `
version = 1

[defaults]
require_pinned = true
allow_literal_secrets = false
report_missing = true

[pins]
"@mozilla/firefox-devtools-mcp" = "0.11.2"
"mcp-for-blender" = "2.5.0"
"mcp-proxy-for-aws-cli" = "2.0.0"

[[profile]]
name = "dev"
trust = "personal"
harnesses = ["opencode", "claude"]
allow = ["git-mcp", "firefox-devtools", "playwright", "blender"]
deny = ["jira", "aws"]

[[profile]]
name = "ops"
trust = "company"
harnesses = ["claude"]
allow = ["jira", "aws", "git-mcp"]
deny = ["playwright", "firefox-devtools"]

[servers.git-mcp]
command = ["git-mcp"]

[servers.firefox-devtools]
command = ["npx", "-y", "@mozilla/firefox-devtools-mcp@latest", "--headless"]

[servers.playwright]
command = ["npx", "-y", "@playwright/mcp@0.0.86"]

[servers.blender]
command = ["uvx", "mcp-for-blender@latest"]

[servers.jira]
command = ["jira-mcp"]

[servers.aws]
command = ["uvx", "mcp-proxy-for-aws-cli@latest", "https://aws-mcp.us-east-1.api.aws/mcp"]
`

function policyInTemp(): { policy: ReturnType<typeof loadPolicy>; dir: string } {
  const dir = mkdtempSync(join(tmpdir(), "mcp-policy-"))
  const path = join(dir, "policy.toml")
  writeFileSync(path, POLICY)
  return { policy: loadPolicy(path), dir }
}

function reportWith(
  servers: Array<{ harness: string; name: string; command?: string; args?: string[]; enabled?: boolean }>,
  findings: Report["findings"] = [],
): Report {
  const entries = servers.map((server) => ({
    harness: server.harness,
    name: server.name,
    scope: "global" as const,
    enabled: server.enabled ?? true,
    transport: "local",
    command: server.command ?? `/bin/${server.name}`,
    args: server.args ?? [],
    url: "",
    envKeys: [],
    headerKeys: [],
    approval: "",
  }))
  return {
    schema: 1,
    host: "test",
    os: "linux",
    generatedAt: "2026-12-06T00:00:00Z",
    sources: [],
    servers: entries,
    findings,
    summary: { harnesses: 1, sources: 0, servers: entries.length, high: 0, medium: 0, low: 0, info: 0 },
  }
}

test("pins: chave com @ e / carrega do TOML", () => {
  const { policy, dir } = policyInTemp()
  try {
    assert.equal(policy.pins["@mozilla/firefox-devtools-mcp"], "0.11.2")
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("check dev: proibido, fora do allow, unpinned e missing", () => {
  const { policy, dir } = policyInTemp()
  try {
    const report = reportWith([
      { harness: "opencode", name: "jira" },
      { harness: "opencode", name: "notion" },
      { harness: "opencode", name: "firefox-devtools", command: "npx", args: ["-y", "@mozilla/firefox-devtools-mcp@latest"] },
    ])
    const findings = checkPolicy(report, policy, "dev")
    const codes = findings.map((item) => `${item.code}:${item.server}`)
    assert.ok(codes.includes("forbidden:jira"))
    assert.ok(codes.includes("unexpected:notion"))
    assert.ok(codes.includes("unpinned:firefox-devtools"))
    assert.ok(findings.some((item) => item.code === "missing" && item.detail.includes("git-mcp")))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("render dev: pinos aplicados e nenhuma credencial", () => {
  const { policy, dir } = policyInTemp()
  try {
    const [result] = renderProfile(policy, "dev", ["opencode"])
    assert.ok(result)
    const body = JSON.parse(result.body) as { mcp: Record<string, unknown> }
    assert.ok("firefox-devtools" in body.mcp)
    assert.ok(!("jira" in body.mcp))
    assert.ok(!result.body.includes("@latest"))
    assert.match(result.body, /@mozilla\/firefox-devtools-mcp@0\.11\.2/)
    assert.match(result.body, /mcp-for-blender==2\.5\.0/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("render ops: codex com aws == e sem browser", () => {
  const { policy, dir } = policyInTemp()
  try {
    const [result] = renderProfile(policy, "ops", ["codex"])
    assert.ok(result)
    assert.match(result.body, /\[mcp_servers\.aws\]/)
    assert.match(result.body, /mcp-proxy-for-aws-cli==2\.0\.0/)
    assert.ok(!result.body.includes("playwright"))
    assert.ok(!result.body.includes("firefox-devtools"))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("render falha se require_pinned e falta pin", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-policy-"))
  try {
    const path = join(dir, "policy.toml")
    writeFileSync(path, `
[defaults]
require_pinned = true

[[profile]]
name = "dev"
harnesses = ["opencode"]
allow = ["mystery"]

[servers.mystery]
command = ["npx", "-y", "mystery-mcp@latest"]
`)
    const policy = loadPolicy(path)
    assert.throws(() => renderProfile(policy, "dev", ["opencode"]), /mystery-mcp@latest/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("apply: remove proibido, pina e preserva o resto do config", () => {
  const { policy, dir } = policyInTemp()
  const cfg = join(dir, "opencode.json")
  const backup = join(dir, "backups")
  writeFileSync(cfg, JSON.stringify({
    model: "gpt",
    mcp: {
      jira: { command: ["jira-mcp"] },
      "firefox-devtools": { command: ["npx", "-y", "@mozilla/firefox-devtools-mcp@latest"] },
      servers: { notion: { url: "https://mcp.notion.com/mcp" } },
    },
  }))
  const previous = process.env.MCP_AUDIT_BACKUP_DIR
  process.env.MCP_AUDIT_BACKUP_DIR = backup
  try {
    const dry = applyProfile(policy, "dev", "opencode", { config: cfg, dryRun: true })
    assert.deepEqual(dry.removed, ["jira", "notion"])
    assert.equal((JSON.parse(readFileSync(cfg, "utf8")) as { mcp: { jira?: unknown } }).mcp.jira !== undefined, true)

    const real = applyProfile(policy, "dev", "opencode", { config: cfg })
    const doc = JSON.parse(readFileSync(cfg, "utf8")) as {
      model: string
      mcp: { jira?: unknown; "firefox-devtools": { command: string[] }; servers: { notion?: unknown } }
    }
    assert.equal(doc.model, "gpt")
    assert.equal(doc.mcp.jira, undefined)
    assert.equal(doc.mcp.servers.notion, undefined)
    assert.match(doc.mcp["firefox-devtools"].command.join(" "), /@0\.11\.2/)
    assert.ok(real.backup !== null && existsSync(real.backup))
  } finally {
    if (previous === undefined) delete process.env.MCP_AUDIT_BACKUP_DIR
    else process.env.MCP_AUDIT_BACKUP_DIR = previous
    rmSync(dir, { recursive: true, force: true })
  }
})

test("apply codex: remove bloco proibido e pina", () => {
  const { policy, dir } = policyInTemp()
  const cfg = join(dir, "config.toml")
  writeFileSync(cfg, `model = "gpt"\n\n[mcp_servers.jira]\ncommand = "jira-mcp"\n\n[mcp_servers.firefox-devtools]\ncommand = "npx"\nargs = ["-y", "@mozilla/firefox-devtools-mcp@latest"]\n`)
  try {
    const result = applyProfile(policy, "dev", "codex", { config: cfg })
    assert.deepEqual(result.removed, ["jira"])
    const text = readFileSync(cfg, "utf8")
    assert.ok(!text.includes("[mcp_servers.jira]"))
    assert.match(text, /@mozilla\/firefox-devtools-mcp@0\.11\.2/)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("check aceita harness fora do perfil (sessão ops no opencode)", () => {
  const { policy, dir } = policyInTemp()
  try {
    const report = reportWith([
      { harness: "opencode", name: "jira" },
      { harness: "opencode", name: "playwright" },
    ])
    const without = checkPolicy(report, policy, "ops")
    assert.ok(!without.some((item) => item.severity === "high"))
    const withOverride = checkPolicy(report, policy, "ops", ["opencode"])
    assert.ok(withOverride.some((item) => item.code === "forbidden" && item.server === "playwright"))
    assert.ok(!withOverride.some((item) => item.severity === "high" && item.server === "jira"))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("checkAll respeita o perfil ativo e tira o harness do perfil antigo", () => {
  const { policy, dir } = policyInTemp()
  try {
    const report = reportWith([{ harness: "opencode", name: "jira" }])
    const before = checkPolicy(report, policy, "dev")
    assert.ok(before.some((item) => item.code === "forbidden" && item.server === "jira"))

    const active = new Map([["opencode", "ops"]])
    const findings = checkAll(report, policy, undefined, active)
    assert.ok(!findings.some((item) => item.severity === "high" && item.harness === "opencode"))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
