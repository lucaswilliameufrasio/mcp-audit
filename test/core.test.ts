import assert from "node:assert/strict"
import { spawnSync } from "node:child_process"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"

import * as core from "../src/core.ts"

function source(harness: string, data: Record<string, unknown>): core.SourceConfig {
  return { harness, path: "/tmp/x", scope: "global", data, error: "" }
}

function server(overrides: Partial<core.ServerEntry> = {}): core.ServerEntry {
  return {
    harness: "opencode", source: "/tmp/x", scope: "global", name: "s",
    enabled: true, transport: "local", command: "", args: [], url: "",
    envKeys: [], headerKeys: [], approval: "", secrets: [],
    ...overrides,
  }
}

function scanFixture(files: Record<string, unknown>): core.Report {
  const dir = mkdtempSync(join(tmpdir(), "mcp-audit-"))
  try {
    for (const [name, content] of Object.entries(files)) {
      writeFileSync(join(dir, name), JSON.stringify(content))
    }
    return core.scan({ roots: [dir], includeGlobal: false })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

test("jsonc: preserva URL e remove comentário/vírgula final", () => {
  const raw = `
  {
    // comentário
    "url": "https://example.com/a//b",
    "x": [1, 2,],
    /* bloco */
  }
  `
  const data = JSON.parse(core.stripJsonc(raw)) as Record<string, unknown>
  assert.equal(data.url, "https://example.com/a//b")
  assert.deepEqual(data.x, [1, 2])
})

test("toml: tabelas, arrays, env e inline table", () => {
  const raw = `
model = "gpt"

[mcp_servers.jira]
command = "/usr/bin/jira-mcp"
args = ["--profile", "acme"]

[mcp_servers.jira.env]
TOKEN = "abc"

[mcp_servers.remote]
url = "https://x/mcp"
http_headers = { Authorization = "Bearer t" }
`
  const data = core.parseTomlSubset(raw) as Record<string, Record<string, Record<string, unknown>>>
  assert.deepEqual(data.mcp_servers?.jira?.args, ["--profile", "acme"])
  assert.equal((data.mcp_servers?.jira?.env as Record<string, unknown>)?.TOKEN, "abc")
  assert.equal((data.mcp_servers?.remote?.http_headers as Record<string, unknown>)?.Authorization, "Bearer t")
})

test("toml: array multilinha", () => {
  const data = core.parseTomlSubset('[x]\na = [\n  "one",\n  "two",\n]\n') as Record<string, Record<string, unknown>>
  assert.deepEqual(data.x?.a, ["one", "two"])
})

test("opencode: mcp plano e mcp.servers", () => {
  const items = core.extract({
    mcp: {
      jira: { type: "local", command: ["/bin/jira"] },
      servers: { playwright: { type: "local", command: ["node", "cli.js"] } },
    },
  }, "opencode")
  assert.deepEqual(Object.keys(items).sort(), ["jira", "playwright"])
})

test("command em lista vira command + args", () => {
  const [entry] = core.normalize({ x: { command: ["npx", "-y", "pkg@1.2.3", "--flag"] } }, source("opencode", {}))
  assert.equal(entry?.command, "npx")
  assert.deepEqual(entry?.args, ["-y", "pkg@1.2.3", "--flag"])
})

test("vscode usa a chave servers", () => {
  const items = core.extract({ servers: { pg: { type: "stdio", command: "uvx", args: ["pg==1"] } } }, "vscode")
  assert.ok("pg" in items)
})

test("npm @latest, versão exata e range", () => {
  assert.equal(core.pinFinding(server({ command: "npx", args: ["-y", "@mozilla/firefox-devtools-mcp@latest"] }))?.code, "unpinned")
  assert.equal(core.pinFinding(server({ command: "npx", args: ["-y", "@mozilla/firefox-devtools-mcp@0.11.2"] })), null)
  assert.equal(core.pinFinding(server({ command: "npx", args: ["pkg@^1.2.0"] }))?.code, "unpinned")
})

test("uvx sem == e com ==", () => {
  assert.equal(core.pinFinding(server({ command: "uvx", args: ["mcp-for-blender"] }))?.code, "unpinned")
  assert.equal(core.pinFinding(server({ command: "uvx", args: ["mcp-for-blender==2.5.0"] })), null)
})

test("docker sem tag", () => {
  assert.equal(core.pinFinding(server({ command: "docker", args: ["run", "--rm", "img:latest"] }))?.code, "unpinned")
})

test("segredo literal vs template vs UDID", () => {
  const found = core.collectSecrets({ API_TOKEN: "abcdefgh12345678", OTHER: "{file:/run/x.key}", PLATFORM: "android" }, {})
  assert.deepEqual(found.map(([, key]) => key), ["API_TOKEN"])
  assert.deepEqual(core.collectSecrets({ IOS_SIMULATOR_UDID: "1A2B3C4D-5E6F-7A8B-9C0D-1E2F3A4B5C6D" }, {}), [])
})

test("http: tailnet low, público high", () => {
  assert.equal(core.httpFinding(server({ url: "http://100.64.0.10:49374/mcp" }))?.severity, "low")
  assert.equal(core.httpFinding(server({ url: "http://mcp.example.com/mcp" }))?.severity, "high")
})

test("risky-combo: browser + credencial", () => {
  const findings = core.analyze([
    server({ name: "playwright", command: "node", args: ["cli.js"] }),
    server({ name: "aws", command: "/bin/aws-mcp" }),
  ], [])
  assert.ok(findings.some((f) => f.code === "risky-combo"))
})

test("redação preserva caminho e remove token", () => {
  const args = core.normalize({
    x: { command: ["node", "/home/user/projects/x/node_modules/.bin/cli.js", "--token", "abc123"] },
  }, source("opencode", {}))[0]?.args ?? []
  assert.ok(args.includes("/home/user/projects/x/node_modules/.bin/cli.js"))
  assert.ok(args.includes("<redacted>"))
  assert.ok(!args.includes("abc123"))
})

test("config vazio não é erro", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-audit-"))
  try {
    const path = join(dir, "mcp.json")
    writeFileSync(path, "\n")
    const loaded = core.loadSource("vscode", path)
    assert.ok(loaded)
    assert.equal(loaded.error, "")
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("relatório não contém valor de segredo", () => {
  const report = scanFixture({ "opencode.json": { mcp: { x: { command: ["/bin/x"], env: { API_TOKEN: "super-secret-value-123" } } } } })
  assert.ok(report.findings.some((f) => f.code === "literal-secret"))
  assert.ok(!JSON.stringify(report).includes("super-secret-value-123"))
})

test("CLI: exit 1 com high e exit 3 no diff", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-audit-"))
  try {
    const cfgPath = join(dir, "opencode.json")
    writeFileSync(cfgPath, JSON.stringify({
      mcp: {
        firefox: { type: "local", command: ["npx", "-y", "@mozilla/firefox-devtools-mcp@latest"] },
        aws: { type: "local", command: ["uvx", "awslabs.aws-mcp-server"] },
      },
    }))
    const run = (): ReturnType<typeof spawnSync> => spawnSync(
      process.execPath,
      ["src/core.ts", "scan", "--json", "--root", dir, "--no-global"],
      { cwd: join(import.meta.dirname, ".."), encoding: "utf8" },
    )
    const first = run()
    assert.equal(first.status, 1)
    const report = JSON.parse(String(first.stdout)) as core.Report
    assert.ok(report.findings.some((f) => f.code === "unpinned"))
    assert.ok(report.findings.some((f) => f.code === "risky-combo"))

    const baseline = join(dir, "baseline.json")
    writeFileSync(baseline, String(first.stdout))
    writeFileSync(cfgPath, JSON.stringify({
      mcp: {
        firefox: { type: "local", command: ["npx", "-y", "x@1.2.3"] },
        extra: { type: "local", command: ["/bin/extra-mcp"] },
      },
    }))
    const second = spawnSync(process.execPath, ["src/core.ts", "scan", "--json", "--root", dir, "--no-global", "--baseline", baseline],
      { cwd: join(import.meta.dirname, ".."), encoding: "utf8" })
    assert.equal(second.status, 3)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("opencode: enabled:false não desliga; disabled:true sim", () => {
  const items = core.extract({
    mcp: {
      a: { command: ["/bin/a"], enabled: false },
      b: { command: ["/bin/b"], disabled: true },
    },
  }, "opencode")
  const servers = core.normalize(items, source("opencode", {}))
  assert.equal(servers.find((s) => s.name === "a")?.enabled, true)
  assert.equal(servers.find((s) => s.name === "b")?.enabled, false)
})

test("claude: enabled:false desliga", () => {
  const items = core.extract({ mcpServers: { a: { command: "/bin/a", enabled: false } } }, "claude")
  assert.equal(core.normalize(items, source("claude", {}))[0]?.enabled, false)
})
