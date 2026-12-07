#!/usr/bin/env node
/**
 * Núcleo do mcp-audit: descoberta, normalização, regras e relatório.
 *
 * Zero dependências de propósito: este arquivo é o que viaja por stdin no SSH
 * para auditar outra máquina. A tela (tui) fica em app.ts.
 */
import { createHmac, randomBytes } from "node:crypto"
import { existsSync, readFileSync, readdirSync, realpathSync } from "node:fs"
import { homedir, hostname } from "node:os"
import { basename, join, resolve } from "node:path"
import { spawnSync } from "node:child_process"
import { fileURLToPath } from "node:url"

export const SCHEMA = 1
export type Severity = "info" | "low" | "medium" | "high"
export type Scope = "global" | "project" | "system"

const SEVERITY_ORDER: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3 }
const SKIP_DIRS = new Set([
  "node_modules", ".git", "target", "dist", "build", ".venv", "venv",
  "__pycache__", ".next", ".cache", "vendor", ".turbo", ".idea",
])

const SECRET_KEY_RE = /(token|secret|passw|api[-_]?key|authorization|cookie|credential|private[-_]?key)/i
const SECRET_VALUE_RE =
  /^(AQ\.|sk-|sk_|ghp_|gho_|ghs_|github_pat_|xox[baprs]-|glpat-|eyJ[A-Za-z0-9_-]{10,}\.|[A-Za-z0-9+=_-]{32,}$)/
const TEMPLATE_RE = /\{env:|\{file:|\$\{|\$[A-Z_]+/
const UUID_RE = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/
const BROWSER_RE = /(playwright|puppeteer|firefox|chrom|browser)/i
const PRIVILEGED_RE =
  /(aws|gcloud|gcp|azure|kubectl|k8s|terraform|railway|vercel|heroku|sql|postgres|mysql|mongo|redis|jira|github|gitlab|notion|deploy|admin)/i

export interface SourceConfig {
  harness: string
  path: string
  scope: Scope
  data: Record<string, unknown>
  error: string
}

export interface ServerEntry {
  harness: string
  source: string
  scope: Scope
  name: string
  enabled: boolean
  transport: string
  command: string
  args: string[]
  url: string
  envKeys: string[]
  headerKeys: string[]
  approval: string
  secrets: Array<[string, string, string]>
}

export interface Finding {
  code: string
  severity: Severity
  harness: string
  server: string
  detail: string
}

export interface Report {
  schema: number
  host: string
  os: string
  generatedAt: string
  sources: Array<{ harness: string; path: string; scope: Scope; error: string }>
  servers: Array<{
    harness: string; name: string; scope: Scope; enabled: boolean; transport: string
    command: string; args: string[]; url: string; envKeys: string[]; headerKeys: string[]
    approval: string
  }>
  findings: Finding[]
  summary: { harnesses: number; sources: number; servers: number; high: number; medium: number; low: number; info: number }
}

// ---------------------------------------------------------------------------
// parsers
// ---------------------------------------------------------------------------

/** Remove comentários e vírgulas finais sem tocar no conteúdo de strings. */
export function stripJsonc(text: string): string {
  const out: string[] = []
  let i = 0
  let inStr = false
  let esc = false
  while (i < text.length) {
    const ch = text[i]
    if (inStr) {
      out.push(ch)
      if (esc) esc = false
      else if (ch === "\\") esc = true
      else if (ch === '"') inStr = false
      i++
      continue
    }
    if (ch === '"') {
      inStr = true
      out.push(ch)
      i++
      continue
    }
    if (ch === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++
      continue
    }
    if (ch === "/" && text[i + 1] === "*") {
      i += 2
      while (i + 1 < text.length && !(text[i] === "*" && text[i + 1] === "/")) i++
      i += 2
      continue
    }
    if (ch === ",") {
      let j = i + 1
      for (;;) {
        while (j < text.length && " \t\r\n".includes(text[j])) j++
        if (j + 1 < text.length && text[j] === "/" && text[j + 1] === "/") {
          while (j < text.length && text[j] !== "\n") j++
          continue
        }
        if (j + 1 < text.length && text[j] === "/" && text[j + 1] === "*") {
          j += 2
          while (j + 1 < text.length && !(text[j] === "*" && text[j + 1] === "/")) j++
          j += 2
          continue
        }
        break
      }
      if (j < text.length && (text[j] === "}" || text[j] === "]")) {
        i++
        continue
      }
    }
    out.push(ch)
    i++
  }
  return out.join("")
}

/** TOML mínimo: tabelas [a.b], strings, números, bool, arrays e inline tables. */
export function parseTomlSubset(text: string): Record<string, unknown> {
  const root: Record<string, unknown> = {}
  let cur: Record<string, unknown> = root
  const lines = text.split(/\r?\n/)
  for (let index = 0; index < lines.length; index++) {
    const line = stripTomlComment(lines[index] ?? "").trim()
    if (line === "") continue
    if (line.startsWith("[[") && line.endsWith("]]")) {
      const path = line.slice(2, -2).split(".").map((p) => p.trim())
      let node: Record<string, unknown> = root
      for (const part of path.slice(0, -1)) {
        const next = node[part]
        if (isRecord(next)) node = next
        else {
          const created: Record<string, unknown> = {}
          node[part] = created
          node = created
        }
      }
      const last = path[path.length - 1] ?? ""
      const list = Array.isArray(node[last]) ? (node[last] as unknown[]) : []
      const entry: Record<string, unknown> = {}
      list.push(entry)
      node[last] = list
      cur = entry
      continue
    }
    if (line.startsWith("[") && line.endsWith("]")) {
      let node: Record<string, unknown> = root
      for (const part of line.slice(1, -1).split(".").map((p) => p.trim())) {
        const next = node[part]
        if (isRecord(next)) node = next
        else {
          const created: Record<string, unknown> = {}
          node[part] = created
          node = created
        }
      }
      cur = node
      continue
    }
    const eq = line.indexOf("=")
    if (eq === -1) continue
    const key = line.slice(0, eq).trim().replace(/^["']|["']$/g, "")
    let value = line.slice(eq + 1).trim()
    if ((value.startsWith("[") || value.startsWith("{")) && !balanced(value)) {
      while (index + 1 < lines.length && !balanced(value)) {
        index++
        value = `${value} ${stripTomlComment(lines[index] ?? "").trim()}`
      }
    }
    cur[key] = parseTomlValue(value)
  }
  return root
}

/** Colchetes/chaves fechados, ignorando o que está dentro de string. */
function balanced(value: string): boolean {
  let depth = 0
  let inStr = false
  let esc = false
  for (const ch of value) {
    if (inStr) {
      if (esc) esc = false
      else if (ch === "\\") esc = true
      else if (ch === '"') inStr = false
      continue
    }
    if (ch === '"') inStr = true
    else if (ch === "[" || ch === "{") depth++
    else if (ch === "]" || ch === "}") depth--
  }
  return depth <= 0
}

function stripTomlComment(line: string): string {
  let inStr = false
  let esc = false
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    if (inStr) {
      if (esc) esc = false
      else if (ch === "\\") esc = true
      else if (ch === '"') inStr = false
      continue
    }
    if (ch === '"') inStr = true
    else if (ch === "#") return line.slice(0, i)
  }
  return line
}

function parseTomlValue(value: string): unknown {
  const v = value.trim()
  if (v === "") return ""
  if (v.startsWith('"""')) return v.replaceAll('"', "")
  if (v.startsWith('"') || v.startsWith("'")) return unquote(v)
  if (v.startsWith("[")) return splitTop(v.slice(1, -1)).map((item) => parseTomlValue(item))
  if (v.startsWith("{")) {
    const out: Record<string, unknown> = {}
    for (const part of splitTop(v.slice(1, -1))) {
      const eq = part.indexOf("=")
      if (eq === -1) continue
      out[part.slice(0, eq).trim().replace(/^["']|["']$/g, "")] = parseTomlValue(part.slice(eq + 1))
    }
    return out
  }
  if (v === "true") return true
  if (v === "false") return false
  if (/^-?\d+$/.test(v)) return Number.parseInt(v, 10)
  if (/^-?\d+\.\d+$/.test(v)) return Number.parseFloat(v)
  return v
}

function unquote(v: string): string {
  const quote = v[0]
  const body = v.length >= 2 && v.endsWith(quote) ? v.slice(1, -1) : v.slice(1)
  return body.replaceAll('\\"', '"').replaceAll("\\\\", "\\")
}

function splitTop(body: string): string[] {
  const items: string[] = []
  let buf = ""
  let depth = 0
  let inStr = false
  let esc = false
  for (const ch of body) {
    if (inStr) {
      buf += ch
      if (esc) esc = false
      else if (ch === "\\") esc = true
      else if (ch === '"') inStr = false
      continue
    }
    if (ch === '"') {
      inStr = true
      buf += ch
    } else if (ch === "[" || ch === "{") {
      depth++
      buf += ch
    } else if (ch === "]" || ch === "}") {
      depth--
      buf += ch
    } else if (ch === "," && depth === 0) {
      if (buf.trim() !== "") items.push(buf.trim())
      buf = ""
    } else {
      buf += ch
    }
  }
  if (buf.trim() !== "") items.push(buf.trim())
  return items
}

export function loadSource(harness: string, path: string, scope: Scope = "global"): SourceConfig | null {
  const real = realpathSyncOr(resolve(expandHome(path)))
  if (!existsSync(real)) return null
  try {
    const text = readFileSync(real, "utf8")
    const data = text.trim() === ""
      ? {}
      : harness === "codex" || real.endsWith(".toml")
        ? parseTomlSubset(text)
        : (JSON.parse(stripJsonc(text)) as Record<string, unknown>)
    return { harness, path: real, scope, data, error: "" }
  } catch (error) {
    return { harness, path: real, scope, data: {}, error: `parse: ${String(error)}` }
  }
}

function realpathSyncOr(path: string): string {
  try {
    return realpathSync(path)
  } catch {
    return path
  }
}

function expandHome(path: string): string {
  return path.startsWith("~/") ? join(homedir(), path.slice(2)) : path
}

// ---------------------------------------------------------------------------
// descoberta e extração
// ---------------------------------------------------------------------------

export function globalPaths(): Array<[string, string]> {
  return [
    ["opencode", "~/.config/opencode/opencode.json"],
    ["opencode", "~/.config/opencode/opencode.jsonc"],
    ["opencode", "/etc/opencode/opencode.json"],
    ["claude", "~/.claude.json"],
    ["claude", "~/Library/Application Support/Claude/claude_desktop_config.json"],
    ["codex", "~/.codex/config.toml"],
    ["gemini", "~/.gemini/settings.json"],
    ["cursor", "~/.cursor/mcp.json"],
    ["vscode", "~/.config/Code/User/mcp.json"],
    ["vscode", "~/Library/Application Support/Code/User/mcp.json"],
    ["continue", "~/.continue/config.json"],
  ]
}

function harnessFor(dir: string, file: string): string | null {
  const parent = basename(dir)
  if (file === ".mcp.json") return "claude"
  if (file === "opencode.json" || file === "opencode.jsonc") return "opencode"
  if (file === "mcp.json" && parent === ".vscode") return "vscode"
  if (file === "mcp.json" && parent === ".cursor") return "cursor"
  return null
}

export function projectPaths(roots: string[], depth = 3): Array<[string, string]> {
  const found: Array<[string, string]> = []
  for (const raw of roots) {
    const root = realpathSyncOr(resolve(expandHome(raw)))
    if (!existsSync(root)) continue
    const baseDepth = root.replace(/\/+$/, "").split("/").length
    const walk = (dir: string): void => {
      if (dir.split("/").length - baseDepth >= depth) return
      let entries
      try {
        entries = readdirSync(dir, { withFileTypes: true })
      } catch {
        return
      }
      for (const entry of entries) {
        if (entry.isDirectory()) {
          if (!SKIP_DIRS.has(entry.name)) walk(join(dir, entry.name))
          continue
        }
        const harness = harnessFor(dir, entry.name)
        if (harness) found.push([harness, join(dir, entry.name)])
      }
    }
    walk(root)
  }
  return found
}

export function extract(data: Record<string, unknown>, harness: string): Record<string, unknown> {
  if (harness === "opencode") {
    const mcp = isRecord(data.mcp) ? data.mcp : {}
    const items: Record<string, unknown> = {}
    if (isRecord(mcp.servers)) Object.assign(items, mcp.servers)
    for (const [name, value] of Object.entries(mcp)) {
      if (name === "servers" || !isRecord(value)) continue
      if ("command" in value || "url" in value || "type" in value) items[name] = value
    }
    return items
  }
  if (harness === "codex") return isRecord(data.mcp_servers) ? data.mcp_servers : {}
  if (harness === "vscode") return isRecord(data.servers) ? data.servers : {}
  return isRecord(data.mcpServers) ? data.mcpServers : {}
}

function asList(value: unknown): string[] {
  if (value === null || value === undefined) return []
  if (Array.isArray(value)) return value.map((item) => String(item))
  return [String(value)]
}

function redactUrl(url: string): string {
  try {
    const parsed = new URL(url)
    if (parsed.username || parsed.password) {
      return `${parsed.protocol}//${parsed.host}${parsed.pathname}`
    }
  } catch {
    // URL inválida: devolve como veio
  }
  return url
}

function redactArgs(args: string[]): string[] {
  const out: string[] = []
  let takeNext = false
  for (const arg of args) {
    const text = String(arg)
    if (takeNext || SECRET_VALUE_RE.test(text)) {
      out.push("<redacted>")
      takeNext = false
      continue
    }
    if (/^--?(token|api[-_]?key|secret|password)$/i.test(text)) {
      out.push(text)
      takeNext = true
      continue
    }
    out.push(text)
  }
  return out
}

export function normalize(items: Record<string, unknown>, source: SourceConfig): ServerEntry[] {
  const servers: ServerEntry[] = []
  for (const name of Object.keys(items).sort()) {
    const cfg = items[name]
    if (!isRecord(cfg)) continue
    let command = ""
    let args: string[] = []
    if (Array.isArray(cfg.command)) {
      const [first, ...rest] = cfg.command as unknown[]
      command = first === undefined ? "" : String(first)
      args = rest.map((item) => String(item)).concat(asList(cfg.args))
    } else if (cfg.command !== undefined && cfg.command !== null) {
      command = String(cfg.command)
      args = asList(cfg.args)
    }
    const url = cfg.url === undefined || cfg.url === null ? "" : String(cfg.url)
    const transport = cfg.type === undefined || cfg.type === null ? (url ? "remote" : "local") : String(cfg.type)
    const env = isRecord(cfg.environment) ? cfg.environment : isRecord(cfg.env) ? cfg.env : {}
    const headers = isRecord(cfg.headers) ? cfg.headers : isRecord(cfg.http_headers) ? cfg.http_headers : {}
    // OpenCode V2 ignora `enabled` e usa `disabled`; tratar `enabled:false`
    // como desligado ali esconde exatamente o server que continua carregando.
    let enabled: unknown
    if (source.harness === "opencode") {
      enabled = cfg.disabled !== true
    } else {
      enabled = !(cfg.enabled === false || cfg.disabled === true)
      if (typeof enabled === "string") enabled = !["false", "0", "no"].includes(enabled.toLowerCase())
    }
    servers.push({
      harness: source.harness,
      source: source.path,
      scope: source.scope,
      name,
      enabled: Boolean(enabled),
      transport,
      command,
      args: redactArgs(args),
      url: redactUrl(url),
      envKeys: Object.keys(env).sort(),
      headerKeys: Object.keys(headers).sort(),
      approval: String(cfg.default_tools_approval_mode ?? ""),
      secrets: collectSecrets(env, headers),
    })
  }
  return servers
}

const RUN_KEY = randomBytes(16)

function secretTag(value: string): string {
  return createHmac("sha256", RUN_KEY).update(value).digest("hex").slice(0, 12)
}

export function collectSecrets(
  env: Record<string, unknown>,
  headers: Record<string, unknown>,
): Array<[string, string, string]> {
  const found: Array<[string, string, string]> = []
  for (const [kind, mapping] of [["env", env], ["header", headers]] as const) {
    for (const [key, raw] of Object.entries(mapping)) {
      if (typeof raw !== "string") continue
      if (TEMPLATE_RE.test(raw)) continue
      if (UUID_RE.test(raw)) continue
      if ((SECRET_KEY_RE.test(key) || SECRET_VALUE_RE.test(raw)) && raw.length >= 8) {
        found.push([kind, key, secretTag(raw)])
      }
    }
  }
  return found
}

// ---------------------------------------------------------------------------
// regras
// ---------------------------------------------------------------------------

function npmPinned(spec: string): { pinned: boolean; why: string } {
  if (spec.startsWith("./") || spec.startsWith("../") || spec.startsWith("/") ||
      spec.startsWith("file:") || spec.startsWith("http:") || spec.startsWith("https:") ||
      spec.startsWith("git+") || spec.startsWith("github:")) {
    return { pinned: true, why: "path/url" }
  }
  let name = spec
  let version: string | null = null
  if (spec.startsWith("@")) {
    const slash = spec.indexOf("/")
    const at = slash === -1 ? -1 : spec.indexOf("@", slash + 1)
    if (at !== -1) {
      name = spec.slice(0, at)
      version = spec.slice(at + 1)
    }
  } else {
    const at = spec.indexOf("@")
    if (at !== -1) {
      name = spec.slice(0, at)
      version = spec.slice(at + 1)
    }
  }
  if (name === "") return { pinned: true, why: "sem pacote" }
  if (version === null) return { pinned: false, why: "sem versão" }
  if (version === "latest" || version === "*" || version === "") return { pinned: false, why: "canal móvel" }
  if (!/^\d+\.\d+\.\d+/.test(version)) return { pinned: false, why: `range (${version})` }
  return { pinned: true, why: version }
}

function firstSpec(args: string[], skipFlags: string[] = []): string {
  let i = 0
  while (i < args.length) {
    const a = args[i] ?? ""
    if (skipFlags.includes(a)) {
      i += 2
      continue
    }
    if (a.startsWith("-")) {
      i++
      continue
    }
    return a
  }
  return ""
}

export function pinFinding(server: ServerEntry): Finding | null {
  let base = server.command === "" ? "" : basename(server.command)
  let args = server.args
  const npmCmds = new Set(["npx", "bunx", "pnpx", "dlx"])
  if (base === "pnpm" && args[0] === "dlx") {
    base = "dlx"
    args = args.slice(1)
  }
  if (npmCmds.has(base)) {
    const spec = firstSpec(args, ["--package", "-p", "--from"])
    if (spec === "") return null
    const { pinned, why } = npmPinned(spec)
    if (!pinned) return finding("unpinned", "high", server, `npm ${spec} (${why})`)
    return null
  }
  if (base === "uvx") {
    const spec = firstSpec(args, ["--from", "--with", "--python"])
    if (spec === "") return null
    if (!spec.includes("==")) return finding("unpinned", "high", server, `uvx ${spec} (sem ==versão)`)
    return null
  }
  if (base === "docker" || base === "podman") {
    const rest = args[0] === "run" ? args.slice(1) : args
    const skipNext = new Set(["-e", "--env", "-v", "--volume", "-p", "--publish", "--name", "--network", "--entrypoint", "-w", "--workdir"])
    let image = ""
    let skip = false
    for (const a of rest) {
      if (skip) {
        skip = false
        continue
      }
      if (skipNext.has(a)) {
        skip = true
        continue
      }
      if (a.startsWith("-")) continue
      image = a
      break
    }
    if (image === "") return null
    const last = image.slice(image.lastIndexOf("/") + 1)
    const tag = last.includes(":") ? last.slice(last.indexOf(":") + 1) : ""
    if (tag === "" || tag === "latest") return finding("unpinned", "high", server, `imagem ${image} (sem tag fixa)`)
    return null
  }
  return null
}

export function httpFinding(server: ServerEntry): Finding | null {
  if (!server.url.startsWith("http://")) return null
  let hostnamePart = ""
  try {
    hostnamePart = new URL(server.url).hostname
  } catch {
    return null
  }
  if (["localhost", "127.0.0.1", "::1"].includes(hostnamePart)) return null
  if (isIpv4(hostnamePart)) {
    const [a, b] = hostnamePart.split(".").map((n) => Number(n))
    if (a === 100 && b !== undefined && b >= 64 && b <= 127) {
      return finding("http-remote", "low", server, `${hostnamePart} em tailnet sem TLS (WireGuard cifra; falta auth/ACL)`)
    }
    if (a === 10 || (a === 172 && b !== undefined && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
      return finding("http-remote", "medium", server, `${hostnamePart} em rede privada sem TLS`)
    }
    if (a === 127) return null
    return finding("http-remote", "high", server, `${hostnamePart} público sem TLS`)
  }
  return finding("http-remote", "high", server, `${hostnamePart} sem TLS`)
}

function isIpv4(value: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(value)
}

function finding(code: string, severity: Severity, server: ServerEntry, detail: string): Finding {
  return { code, severity, harness: server.harness, server: server.name, detail }
}

function matches(server: ServerEntry, regex: RegExp): boolean {
  return regex.test([server.name, server.command, ...server.args].join(" "))
}

export function analyze(servers: ServerEntry[], sources: SourceConfig[]): Finding[] {
  const findings: Finding[] = []
  for (const server of servers) {
    if (!server.enabled) continue
    for (const rule of [pinFinding, httpFinding]) {
      const result = rule(server)
      if (result) findings.push(result)
    }
    for (const [kind, key] of server.secrets) {
      findings.push(finding("literal-secret", "high", server, `${kind} ${key} em texto puro`))
    }
  }

  const byHarness = new Map<string, ServerEntry[]>()
  for (const server of servers) {
    if (!server.enabled) continue
    byHarness.set(server.harness, [...(byHarness.get(server.harness) ?? []), server])
  }
  for (const [harness, items] of [...byHarness.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const browsers = items.filter((s) => matches(s, BROWSER_RE)).map((s) => s.name)
    const privileged = items.filter((s) => !browsers.includes(s.name) && matches(s, PRIVILEGED_RE)).map((s) => s.name)
    if (browsers.length > 0 && privileged.length > 0) {
      findings.push({
        code: "risky-combo", severity: "high", harness,
        server: browsers.join(","),
        detail: `browser junto de credencial privilegiada (${privileged.join(", ")})`,
      })
    }
  }

  const tags = new Map<string, string[]>()
  for (const server of servers) {
    for (const [, , tag] of server.secrets) {
      tags.set(tag, [...(tags.get(tag) ?? []), `${server.harness}/${server.name}`])
    }
  }
  for (const owners of tags.values()) {
    const unique = [...new Set(owners)].sort()
    if (unique.length > 1) {
      findings.push({ code: "shared-secret", severity: "medium", harness: "-", server: "-", detail: `mesma credencial em ${unique.join(", ")}` })
    }
  }

  const globalServers = servers.filter((s) => s.scope === "global")
  const globalHarnesses = [...new Set(globalServers.map((s) => s.harness))]
  if (globalHarnesses.length > 1) {
    const sets = globalHarnesses.map((h) => new Set(globalServers.filter((s) => s.harness === h).map((s) => s.name)))
    const everywhere = sets.reduce((acc, set) => new Set([...acc].filter((name) => set.has(name))))
    const partial = [...new Set(globalServers.map((s) => s.name))].filter((name) => !everywhere.has(name)).sort()
    if (partial.length > 0) {
      findings.push({
        code: "drift", severity: "info", harness: "-", server: "-",
        detail: `fora de ${globalHarnesses.length} harnesses: ${partial.slice(0, 12).join(", ")}`,
      })
    }
  }

  for (const source of sources) {
    if (source.error !== "") {
      findings.push({ code: "source-error", severity: "low", harness: source.harness, server: "-", detail: `${source.error} (${source.path})` })
    }
  }
  return dedupe(findings)
}

function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>()
  const out: Finding[] = []
  const sorted = [...findings].sort((a, b) =>
    SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
    a.code.localeCompare(b.code) || a.harness.localeCompare(b.harness) || a.server.localeCompare(b.server))
  for (const item of sorted) {
    const key = `${item.code}|${item.harness}|${item.server}|${item.detail}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push(item)
  }
  return out
}

// ---------------------------------------------------------------------------
// relatório
// ---------------------------------------------------------------------------

export function buildReport(servers: ServerEntry[], sources: SourceConfig[], findings: Finding[]): Report {
  const counts = { high: 0, medium: 0, low: 0, info: 0 }
  for (const item of findings) counts[item.severity]++
  return {
    schema: SCHEMA,
    host: hostname(),
    os: process.platform,
    generatedAt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    sources: sources.map((s) => ({ harness: s.harness, path: s.path, scope: s.scope, error: s.error })),
    servers: servers.map((s) => ({
      harness: s.harness, name: s.name, scope: s.scope, enabled: s.enabled,
      transport: s.transport, command: s.command, args: s.args, url: s.url,
      envKeys: s.envKeys, headerKeys: s.headerKeys, approval: s.approval,
    })),
    findings,
    summary: {
      harnesses: new Set(sources.filter((s) => s.error === "").map((s) => s.harness)).size,
      sources: sources.length,
      servers: servers.length,
      ...counts,
    },
  }
}

export interface ScanOptions {
  roots?: string[]
  includeGlobal?: boolean
  includeProject?: boolean
  depth?: number
}

export function scan(options: ScanOptions = {}): Report {
  const sources: SourceConfig[] = []
  const seen = new Set<string>()
  if (options.includeGlobal !== false) {
    for (const [harness, path] of globalPaths()) {
      const source = loadSource(harness, path, "global")
      if (source && !seen.has(source.path)) {
        seen.add(source.path)
        sources.push(source)
      }
    }
  }
  if (options.includeProject !== false) {
    const roots = options.roots && options.roots.length > 0
      ? options.roots
      : [process.cwd(), join(homedir(), "projects")]
    for (const [harness, path] of projectPaths(roots, options.depth ?? 3)) {
      const source = loadSource(harness, path, "project")
      if (source && !seen.has(source.path)) {
        seen.add(source.path)
        sources.push(source)
      }
    }
  }
  const servers = sources.flatMap((source) => source.error === "" ? normalize(extract(source.data, source.harness), source) : [])
  return buildReport(servers, sources, analyze(servers, sources))
}

function pad(value: string, size: number): string {
  return value.length >= size ? value : value + " ".repeat(size - value.length)
}

export function renderText(report: Report, showServers = false): string {
  const s = report.summary
  const lines = [
    `mcp-audit · ${report.host} · ${report.os} · ${report.generatedAt}`,
    `${s.harnesses} harnesses · ${s.sources} configs · ${s.servers} servers · ${s.high} high · ${s.medium} medium · ${s.low} low`,
    "",
  ]
  if (showServers) {
    lines.push("SERVIDORES")
    for (const server of report.servers) {
      const flag = server.enabled ? "" : " (off)"
      lines.push(`  ${pad(server.harness, 9)} ${pad(server.name, 22)} ${pad(server.transport, 7)} ${basename(server.command) || server.url}${flag}`)
    }
    lines.push("")
  }
  for (const severity of ["high", "medium", "low", "info"] as Severity[]) {
    const group = report.findings.filter((f) => f.severity === severity)
    if (group.length === 0) continue
    lines.push(severity.toUpperCase())
    for (const item of group) {
      lines.push(`  ${pad(item.code, 14)} ${pad(item.harness, 9)} ${pad(item.server.slice(0, 20), 20)} ${item.detail}`)
    }
    lines.push("")
  }
  if (report.findings.length === 0) lines.push("nenhum achado.")
  return `${lines.join("\n").replace(/\n+$/, "")}\n`
}

// ---------------------------------------------------------------------------
// painel
// ---------------------------------------------------------------------------

export interface HostEntry {
  name: string
  ssh: string
  tags: string[]
  enabled: boolean
  runner: string
}

export interface PanelRow {
  host: HostEntry
  report: Report | null
  error: string
}

export function loadHosts(path: string): HostEntry[] {
  const real = expandHome(path)
  if (!existsSync(real)) return []
  const data = parseTomlSubset(readFileSync(real, "utf8"))
  const list = data.host
  if (!Array.isArray(list)) return []
  return list.filter(isRecord).map((entry) => ({
    name: String(entry.name ?? entry.ssh ?? "?"),
    ssh: String(entry.ssh ?? ""),
    tags: Array.isArray(entry.tags) ? entry.tags.map((t) => String(t)) : [],
    enabled: entry.enabled === false ? false : true,
    runner: String(entry.runner ?? "node"),
  }))
}

function coreSource(): string {
  return readFileSync(fileURLToPath(new URL("./core.ts", import.meta.url)), "utf8")
}

export function collectPanel(hostsPath: string, includeCompany: boolean, timeoutMs = 25_000): PanelRow[] {
  const rows: PanelRow[] = []
  const source = coreSource()
  for (const host of loadHosts(hostsPath)) {
    if (!host.enabled) continue
    if (host.tags.includes("company") && !includeCompany) {
      rows.push({ host, report: null, error: "ignorado (empresa; use --include-company)" })
      continue
    }
    if (host.ssh === "") {
      rows.push({ host, report: scan({ roots: [], includeProject: false }), error: "" })
      continue
    }
    const remote =
      `d=$(mktemp -d) && cat > "$d/mcp-audit.ts" && ${host.runner} "$d/mcp-audit.ts" scan --json --no-project; rc=$?; rm -rf "$d"; exit $rc`
    const proc = spawnSync("ssh", ["-o", "BatchMode=yes", "-o", "ConnectTimeout=8", host.ssh, remote], {
      input: source,
      encoding: "utf8",
      timeout: timeoutMs,
    })
    if (proc.error || proc.status === null) {
      rows.push({ host, report: null, error: `ssh falhou: ${proc.error ? String(proc.error) : "timeout"}` })
      continue
    }
    if (proc.status !== 0 && proc.status !== 1) {
      rows.push({ host, report: null, error: `ssh rc=${proc.status}: ${(proc.stderr ?? "").trim().slice(0, 80)}` })
      continue
    }
    const report = parseJsonObject(proc.stdout ?? "")
    if (report === null) {
      rows.push({ host, report: null, error: "resposta não-JSON" })
      continue
    }
    rows.push({ host, report, error: "" })
  }
  return rows
}

function parseJsonObject(text: string): Report | null {
  const start = text.indexOf("{")
  if (start === -1) return null
  try {
    const value: unknown = JSON.parse(text.slice(start))
    return isRecord(value) ? (value as unknown as Report) : null
  } catch {
    return null
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

interface ScanArgs {
  json: boolean
  servers: boolean
  roots: string[]
  depth: number
  global: boolean
  project: boolean
  baseline: string | null
  failOn: Severity | "none"
}

function parseScanArgs(args: string[]): ScanArgs {
  const out: ScanArgs = { json: false, servers: false, roots: [], depth: 3, global: true, project: true, baseline: null, failOn: "high" }
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? ""
    if (arg === "--json") out.json = true
    else if (arg === "--servers") out.servers = true
    else if (arg === "--no-global") out.global = false
    else if (arg === "--no-project") out.project = false
    else if (arg === "--root") out.roots.push(args[++i] ?? "")
    else if (arg === "--depth") out.depth = Number.parseInt(args[++i] ?? "3", 10)
    else if (arg === "--baseline") out.baseline = args[++i] ?? null
    else if (arg === "--fail-on") {
      const value = args[++i] ?? "high"
      if (value === "none" || value === "low" || value === "medium" || value === "high") out.failOn = value
    }
  }
  return out
}

export function exitFor(report: Report, failOn: Severity | "none"): number {
  if (failOn === "none") return 0
  const limit = SEVERITY_ORDER[failOn]
  const worst = report.findings.reduce((max, item) => Math.max(max, SEVERITY_ORDER[item.severity]), 0)
  return worst >= limit ? 1 : 0
}

export function diffReports(baseline: Report, current: Report, quiet = false): number {
  const baseServers = new Set(baseline.servers.map((s) => `${s.harness}/${s.name}`))
  const curServers = new Set(current.servers.map((s) => `${s.harness}/${s.name}`))
  const baseFindings = new Set(baseline.findings.map((f) => `${f.code}|${f.harness}|${f.server}|${f.detail}`))
  const curFindings = new Set(current.findings.map((f) => `${f.code}|${f.harness}|${f.server}|${f.detail}`))
  const added = [...curServers].filter((v) => !baseServers.has(v)).sort()
  const removed = [...baseServers].filter((v) => !curServers.has(v)).sort()
  const newFindings = [...curFindings].filter((v) => !baseFindings.has(v)).sort()
  const fixed = [...baseFindings].filter((v) => !curFindings.has(v)).sort()
  if (!quiet) {
    console.log(`mcp-audit diff · ${baseline.generatedAt}`)
    for (const [label, items] of [["+ servidor", added], ["- servidor", removed], ["+ achado", newFindings], ["- achado", fixed]] as const) {
      for (const item of items) console.log(`  ${label} ${item}`)
    }
    if (added.length + removed.length + newFindings.length + fixed.length === 0) console.log("  sem mudanças")
  }
  return added.length + newFindings.length > 0 ? 3 : 0
}

function renderPanel(rows: PanelRow[]): string {
  const lines = [`mcp-audit panel · ${new Date().toISOString().slice(0, 16).replace("T", " ")}`,
    `  ${pad("host", 18)} ${pad("servers", 8)} ${pad("high", 5)} ${pad("med", 5)} ${pad("low", 5)} nota`]
  for (const row of rows) {
    if (!row.report) {
      lines.push(`  ${pad(row.host.name, 18)} ${pad("-", 8)} ${pad("-", 5)} ${pad("-", 5)} ${pad("-", 5)} ${row.error}`)
      continue
    }
    const s = row.report.summary
    const worst = row.report.findings.find((f) => f.severity === "high")
    const note = worst ? `${worst.code} (${worst.server})` : ""
    lines.push(`  ${pad(row.host.name, 18)} ${pad(String(s.servers), 8)} ${pad(String(s.high), 5)} ${pad(String(s.medium), 5)} ${pad(String(s.low), 5)} ${note}`)
  }
  return `${lines.join("\n")}\n`
}

export function runCli(argv: string[]): number {
  const command = argv[0] ?? ""
  if (command === "--version" || command === "-v") {
    console.log("mcp-audit 0.2.0")
    return 0
  }
  if (command === "scan") {
    const args = parseScanArgs(argv.slice(1))
    const report = scan({ roots: args.roots, includeGlobal: args.global, includeProject: args.project, depth: args.depth })
    if (args.json) process.stdout.write(`${JSON.stringify(report, null, 2)}\n`)
    else process.stdout.write(renderText(report, args.servers))
    if (args.baseline) {
      let baseline: Report
      try {
        baseline = JSON.parse(readFileSync(expandHome(args.baseline), "utf8")) as Report
      } catch (error) {
        console.error(`mcp-audit: baseline ilegível: ${String(error)}`)
        return 2
      }
      return diffReports(baseline, report)
    }
    return exitFor(report, args.failOn)
  }
  if (command === "diff") {
    const path = argv[1]
    if (!path) {
      console.error("uso: mcp-audit diff <baseline.json>")
      return 2
    }
    try {
      const baseline = JSON.parse(readFileSync(expandHome(path), "utf8")) as Report
      return diffReports(baseline, scan())
    } catch (error) {
      console.error(`mcp-audit: baseline ilegível: ${String(error)}`)
      return 2
    }
  }
  if (command === "panel") {
    const includeCompany = argv.includes("--include-company")
    const json = argv.includes("--json")
    const hostsIndex = argv.indexOf("--hosts")
    const hostsPath = hostsIndex === -1 ? "~/.config/mcp-audit/hosts.toml" : (argv[hostsIndex + 1] ?? "~/.config/mcp-audit/hosts.toml")
    const rows = collectPanel(hostsPath, includeCompany)
    if (json) process.stdout.write(`${JSON.stringify(rows, null, 2)}\n`)
    else process.stdout.write(renderPanel(rows))
    return rows.some((row) => row.report?.findings.some((f) => f.severity === "high")) ? 1 : 0
  }
  if (command === "help" || command === "--help" || command === "-h" || command === "") {
    console.log(`mcp-audit 0.2.0 — inventário e auditoria de servidores MCP

  mcp-audit                 abre a tela (TUI)
  mcp-audit scan [--json] [--servers] [--fail-on high|medium|low|none]
  mcp-audit diff baseline.json
  mcp-audit panel [--hosts arquivo] [--include-company] [--json]
  mcp-audit check --policy p.toml --profile dev|ops [--json] [--project]
  mcp-audit render --policy p.toml --profile dev|ops --harness opencode|claude|codex|vscode [--out dir]
  mcp-audit apply  --policy p.toml --profile dev|ops --harness opencode|claude|codex|vscode [--dry-run]
  mcp-audit profiles [--json]          # o que cada perfil tem e o que está carregado
  mcp-audit instructions [--install]   # bloco para AGENTS.md/CLAUDE.md
  mcp-audit profile save|use|revert|list|current --harness opencode|claude|vscode
  mcp-audit destinations [--json]   # onde criar card e o que está disponível

Regras: unpinned, literal-secret, risky-combo, http-remote, shared-secret, drift.`)
    return command === "" ? 0 : 0
  }
  console.error(`mcp-audit: comando desconhecido "${command}"`)
  return 2
}

if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSyncOr(resolve(process.argv[1]))) {
  process.exitCode = runCli(process.argv.slice(2))
}
