/**
 * Política declarativa do parque de MCP: checa o que está carregado e gera
 * configs nativas por harness — enforcement por construção, sem runtime novo.
 */
import { copyFileSync, chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { basename, dirname, join } from "node:path"

import {
  collectPanel,
  parseTomlSubset,
  pinFinding,
  scan,
  stripJsonc,
  type PanelRow,
  type Report,
  type ServerEntry,
  type Severity,
} from "./core.ts"
import { currentProfiles } from "./switch.ts"

export interface PolicyDefaults {
  requirePinned: boolean
  allowLiteralSecrets: boolean
  reportMissing: boolean
}

export interface PolicyProfile {
  name: string
  trust: string
  harnesses: string[]
  allow: string[]
  deny: string[]
}

export interface CatalogEntry {
  command?: string[]
  url?: string
  type?: string
  env?: Record<string, string>
  headers?: Record<string, string>
  bearerTokenEnvVar?: string
}

export interface Destination {
  name: string
  kind: string
  server?: string
  command?: string
  profile?: string
  note?: string
}

export interface Policy {
  version: number
  defaults: PolicyDefaults
  pins: Record<string, string>
  profiles: PolicyProfile[]
  servers: Record<string, CatalogEntry>
  destinations: Destination[]
}

export interface PolicyFinding {
  code: string
  severity: Severity
  harness: string
  server: string
  detail: string
}

const SEVERITY_ORDER: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3 }
const HARNESS_FILES: Record<string, string> = {
  opencode: "opencode.json",
  claude: ".mcp.json",
  codex: "config.toml",
  vscode: "mcp.json",
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function asStrings(value: unknown): string[] {
  return Array.isArray(value) ? value.map((item) => String(item)) : []
}

function asStringMap(value: unknown): Record<string, string> {
  const record = asRecord(value)
  if (record === null) return {}
  return Object.fromEntries(Object.entries(record).map(([key, item]) => [key, String(item)]))
}

export function loadPolicy(path: string): Policy {
  const data = parseTomlSubset(readFileSync(expandHome(path), "utf8"))
  const defaults = asRecord(data.defaults) ?? {}
  const pins = asStringMap(data.pins)
  const profiles: PolicyProfile[] = []
  for (const raw of Array.isArray(data.profile) ? data.profile : []) {
    const profile = asRecord(raw)
    if (profile === null) continue
    profiles.push({
      name: String(profile.name ?? ""),
      trust: String(profile.trust ?? ""),
      harnesses: asStrings(profile.harnesses),
      allow: asStrings(profile.allow),
      deny: asStrings(profile.deny),
    })
  }
  const destinations: Destination[] = []
  for (const raw of Array.isArray(data.destination) ? data.destination : []) {
    const entry = asRecord(raw)
    if (entry === null) continue
    destinations.push({
      name: String(entry.name ?? ""),
      kind: String(entry.kind ?? ""),
      server: entry.server === undefined ? undefined : String(entry.server),
      command: entry.command === undefined ? undefined : String(entry.command),
      profile: entry.profile === undefined ? undefined : String(entry.profile),
      note: entry.note === undefined ? undefined : String(entry.note),
    })
  }
  const servers: Record<string, CatalogEntry> = {}
  for (const [name, raw] of Object.entries(asRecord(data.servers) ?? {})) {
    const entry = asRecord(raw)
    if (entry === null) continue
    servers[name] = {
      command: entry.command === undefined ? undefined : asStrings(entry.command),
      url: entry.url === undefined ? undefined : String(entry.url),
      type: entry.type === undefined ? undefined : String(entry.type),
      env: asStringMap(entry.env),
      headers: asStringMap(entry.headers),
      bearerTokenEnvVar:
        entry.bearer_token_env_var === undefined ? undefined : String(entry.bearer_token_env_var),
    }
  }
  return {
    version: Number(data.version ?? 1),
    defaults: {
      requirePinned: defaults.require_pinned === true,
      allowLiteralSecrets: defaults.allow_literal_secrets === true,
      reportMissing: defaults.report_missing === true,
    },
    pins,
    profiles,
    servers,
    destinations,
  }
}

function profileOf(policy: Policy, name: string): PolicyProfile {
  const found = policy.profiles.find((profile) => profile.name === name)
  if (found === undefined) {
    throw new Error(`perfil "${name}" não existe na política (tem: ${policy.profiles.map((p) => p.name).join(", ")})`)
  }
  return found
}

/** Troca `pkg@latest` / `pkg`/range pela versão fixa de `[pins]`. */
export function pinSpec(
  arg: string,
  pins: Record<string, string>,
  kind: "npm" | "uv",
): string {
  for (const pkg of Object.keys(pins).sort((a, b) => b.length - a.length)) {
    const version = pins[pkg] as string
    if (arg === pkg || arg === `${pkg}@latest`) {
      return kind === "uv" ? `${pkg}==${version}` : `${pkg}@${version}`
    }
    if (arg.startsWith(`${pkg}@`) && !arg.startsWith("http")) {
      const tail = arg.slice(pkg.length + 1)
      if (tail === "" || tail === "latest" || /^[~^<>=]/.test(tail)) {
        return kind === "uv" ? `${pkg}==${version}` : `${pkg}@${version}`
      }
    }
  }
  return arg
}

export function applyPins(command: string[], pins: Record<string, string>): string[] {
  const runner = basename(command[0] ?? "")
  const kind = runner === "uvx" || runner === "uv" ? "uv" : "npm"
  return command.map((arg, index) => (index === 0 ? arg : pinSpec(arg, pins, kind)))
}

// ---------------------------------------------------------------------------
// check
// ---------------------------------------------------------------------------

function entryOf(server: Report["servers"][number]): ServerEntry {
  return {
    harness: server.harness,
    source: "",
    scope: server.scope,
    name: server.name,
    enabled: server.enabled,
    transport: server.transport,
    command: server.command,
    args: server.args,
    url: server.url,
    envKeys: server.envKeys,
    headerKeys: server.headerKeys,
    approval: server.approval,
    secrets: [],
  }
}

export function checkPolicy(
  report: Report,
  policy: Policy,
  profileName: string,
  harnesses?: string[],
): PolicyFinding[] {
  const profile = profileOf(policy, profileName)
  const targets = harnesses !== undefined && harnesses.length > 0 ? harnesses : profile.harnesses
  const findings: PolicyFinding[] = []
  const present = new Set<string>()

  for (const harness of targets) {
    const enabled = report.servers.filter((server) => server.harness === harness && server.enabled)
    for (const server of enabled) {
      present.add(server.name)
      if (profile.deny.includes(server.name)) {
        findings.push({
          code: "forbidden", severity: "high", harness, server: server.name,
          detail: `"${server.name}" está na lista de proibidos do perfil ${profile.name}`,
        })
        continue
      }
      if (profile.allow.length > 0 && !profile.allow.includes(server.name)) {
        findings.push({
          code: "unexpected", severity: "high", harness, server: server.name,
          detail: `"${server.name}" fora do allow do perfil ${profile.name}`,
        })
      }
      if (policy.defaults.requirePinned) {
        const pin = pinFinding(entryOf(server))
        if (pin !== null) {
          findings.push({
            code: "unpinned", severity: "high", harness, server: server.name,
            detail: pin.detail,
          })
        }
      }
    }
  }

  for (const finding of report.findings) {
    if (!targets.includes(finding.harness)) continue
    if (finding.code === "literal-secret" && !policy.defaults.allowLiteralSecrets) {
      findings.push({ code: "literal-secret", severity: "high", harness: finding.harness, server: finding.server, detail: finding.detail })
    }
    if (finding.code === "risky-combo") {
      findings.push({ code: "risky-combo", severity: "high", harness: finding.harness, server: finding.server, detail: finding.detail })
    }
  }

  const missing = profile.allow.filter((name) => !present.has(name))
  if (policy.defaults.reportMissing && missing.length > 0) {
    findings.push({
      code: "missing", severity: "info", harness: targets.join(","), server: "-",
      detail: `no allow e ausente: ${missing.join(", ")}`,
    })
  }

  return dedupe(findings)
}

/** Avalia todos os perfis; cada um só olha os harnesses que declara. */
export function checkAll(
  report: Report,
  policy: Policy,
  harnesses?: string[],
  active?: Map<string, string>,
): PolicyFinding[] {
  const findings: PolicyFinding[] = []
  for (const profile of policy.profiles) {
    const extra = active === undefined
      ? []
      : [...active].filter(([, name]) => name === profile.name).map(([harness]) => harness)
    const targets = [...new Set([...profile.harnesses, ...extra])]
      .filter((harness) => active?.get(harness) === undefined || active.get(harness) === profile.name)
      .filter((harness) => harnesses === undefined || harnesses.length === 0 || harnesses.includes(harness))
    if (targets.length === 0) continue
    findings.push(...checkPolicy(report, policy, profile.name, targets))
  }
  return dedupe(findings)
}

export interface PanelPolicyState {
  compliant: boolean
  high: number
  findings: PolicyFinding[]
}

/** `panel` com política: avalia cada host, sem mandar a política para as máquinas. */
export function panelRowsWithPolicy(
  hostsPath: string,
  includeCompany: boolean,
  policyPath: string | null,
): Array<PanelRow & { policy: PanelPolicyState | null }> {
  const policy = policyPath === null ? null : loadPolicy(policyPath)
  return collectPanel(hostsPath, includeCompany).map((row) => {
    if (policy === null || row.report === null) return { ...row, policy: null }
    const findings = checkAll(row.report, policy)
    const high = findings.filter((item) => item.severity === "high").length
    return { ...row, policy: { compliant: high === 0, high, findings } }
  })
}

function renderPanelWithPolicy(rows: Array<PanelRow & { policy: PanelPolicyState | null }>): string {
  const lines = [
    `mcp-audit panel · ${new Date().toISOString().slice(0, 16).replace("T", " ")}`,
    `  ${pad("host", 18)} ${pad("servers", 8)} ${pad("high", 5)} ${pad("pol", 5)} nota`,
  ]
  for (const row of rows) {
    const host = String(row.host.name)
    if (row.report === null) {
      lines.push(`  ${pad(host, 18)} ${pad("-", 8)} ${pad("-", 5)} ${pad("-", 5)} ${row.error}`)
      continue
    }
    const s = row.report.summary
    const pol = row.policy === null ? "—" : row.policy.compliant ? "ok" : `!${row.policy.high}`
    const worst = row.policy?.findings.find((item) => item.severity === "high")
    const note = worst !== undefined ? `${worst.code} (${worst.server})` : row.policy === null ? "" : "conforme"
    lines.push(`  ${pad(host, 18)} ${pad(String(s.servers), 8)} ${pad(String(s.high), 5)} ${pad(pol, 5)} ${note}`)
  }
  return `${lines.join("\n")}\n`
}

function pad(value: string, size: number): string {
  return value.length >= size ? value : value + " ".repeat(size - value.length)
}

function dedupe(findings: PolicyFinding[]): PolicyFinding[] {
  const seen = new Set<string>()
  const out: PolicyFinding[] = []
  for (const item of findings.sort((a, b) =>
    SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
    a.code.localeCompare(b.code) || a.harness.localeCompare(b.harness) || a.server.localeCompare(b.server))) {
    const key = `${item.code}|${item.harness}|${item.server}|${item.detail}`
    if (seen.has(key)) continue
    seen.add(key)
    out.push(item)
  }
  return out
}

export function renderCheck(policyPath: string, profileName: string, report: Report, findings: PolicyFinding[]): string {
  const lines = [
    `mcp-audit check · ${policyPath} · perfil ${profileName}`,
    `${report.summary.harnesses} harnesses · ${report.summary.servers} servers · ${findings.filter((f) => f.severity === "high").length} high`,
    "",
  ]
  for (const severity of ["high", "medium", "low", "info"] as Severity[]) {
    const group = findings.filter((item) => item.severity === severity)
    if (group.length === 0) continue
    lines.push(severity.toUpperCase())
    for (const item of group) {
      lines.push(`  ${item.code.padEnd(14)} ${item.harness.padEnd(9)} ${item.server.slice(0, 20).padEnd(20)} ${item.detail}`)
    }
    lines.push("")
  }
  if (findings.length === 0) lines.push("em conformidade.")
  return `${lines.join("\n").replace(/\n+$/, "")}\n`
}

// ---------------------------------------------------------------------------
// render
// ---------------------------------------------------------------------------

function catalogFor(policy: Policy, name: string): CatalogEntry {
  const entry = policy.servers[name]
  if (entry === undefined) throw new Error(`"${name}" está no perfil mas não no catálogo [servers.${name}]`)
  return entry
}

function remote(entry: CatalogEntry): boolean {
  return entry.url !== undefined && entry.url !== ""
}

function pinnedCommand(policy: Policy, name: string, entry: CatalogEntry): string[] {
  const command = applyPins(entry.command ?? [], policy.pins)
  if (policy.defaults.requirePinned) {
    const finding = pinFinding({
      harness: "render", source: "", scope: "global", name,
      enabled: true, transport: "local", command: command[0] ?? "", args: command.slice(1),
      url: "", envKeys: [], headerKeys: [], approval: "", secrets: [],
    })
    if (finding !== null) {
      throw new Error(`${name}: ${finding.detail} (adicione a versão em [pins])`)
    }
  }
  return command
}

function toOpencode(policy: Policy, name: string, entry: CatalogEntry): Record<string, unknown> {
  if (remote(entry)) {
    return compact({
      type: "remote",
      url: entry.url,
      headers: Object.keys(entry.headers ?? {}).length > 0 ? entry.headers : undefined,
    })
  }
  return compact({
    type: "local",
    command: pinnedCommand(policy, name, entry),
    environment: Object.keys(entry.env ?? {}).length > 0 ? entry.env : undefined,
  })
}

function toClaude(policy: Policy, name: string, entry: CatalogEntry): Record<string, unknown> {
  if (remote(entry)) {
    return compact({ type: "http", url: entry.url, headers: Object.keys(entry.headers ?? {}).length > 0 ? entry.headers : undefined })
  }
  const command = pinnedCommand(policy, name, entry)
  return compact({ command: command[0], args: command.slice(1), env: Object.keys(entry.env ?? {}).length > 0 ? entry.env : undefined })
}

function toVscode(policy: Policy, name: string, entry: CatalogEntry): Record<string, unknown> {
  if (remote(entry)) {
    return compact({ type: "http", url: entry.url, headers: Object.keys(entry.headers ?? {}).length > 0 ? entry.headers : undefined })
  }
  const command = pinnedCommand(policy, name, entry)
  return compact({ type: "stdio", command: command[0], args: command.slice(1), env: Object.keys(entry.env ?? {}).length > 0 ? entry.env : undefined })
}

function compact(value: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined))
}

function tomlString(value: string): string {
  return JSON.stringify(value)
}

function tomlArray(values: string[]): string {
  return `[${values.map(tomlString).join(", ")}]`
}

function toCodex(policy: Policy, name: string, entry: CatalogEntry): string {
  const lines = [`[mcp_servers.${name}]`]
  if (remote(entry)) {
    lines.push(`url = ${tomlString(entry.url ?? "")}`)
    if (entry.bearerTokenEnvVar !== undefined) {
      lines.push(`bearer_token_env_var = ${tomlString(entry.bearerTokenEnvVar)}`)
    }
    if (Object.keys(entry.headers ?? {}).length > 0) {
      lines.push("", `[mcp_servers.${name}.http_headers]`)
      for (const [key, value] of Object.entries(entry.headers ?? {})) lines.push(`${key} = ${tomlString(value)}`)
    }
  } else {
    const command = pinnedCommand(policy, name, entry)
    lines.push(`command = ${tomlString(command[0] ?? "")}`)
    if (command.length > 1) lines.push(`args = ${tomlArray(command.slice(1))}`)
    if (Object.keys(entry.env ?? {}).length > 0) {
      lines.push("", `[mcp_servers.${name}.env]`)
      for (const [key, value] of Object.entries(entry.env ?? {})) lines.push(`${key} = ${tomlString(value)}`)
    }
  }
  return `${lines.join("\n")}\n`
}

export interface RenderResult {
  harness: string
  file: string
  body: string
}

export function renderProfile(policy: Policy, profileName: string, harnesses: string[]): RenderResult[] {
  const profile = profileOf(policy, profileName)
  const names = profile.allow.filter((name) => !profile.deny.includes(name))
  const results: RenderResult[] = []

  for (const harness of harnesses) {
    const file = HARNESS_FILES[harness]
    if (file === undefined) throw new Error(`harness "${harness}" não suportado (tem: ${Object.keys(HARNESS_FILES).join(", ")})`)

    if (harness === "codex") {
      const blocks = names.map((name) => toCodex(policy, name, catalogFor(policy, name)))
      results.push({ harness, file, body: blocks.join("\n") })
      continue
    }

    const entries: Record<string, unknown> = {}
    for (const name of names) {
      const entry = catalogFor(policy, name)
      if (harness === "opencode") entries[name] = toOpencode(policy, name, entry)
      else if (harness === "claude") entries[name] = toClaude(policy, name, entry)
      else if (harness === "vscode") entries[name] = toVscode(policy, name, entry)
    }
    const body = harness === "opencode"
      ? { $schema: "https://opencode.ai/config.json", mcp: entries }
      : harness === "claude"
        ? { mcpServers: entries }
        : { servers: entries }
    results.push({ harness, file, body: `${JSON.stringify(body, null, 2)}\n` })
  }
  return results
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------


// ---------------------------------------------------------------------------
// apply: filtra e pina o config existente, sem inventar server
// ---------------------------------------------------------------------------

export interface ApplyResult {
  harness: string
  path: string
  removed: string[]
  kept: string[]
  pins: number
  backup: string | null
  dryRun: boolean
}

function expandHome(path: string): string {
  return path.startsWith("~/") ? join(homedir(), path.slice(2)) : path
}

function defaultConfigPath(harness: string): string {
  const home = homedir()
  if (harness === "opencode") return join(home, ".config", "opencode", "opencode.json")
  if (harness === "claude") return join(home, ".claude.json")
  if (harness === "codex") return join(home, ".codex", "config.toml")
  if (harness === "vscode") {
    return process.platform === "darwin"
      ? join(home, "Library", "Application Support", "Code", "User", "mcp.json")
      : join(home, ".config", "Code", "User", "mcp.json")
  }
  throw new Error(`harness "${harness}" não suportado`)
}

function backupDir(): string {
  return process.env.MCP_AUDIT_BACKUP_DIR ?? join(homedir(), ".local", "state", "mcp-audit", "backups")
}

function backupOf(path: string): string {
  const dir = backupDir()
  mkdirSync(dir, { recursive: true })
  const stamp = new Date().toISOString().replace(/[:.]/g, "-")
  const dst = join(dir, `${basename(path)}.${stamp}`)
  copyFileSync(path, dst)
  chmodSync(dst, 0o600)
  return dst
}

function kindOf(command: string): "npm" | "uv" {
  const runner = basename(command)
  return runner === "uvx" || runner === "uv" ? "uv" : "npm"
}

function pinEntry(cfg: Record<string, unknown>, pins: Record<string, string>): number {
  let count = 0
  const command = cfg.command
  const runner = Array.isArray(command)
    ? String(command[0] ?? "")
    : typeof command === "string" ? command : ""
  const kind = kindOf(runner)

  if (Array.isArray(command)) {
    for (let index = 1; index < command.length; index++) {
      const before = String(command[index])
      const after = pinSpec(before, pins, kind)
      if (after !== before) {
        command[index] = after
        count++
      }
    }
  } else if (typeof command === "string" && command !== "") {
    const after = pinSpec(command, pins, kind)
    if (after !== command) {
      cfg.command = after
      count++
    }
  }

  if (Array.isArray(cfg.args)) {
    for (let index = 0; index < cfg.args.length; index++) {
      const before = String(cfg.args[index])
      const after = pinSpec(before, pins, kind)
      if (after !== before) {
        cfg.args[index] = after
        count++
      }
    }
  }
  return count
}

function pinBlockText(block: string, pins: Record<string, string>): { text: string; count: number } {
  const uv = /command\s*=\s*"[^"]*(uvx|uv)"/.test(block)
  let text = block
  let count = 0
  for (const [pkg, version] of Object.entries(pins)) {
    const escaped = pkg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
    const pattern = new RegExp(`${escaped}@[^\\s",\\]]*`, "g")
    const replacement = uv ? `${pkg}==${version}` : `${pkg}@${version}`
    text = text.replace(pattern, () => {
      count++
      return replacement
    })
  }
  return { text, count }
}

function jsonGroups(doc: Record<string, unknown>, harness: string): Array<Record<string, unknown>> {
  if (harness === "opencode") {
    const mcp = asRecord(doc.mcp)
    if (mcp === null) return []
    const groups = [mcp]
    const nested = asRecord(mcp.servers)
    if (nested !== null) groups.push(nested)
    return groups
  }
  const key = harness === "claude" ? "mcpServers" : harness === "vscode" ? "servers" : null
  if (key === null) return []
  const group = asRecord(doc[key])
  return group === null ? [] : [group]
}

export function applyProfile(
  policy: Policy,
  profileName: string,
  harness: string,
  options: { config?: string | null; dryRun?: boolean } = {},
): ApplyResult {
  const profile = profileOf(policy, profileName)
  const allowed = new Set(profile.allow.filter((name) => !profile.deny.includes(name)))
  const path = options.config ?? defaultConfigPath(harness)
  const real = expandHome(path)
  if (!existsSync(real)) throw new Error(`config não encontrado: ${real}`)
  const dryRun = options.dryRun === true
  const removed: string[] = []
  const kept: string[] = []
  let pins = 0
  let next: string

  if (harness === "codex") {
    const raw = readFileSync(real, "utf8")
    const lines = raw.split(/\r?\n/)
    const out: string[] = []
    let current: string[] = []
    let name: string | null = "__root__"

    const flush = (): void => {
      if (current.length === 0) return
      if (name === null || name === "__root__" || allowed.has(name)) {
        const block = current.join("\n")
        const pinned = pinBlockText(block, policy.pins)
        out.push(pinned.text)
        pins += pinned.count
        if (name !== null && name !== "__root__") kept.push(name)
      } else {
        removed.push(name)
      }
      current = []
    }

    for (const line of lines) {
      const header = /^\[([^\]]+)\]/.exec(line)
      if (header !== null) {
        flush()
        const table = header[1] ?? ""
        name = table.startsWith("mcp_servers.")
          ? table.slice("mcp_servers.".length).split(".")[0] ?? null
          : "__root__"
        current = [line]
      } else {
        current.push(line)
      }
    }
    flush()
    next = out.join("\n")
  } else {
    const raw = readFileSync(real, "utf8")
    let doc: Record<string, unknown>
    try {
      doc = JSON.parse(raw) as Record<string, unknown>
    } catch {
      doc = JSON.parse(stripJsonc(raw)) as Record<string, unknown>
    }
    for (const group of jsonGroups(doc, harness)) {
      for (const name of Object.keys(group)) {
        if (name === "servers" && group === asRecord(doc.mcp)) continue
        if (allowed.has(name)) {
          const cfg = asRecord(group[name])
          if (cfg !== null) pins += pinEntry(cfg, policy.pins)
          kept.push(name)
        } else {
          delete group[name]
          removed.push(name)
        }
      }
    }
    next = `${JSON.stringify(doc, null, 2)}\n`
  }

  let backup: string | null = null
  if (!dryRun && (removed.length > 0 || pins > 0)) {
    backup = backupOf(real)
    writeFileSync(real, next)
  }
  return {
    harness,
    path: real,
    removed: removed.sort(),
    kept: kept.sort(),
    pins,
    backup,
    dryRun,
  }
}

interface PolicyArgs {
  policy: string
  policyGiven: boolean
  profile: string | null
  harnesses: string[]
  out: string | null
  json: boolean
  failOn: Severity | "none"
  project: boolean
  hosts: string
  includeCompany: boolean
  roots: string[]
  config: string | null
  dryRun: boolean
}

function parseArgs(argv: string[]): PolicyArgs {
  const args: PolicyArgs = {
    policy: "~/.config/mcp-audit/policy.toml",
    policyGiven: false,
    profile: null,
    harnesses: [],
    out: null,
    json: false,
    failOn: "high",
    project: false,
    hosts: "~/.config/mcp-audit/hosts.toml",
    includeCompany: false,
    roots: [],
    config: null,
    dryRun: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? ""
    if (arg === "--policy") {
      args.policy = argv[++i] ?? args.policy
      args.policyGiven = true
    } else if (arg === "--profile") args.profile = argv[++i] ?? null
    else if (arg === "--harness") args.harnesses.push(argv[++i] ?? "")
    else if (arg === "--out") args.out = argv[++i] ?? null
    else if (arg === "--hosts") args.hosts = argv[++i] ?? args.hosts
    else if (arg === "--root") args.roots.push(argv[++i] ?? "")
    else if (arg === "--config") args.config = argv[++i] ?? null
    else if (arg === "--dry-run") args.dryRun = true
    else if (arg === "--include-company") args.includeCompany = true
    else if (arg === "--json") args.json = true
    else if (arg === "--project") args.project = true
    else if (arg === "--fail-on") {
      const value = argv[++i] ?? "high"
      if (value === "none" || value === "low" || value === "medium" || value === "high") args.failOn = value
    }
  }
  return args
}

export function policyCli(argv: string[]): number {
  const command = argv[0] ?? ""
  const args = parseArgs(argv.slice(1))

  if (command === "panel") {
    let rows: Array<PanelRow & { policy: PanelPolicyState | null }>
    try {
      rows = panelRowsWithPolicy(args.hosts, args.includeCompany, args.policyGiven ? args.policy : null)
    } catch (error) {
      console.error(`mcp-audit: política ilegível: ${String(error)}`)
      return 2
    }
    if (args.json) {
      process.stdout.write(`${JSON.stringify(rows, null, 2)}\n`)
    } else {
      process.stdout.write(renderPanelWithPolicy(rows))
    }
    return rows.some((row) => row.policy !== null && !row.policy.compliant) ? 1 : 0
  }

  let policy: Policy
  try {
    policy = loadPolicy(args.policy)
  } catch (error) {
    console.error(`mcp-audit: política ilegível: ${String(error)}`)
    return 2
  }

  try {
    if (command === "apply") {
      const harness = args.harnesses[0]
      if (args.profile === null || harness === undefined) {
        console.error("mcp-audit: apply exige --profile e --harness")
        return 2
      }
      const result = applyProfile(policy, args.profile, harness, { config: args.config, dryRun: args.dryRun })
      console.log(`${result.harness} · ${result.path}${result.dryRun ? " (dry-run)" : ""}`)
      console.log(`  removidos: ${result.removed.join(", ") || "nenhum"}`)
      console.log(`  mantidos: ${result.kept.length} · pins: ${result.pins}${result.backup === null ? "" : ` · backup: ${result.backup}`}`)
      return 0
    }

    if (command === "check") {
      const report = scan({
        includeProject: args.project,
        ...(args.roots.length > 0 ? { roots: args.roots } : {}),
      })
      const active = new Map<string, string>()
      for (const harness of new Set(report.servers.map((server) => server.harness))) {
        if (!["opencode", "claude", "vscode"].includes(harness)) continue
        const matches = currentProfiles(harness as "opencode" | "claude" | "vscode")
        if (matches.length === 1) active.set(harness, matches[0] as string)
      }
      const findings = args.profile === null
        ? checkAll(report, policy, args.harnesses, active)
        : checkPolicy(report, policy, args.profile, args.harnesses)
      if (args.json) {
        process.stdout.write(`${JSON.stringify({ policy: args.policy, profile: args.profile ?? "todos", findings }, null, 2)}\n`)
      } else {
        process.stdout.write(renderCheck(args.policy, args.profile ?? "todos", report, findings))
      }
      if (args.failOn === "none") return 0
      const limit = SEVERITY_ORDER[args.failOn]
      return findings.some((item) => SEVERITY_ORDER[item.severity] >= limit) ? 1 : 0
    }

    if (command === "render") {
      if (args.profile === null) {
        console.error("mcp-audit: render exige --profile")
        return 2
      }
      const harnesses = args.harnesses.length > 0 ? args.harnesses : ["opencode"]
      const results = renderProfile(policy, args.profile, harnesses)
      if (args.out === null) {
        for (const result of results) process.stdout.write(`# ${result.file}\n${result.body}\n`)
        return 0
      }
      mkdirSync(args.out, { recursive: true })
      for (const result of results) {
        const path = join(args.out, result.file)
        writeFileSync(path, result.body)
        console.log(path)
      }
      return 0
    }
  } catch (error) {
    console.error(`mcp-audit: ${String(error)}`)
    return 2
  }
  console.error(`mcp-audit: comando desconhecido "${command}"`)
  return 2
}
