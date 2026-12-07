/**
 * Troca de perfil por comando, sem app: salva/restaura a seção MCP de um
 * harness em ~/.local/state/mcp-audit/profiles/<perfil>/<harness>.json.
 *
 *   mcp-audit profile save dev --harness opencode
 *   mcp-audit profile use ops --harness opencode [--dry-run]
 *   mcp-audit profile list
 *   mcp-audit profile current --harness opencode
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs"
import { execFileSync, spawn } from "node:child_process"
import { randomUUID } from "node:crypto"
import { homedir } from "node:os"
import { dirname, join } from "node:path"

import { stripJsonc } from "./core.ts"

type Harness = "opencode" | "claude" | "vscode"
const HARNESSES: Harness[] = ["opencode", "claude", "vscode"]

function stateDir(): string {
  return process.env.MCP_PROFILE_STATE ?? join(homedir(), ".local", "state", "mcp-audit", "profiles")
}

function expand(path: string): string {
  return path.startsWith("~/") ? join(homedir(), path.slice(2)) : path
}

export function configPath(harness: Harness): string {
  if (harness === "opencode") return join(homedir(), ".config", "opencode", "opencode.json")
  if (harness === "claude") return join(homedir(), ".claude.json")
  return process.platform === "darwin"
    ? join(homedir(), "Library", "Application Support", "Code", "User", "mcp.json")
    : join(homedir(), ".config", "Code", "User", "mcp.json")
}

function parseJson(text: string): Record<string, unknown> {
  try {
    return JSON.parse(text) as Record<string, unknown>
  } catch {
    return JSON.parse(stripJsonc(text)) as Record<string, unknown>
  }
}

export function sectionOf(doc: Record<string, unknown>, harness: Harness): Record<string, unknown> {
  if (harness === "opencode") {
    const mcp = doc.mcp
    return mcp !== null && typeof mcp === "object" && !Array.isArray(mcp) ? (mcp as Record<string, unknown>) : {}
  }
  const key = harness === "claude" ? "mcpServers" : "servers"
  const value = doc[key]
  return value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {}
}

function withSection(doc: Record<string, unknown>, harness: Harness, section: Record<string, unknown>): Record<string, unknown> {
  if (harness === "opencode") return { ...doc, mcp: section }
  const key = harness === "claude" ? "mcpServers" : "servers"
  return { ...doc, [key]: section }
}

export function serverNames(harness: Harness, section: Record<string, unknown>): string[] {
  const names = new Set<string>()
  for (const [name, value] of Object.entries(section)) {
    if (harness === "opencode" && name === "servers") {
      if (value !== null && typeof value === "object" && !Array.isArray(value)) {
        for (const inner of Object.keys(value as Record<string, unknown>)) names.add(inner)
      }
      continue
    }
    names.add(name)
  }
  return [...names].sort()
}

function profileFile(profile: string, harness: Harness): string {
  return join(stateDir(), profile, `${harness}.json`)
}

function writePrivate(path: string, text: string): void {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
  chmodSync(path, 0o600)
}

function readLive(harness: Harness, config?: string): Record<string, unknown> {
  const path = expand(config ?? configPath(harness))
  return parseJson(readFileSync(path, "utf8"))
}

function readProfile(profile: string, harness: Harness): Record<string, unknown> | null {
  const path = profileFile(profile, harness)
  if (!existsSync(path)) return null
  return JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>
}

function backupLive(harness: Harness, doc: Record<string, unknown>): string {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-")
  const path = join(stateDir(), ".previous", `${harness}.${stamp}.json`)
  writePrivate(path, `${JSON.stringify(sectionOf(doc, harness), null, 2)}\n`)
  return path
}


interface TtlState {
  token: string
  expiresAt: number
  restoreFile: string
}

function ttlFile(harness: Harness): string {
  return join(stateDir(), ".ttl", `${harness}.json`)
}

function readTtl(harness: Harness): TtlState | null {
  try {
    return JSON.parse(readFileSync(ttlFile(harness), "utf8")) as TtlState
  } catch {
    return null
  }
}

function clearTtl(harness: Harness): void {
  try {
    writeFileSync(ttlFile(harness), "")
  } catch {
    // sem ttl
  }
}

export function parseDuration(value: string): number {
  const match = /^(\d+)(s|m|h|d)$/.exec(value.trim())
  if (match === null) throw new Error(`ttl inválido: ${value} (use 30m, 2h, 90s)`)
  const amount = Number(match[1])
  const unit = match[2] ?? "m"
  const factor = unit === "s" ? 1000 : unit === "m" ? 60_000 : unit === "h" ? 3_600_000 : 86_400_000
  return amount * factor
}

function scheduleExpire(harness: Harness, token: string): void {
  const entry = process.argv[1]
  const prefix = entry !== undefined && existsSync(entry) && /\.(ts|js|mjs)$/.test(entry) ? [entry] : []
  const child = spawn(process.execPath, [...prefix, "profile", "expire", harness, token], {
    detached: true,
    stdio: "ignore",
    env: process.env,
  })
  child.unref()
}

export function expireProfile(harness: Harness, token: string, now: number = Date.now()): boolean {
  const ttl = readTtl(harness)
  if (ttl === null || ttl.token !== token || now < ttl.expiresAt) return false
  const target = JSON.parse(readFileSync(ttl.restoreFile, "utf8")) as Record<string, unknown>
  const doc = readLive(harness)
  backupLive(harness, doc)
  writeFileSync(expand(configPath(harness)), `${JSON.stringify(withSection(doc, harness, target), null, 2)}\n`)
  clearTtl(harness)
  return true
}

export function revertProfile(
  harness: Harness,
  options: { config?: string; dryRun?: boolean } = {},
): { file: string; added: string[]; removed: string[] } {
  const dir = join(stateDir(), ".previous")
  const files = existsSync(dir)
    ? readdirSync(dir).filter((name) => name.startsWith(`${harness}.`) && name.endsWith(".json")).sort().reverse()
    : []
  if (files.length === 0) throw new Error(`sem estado anterior para ${harness}`)
  const file = files[0] as string
  const target = JSON.parse(readFileSync(join(dir, file), "utf8")) as Record<string, unknown>
  const doc = readLive(harness, options.config)
  const live = sectionOf(doc, harness)
  const before = new Set(serverNames(harness, live))
  const after = new Set(serverNames(harness, target))
  const added = [...after].filter((name) => !before.has(name)).sort()
  const removed = [...before].filter((name) => !after.has(name)).sort()
  if (options.dryRun !== true) {
    backupLive(harness, doc)
    writeFileSync(expand(options.config ?? configPath(harness)), `${JSON.stringify(withSection(doc, harness, target), null, 2)}\n`)
    clearTtl(harness)
  }
  return { file, added, removed }
}

export function saveProfile(profile: string, harness: Harness, config?: string): { path: string; servers: string[] } {
  const doc = readLive(harness, config)
  const section = sectionOf(doc, harness)
  const path = profileFile(profile, harness)
  writePrivate(path, `${JSON.stringify(section, null, 2)}\n`)
  return { path, servers: serverNames(harness, section) }
}

export function useProfile(
  profile: string,
  harness: Harness,
  options: { config?: string; dryRun?: boolean; ttl?: number } = {},
): { added: string[]; removed: string[]; kept: string[]; backup: string | null; path: string } {
  const target = readProfile(profile, harness)
  if (target === null) throw new Error(`perfil "${profile}/${harness}" não existe; salve com profile save`)
  const doc = readLive(harness, options.config)
  const live = sectionOf(doc, harness)
  const before = new Set(serverNames(harness, live))
  const after = new Set(serverNames(harness, target))
  const added = [...after].filter((name) => !before.has(name)).sort()
  const removed = [...before].filter((name) => !after.has(name)).sort()
  const kept = [...after].filter((name) => before.has(name)).sort()
  if (options.dryRun === true) {
    return { added, removed, kept, backup: null, path: profileFile(profile, harness) }
  }

  // Atualiza o perfil ativo atual antes de trocar, para o switch ser lossless.
  for (const known of listProfiles().map((item) => item.profile)) {
    const saved = readProfile(known, harness)
    if (saved !== null && JSON.stringify(saved) === JSON.stringify(live)) {
      saveProfile(known, harness, options.config)
    }
  }
  clearTtl(harness)
  const backup = backupLive(harness, doc)
  const next = withSection(doc, harness, target)
  writeFileSync(expand(options.config ?? configPath(harness)), `${JSON.stringify(next, null, 2)}\n`)
  if (options.ttl !== undefined && options.ttl > 0) {
    const token = randomUUID()
    writePrivate(ttlFile(harness), `${JSON.stringify({ token, expiresAt: Date.now() + options.ttl, restoreFile: backup }, null, 2)}\n`)
    scheduleExpire(harness, token)
  }
  return { added, removed, kept, backup, path: profileFile(profile, harness) }
}

export function listProfiles(): Array<{ profile: string; harnesses: Array<{ harness: Harness; servers: number }> }> {
  if (!existsSync(stateDir())) return []
  const out: Array<{ profile: string; harnesses: Array<{ harness: Harness; servers: number }> }> = []
  for (const profile of readdirSync(stateDir())) {
    if (profile.startsWith(".")) continue
    const dir = join(stateDir(), profile)
    const harnesses: Array<{ harness: Harness; servers: number }> = []
    for (const harness of HARNESSES) {
      const saved = readProfile(profile, harness)
      if (saved !== null) harnesses.push({ harness, servers: serverNames(harness, saved).length })
    }
    if (harnesses.length > 0) out.push({ profile, harnesses })
  }
  return out.sort((a, b) => a.profile.localeCompare(b.profile))
}

export function currentProfiles(harness: Harness, config?: string): string[] {
  const live = sectionOf(readLive(harness, config), harness)
  const matches: string[] = []
  for (const item of listProfiles()) {
    const saved = readProfile(item.profile, harness)
    if (saved !== null && JSON.stringify(saved) === JSON.stringify(live)) matches.push(item.profile)
  }
  return matches
}

function parse(args: string[]): { profile?: string; harness?: Harness; config?: string; dryRun: boolean; ttl?: string } {
  const out: { profile?: string; harness?: Harness; config?: string; dryRun: boolean; ttl?: string } = { dryRun: args.includes("--dry-run") }
  for (let index = 0; index < args.length; index++) {
    const arg = args[index] ?? ""
    if (arg === "--harness") out.harness = args[++index] as Harness
    else if (arg === "--config") out.config = args[++index]
    else if (arg === "--ttl") out.ttl = args[++index]
  }
  const positional = args.filter((arg) => !arg.startsWith("--") && arg !== out.harness && arg !== out.config)
  out.profile = positional[0]
  return out
}

export function profileCli(argv: string[]): number {
  const command = argv[0] ?? ""
  if (command === "expire") {
    const target = (argv[1] ?? "opencode") as Harness
    const token = argv[2] ?? ""
    const ttl = readTtl(target)
    if (ttl === null || ttl.token !== token) return 0
    const wait = ttl.expiresAt - Date.now()
    if (wait > 0) {
      try {
        execFileSync("sleep", [String(Math.ceil(wait / 1000))])
      } catch {
        return 0
      }
    }
    expireProfile(target, token)
    return 0
  }
  const args = parse(argv.slice(1))
  const harness = args.harness ?? "opencode"

  try {
    if (command === "save") {
      if (args.profile === undefined) throw new Error("uso: profile save <nome> --harness opencode")
      const result = saveProfile(args.profile, harness, args.config)
      console.log(`${result.path} (${result.servers.length} servers)`)
      return 0
    }
    if (command === "use") {
      if (args.profile === undefined) throw new Error("uso: profile use <nome> --harness opencode")
      const ttl = args.ttl === undefined ? undefined : parseDuration(args.ttl)
      const result = useProfile(args.profile, harness, { config: args.config, dryRun: args.dryRun, ttl })
      console.log(`perfil ${args.profile} · ${harness}${args.dryRun ? " (dry-run)" : ""}`)
      console.log(`  + ${result.added.join(", ") || "nenhum"}`)
      console.log(`  - ${result.removed.join(", ") || "nenhum"}`)
      console.log(`  = ${result.kept.length} mantidos`)
      if (args.dryRun) console.log("\n(dry-run) rode sem --dry-run para aplicar; depois `opencode reload` ou nova sessão.")
      else {
        console.log(`\naplicado; backup do estado anterior em ${result.backup}`)
        if (ttl !== undefined) console.log(`ttl: volta ao estado anterior em ${args.ttl}; cancele com \`profile revert\``)
        console.log("rode `opencode reload` (ou abra nova sessão no app) para o harness recarregar.")
      }
      return 0
    }
    if (command === "list") {
      const rows = listProfiles()
      if (rows.length === 0) console.log("nenhum perfil salvo")
      for (const row of rows) {
        console.log(`${row.profile}: ${row.harnesses.map((item) => `${item.harness}(${item.servers})`).join(" ")}`)
      }
      for (const harness of HARNESSES) {
        const ttl = readTtl(harness)
        if (ttl !== null) console.log(`ttl ${harness}: até ${new Date(ttl.expiresAt).toLocaleTimeString()}`)
      }
      return 0
    }
    if (command === "revert") {
      const result = revertProfile(harness, { config: args.config, dryRun: args.dryRun })
      console.log(`revert ${harness}${args.dryRun ? " (dry-run)" : ""} · ${result.file}`)
      console.log(`  + ${result.added.join(", ") || "nenhum"}`)
      console.log(`  - ${result.removed.join(", ") || "nenhum"}`)
      if (!args.dryRun) console.log("\nrode `opencode reload` (ou abra nova sessão) para o harness recarregar.")
      return 0
    }
    if (command === "current") {
      const matches = currentProfiles(harness, args.config)
      console.log(matches.length === 0 ? `nenhum perfil salvo bate com ${harness}` : `${harness}: ${matches.join(", ")}`)
      return 0
    }
  } catch (error) {
    console.error(`mcp-audit: ${error instanceof Error ? error.message : String(error)}`)
    return 2
  }
  console.error("uso: profile save|use|revert|list|current")
  return 2
}
