/** Resolve "onde criar o card" a partir da política, com disponibilidade real. */
import { execFileSync } from "node:child_process"

import { scan, type Report } from "./core.ts"
import { loadPolicy, type Policy } from "./policy.ts"

export interface DestinationStatus {
  name: string
  kind: string
  how: "mcp" | "cli" | "manual"
  available: boolean
  detail: string
}

function onPath(bin: string): boolean {
  if (bin === "") return false
  try {
    execFileSync("sh", ["-c", `command -v ${JSON.stringify(bin)}`], { stdio: "ignore" })
    return true
  } catch {
    return false
  }
}

export function describeDestinations(policy: Policy, report: Report): DestinationStatus[] {
  const loaded = new Map<string, string[]>()
  for (const server of report.servers) {
    if (!server.enabled) continue
    loaded.set(server.name, [...(loaded.get(server.name) ?? []), server.harness])
  }

  return policy.destinations.map((destination) => {
    if (destination.server !== undefined) {
      const harnesses = [...new Set(loaded.get(destination.server) ?? [])].sort()
      const available = harnesses.length > 0
      return {
        name: destination.name,
        kind: destination.kind,
        how: "mcp" as const,
        available,
        detail: available
          ? `MCP carregado em ${harnesses.join(", ")}${destination.profile === undefined ? "" : ` (perfil ${destination.profile})`}`
          : destination.note ?? "não carregado em nenhum harness",
      }
    }
    if (destination.command !== undefined) {
      const bin = destination.command.trim().split(/\s+/)[0] ?? ""
      const ok = onPath(bin)
      return {
        name: destination.name,
        kind: destination.kind,
        how: "cli" as const,
        available: ok,
        detail: `${destination.command}${ok ? "" : " (binário ausente)"}${destination.note === undefined ? "" : ` — ${destination.note}`}`,
      }
    }
    return {
      name: destination.name,
      kind: destination.kind,
      how: "manual" as const,
      available: false,
      detail: destination.note ?? "manual",
    }
  })
}

export function destinationsText(rows: DestinationStatus[]): string {
  const lines = ["destinos de card", ""]
  const kinds = [...new Set(rows.map((row) => row.kind))]
  for (const kind of kinds) {
    lines.push(kind)
    for (const row of rows.filter((item) => item.kind === kind)) {
      const status = row.available ? "ok" : "— "
      lines.push(`  ${row.name.padEnd(16)} ${status.padEnd(3)} ${row.detail}`)
    }
    lines.push("")
  }
  if (rows.length === 0) lines.push("nenhum destino declarado na política")
  return `${lines.join("\n").replace(/\n+$/, "")}\n`
}

export function destinationsCli(argv: string[]): number {
  let policyPath = "~/.config/mcp-audit/policy.toml"
  let json = false
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index] ?? ""
    if (arg === "--policy") policyPath = argv[++index] ?? policyPath
    else if (arg === "--json") json = true
  }

  try {
    const policy = loadPolicy(policyPath)
    const report = scan({ includeProject: false })
    const rows = describeDestinations(policy, report)
    if (json) process.stdout.write(`${JSON.stringify({ destinations: rows }, null, 2)}\n`)
    else process.stdout.write(destinationsText(rows))
    return rows.some((row) => row.kind === "ticket" && row.available) ? 0 : 1
  } catch (error) {
    console.error(`mcp-audit: ${String(error)}`)
    return 2
  }
}
