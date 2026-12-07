/**
 * Descoberta de perfis e instruções para o agente: o harness precisa saber que
 * existem outros perfis, o que tem neles, e como pedir — sem trocar sozinho.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join } from "node:path"

import { scan, type Report } from "./core.ts"
import { loadPolicy, type Policy } from "./policy.ts"

const START = "<!-- mcp-profiles:start -->"
const END = "<!-- mcp-profiles:end -->"

function loadedByHarness(report: Report): Map<string, number> {
  const counts = new Map<string, number>()
  for (const server of report.servers) {
    if (!server.enabled) continue
    counts.set(server.harness, (counts.get(server.harness) ?? 0) + 1)
  }
  return counts
}

export function profilesJson(policy: Policy, report: Report): Record<string, unknown> {
  const loaded = loadedByHarness(report)
  return {
    profiles: policy.profiles.map((profile) => ({
      name: profile.name,
      trust: profile.trust,
      harnesses: profile.harnesses,
      servers: profile.allow.filter((name) => !profile.deny.includes(name)),
      loaded: Object.fromEntries(profile.harnesses.map((harness) => [harness, loaded.get(harness) ?? 0])),
    })),
  }
}

export function profilesText(policy: Policy, report: Report): string {
  const loaded = loadedByHarness(report)
  const lines = ["perfis de MCP", ""]
  for (const profile of policy.profiles) {
    const servers = profile.allow.filter((name) => !profile.deny.includes(name))
    lines.push(`${profile.name} · ${profile.trust} · ${profile.harnesses.join(", ")}`)
    lines.push(`  servidores (${servers.length}): ${servers.join(", ")}`)
    const counts = profile.harnesses.map((harness) => `${harness} ${loaded.get(harness) ?? 0}`).join(" · ")
    lines.push(`  carregados agora: ${counts}`)
    lines.push("")
  }
  lines.push("Para usar outro perfil: `mcp-audit apply --profile <nome> --harness <harness>`")
  lines.push("  (troca a config) ou peça ao usuário para abrir a sessão ops.")
  return `${lines.join("\n")}\n`
}

export function instructionsBlock(policy: Policy): string {
  const lines = [
    START,
    "## Perfis de MCP",
    "",
    "Este parque tem perfis separados por risco. O perfil ativo é o que está no",
    "config do harness; não existe troca automática.",
    "",
  ]
  for (const profile of policy.profiles) {
    const servers = profile.allow.filter((name) => !profile.deny.includes(name))
    lines.push(`- **${profile.name}** (${profile.trust}; harnesses: ${profile.harnesses.join(", ")}): ${servers.join(", ")}`)
  }
  lines.push(
    "",
    "Quando faltar uma capacidade, identifique o perfil que a tem e **peça ao",
    "usuário**; não habilite por conta própria nem peça credencial:",
    "",
    "- credenciais (Jira, AWS, GitHub, Railway, SQL) → perfil `ops`:",
    "  - na sessão local: abra o harness `claude` no perfil `ops`;",
    "  - no app/remoto, sem acesso ao PC: peça confirmação explícita e rode",
    "    `mcp-audit profile use ops --harness opencode --ttl 30m` (dry-run antes);",
    "    depois `opencode reload` ou abra uma nova sessão no app;",
    "  - para voltar: `mcp-audit profile revert --harness opencode` ou `profile use dev`.",
    "- browser (firefox-devtools, playwright, chrome-devtools, safari-mcp) → perfil `dev` (opencode)",
    "",
    "Card/issue **não é sinônimo de Jira**. Antes de criar, confirme o **tipo de destino**:",
    "",
    "- **ticket** (Jira, GitHub, tracker…): criar no tracker, com o dono certo;",
    "- **fila de execução**: `task-queue import` — é prompt para rodar depois, **não** é ticket;",
    "- **nota/backlog**: arquivo no caminho indicado; não crie um arquivo novo sem pedir.",
    "",
    "Disponíveis hoje: Jira (`jira_*`, ops), GitHub (`gh issue create`), tracker",
    "(MCP em `/mcp`, ainda não carregado — peça URL/credencial),",
    "arquivo (peça o caminho), `task-queue` (fila). Notion/Linear/GitLab:",
    "não configurado. `mcp-audit destinations` lista isso com disponibilidade real.",
    "",
    "Se o tipo ou o destino for ambíguo, **pergunte**; nunca crie em outro lugar",
    "por conta própria. `task-queue` não substitui ticket, e ticket não",
    "substitui prompt.",
    "",
    "`mcp-audit profile list` mostra o que está salvo; `mcp-audit profiles` mostra",
    "o que cada perfil tem. `apply` continua disponível para config estática.",
    "Toda exceção é visível: `mcp-audit check` acusa config fora do perfil.",
    END,
  )
  return lines.join("\n")
}

export function instructionsFiles(): string[] {
  const home = homedir()
  return [
    join(home, ".config", "opencode", "AGENTS.md"),
    join(home, ".claude", "CLAUDE.md"),
  ]
}

export function installInstructions(policy: Policy): string[] {
  const block = instructionsBlock(policy)
  const written: string[] = []
  for (const path of instructionsFiles()) {
    mkdirSync(dirname(path), { recursive: true })
    const current = existsSync(path) ? readFileSync(path, "utf8") : ""
    const start = current.indexOf(START)
    const end = current.indexOf(END)
    const next = start !== -1 && end !== -1 && end > start
      ? `${current.slice(0, start)}${block}${current.slice(end + END.length)}`
      : `${current}${current === "" || current.endsWith("\n") ? "" : "\n"}\n${block}\n`
    writeFileSync(path, next)
    written.push(path)
  }
  return written
}

export function sessionCli(argv: string[]): number {
  const command = argv[0] ?? ""
  let policyPath = "~/.config/mcp-audit/policy.toml"
  let json = false
  let install = false
  for (let index = 1; index < argv.length; index++) {
    const arg = argv[index] ?? ""
    if (arg === "--policy") policyPath = argv[++index] ?? policyPath
    else if (arg === "--json") json = true
    else if (arg === "--install") install = true
  }

  let policy: Policy
  try {
    policy = loadPolicy(policyPath)
  } catch (error) {
    console.error(`mcp-audit: política ilegível: ${String(error)}`)
    return 2
  }

  if (command === "profiles") {
    const report = scan({ includeProject: false })
    if (json) process.stdout.write(`${JSON.stringify(profilesJson(policy, report), null, 2)}\n`)
    else process.stdout.write(profilesText(policy, report))
    return 0
  }

  if (command === "instructions") {
    if (install) {
      for (const path of installInstructions(policy)) console.log(path)
    } else {
      process.stdout.write(`${instructionsBlock(policy)}\n`)
    }
    return 0
  }

  console.error(`mcp-audit: comando desconhecido "${command}"`)
  return 2
}
