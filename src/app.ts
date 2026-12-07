#!/usr/bin/env node
/**
 * A tela: achados agrupados por severidade, no mesmo `tui` que o dashboard usa.
 * Roda no terminal normal ou num popup do app; `q` sai, `r` recalcula.
 */
import {
  type AppOptions,
  type Frame,
  type Key,
  matchesShortcut,
  type StyleInput,
  Table,
  type TableColumn,
  type TableRow,
  text,
} from "tui"

import type { Report, Severity } from "./core.ts"

const SEV_GLYPH: Record<Severity, string> = { high: "!!", medium: "! ", low: "· ", info: "  " }
const SEV_STYLE = (severity: Severity, frame: Frame): StyleInput =>
  severity === "high" ? frame.theme.destructive
    : severity === "medium" ? frame.theme.heading
      : frame.theme.muted

export interface AuditScreen {
  title: string
  subtitle: string
  columns: TableColumn[]
  rows: TableRow[]
  detail: Map<string, string[]>
}

export interface AuditAppOptions {
  load: () => AuditScreen | Promise<AuditScreen>
  refreshMs?: number
  onQuit?: () => void
}

function clip(value: string, size: number): string {
  if (value.length <= size) return value
  return `${value.slice(0, Math.max(0, size - 1))}…`
}

export function reportScreen(report: Report): AuditScreen {
  const columns: TableColumn[] = [
    { label: "sev", width: 4 },
    { label: "código", width: 15 },
    { label: "harness", width: 10 },
    { label: "servidor", width: 20 },
    { label: "detalhe" },
  ]
  const detail = new Map<string, string[]>()
  const rows: TableRow[] = report.findings.map((item, index) => {
    const value = String(index)
    detail.set(value, [
      `${item.code} · ${item.severity}`,
      `harness: ${item.harness}`,
      `servidor: ${item.server}`,
      "",
      item.detail,
      "",
      "regra:",
      ...ruleHelp(item.code).map((line) => `  ${line}`),
    ])
    return {
      value,
      cells: [SEV_GLYPH[item.severity], item.code, item.harness, clip(item.server, 19), item.detail],
    }
  })
  const s = report.summary
  return {
    title: `mcp-audit · ${report.host} · ${report.os}`,
    subtitle: `${s.harnesses} harnesses · ${s.servers} servers · ${s.high} high · ${s.medium} medium · ${s.low} low`,
    columns,
    rows,
    detail,
  }
}

function ruleHelp(code: string): string[] {
  switch (code) {
    case "unpinned":
      return ["pacote sem versão fixa; fixe para impedir troca silenciosa de código"]
    case "literal-secret":
      return ["token no config; mova para keyring/{env:}/{file:} e rotacione se vazou"]
    case "risky-combo":
      return ["browser + credencial privilegiada no mesmo harness; separe por propósito"]
    case "http-remote":
      return ["sem TLS no app; em tailnet o WireGuard cifra, mas não autentica"]
    case "shared-secret":
      return ["mesma credencial em mais de um servidor; separe ou rotacione"]
    case "drift":
      return ["servidor global ausente em parte dos harnesses; confirme se é intencional"]
    default:
      return ["config ilegível ou inválido; o scan não consegue auditar o source"]
  }
}

export function createAuditApp(options: AuditAppOptions): AppOptions {
  const refreshMs = options.refreshMs ?? 15_000
  const onQuit = options.onQuit ?? (() => process.exit(0))
  let screen: AuditScreen | null = null
  let error = ""
  let loading = false
  let loadedAt = 0
  let mode: "list" | "detail" = "list"
  let cursor = "0"
  let navigate: ((key: Key) => boolean) | null = null

  function apply(next: AuditScreen, frame: Frame): void {
    screen = next
    error = ""
    loading = false
    loadedAt = Date.now()
    if (!next.rows.some((row) => row.value === cursor)) cursor = next.rows[0]?.value ?? "0"
    frame.redraw()
  }

  function fail(reason: unknown, frame: Frame): void {
    error = reason instanceof Error ? reason.message : String(reason)
    loading = false
    loadedAt = Date.now()
    frame.redraw()
  }

  function load(frame: Frame): void {
    if (loading) return
    if (screen !== null && Date.now() - loadedAt < refreshMs && error === "") return
    loading = true
    try {
      const result = options.load()
      if (result instanceof Promise) result.then((next) => apply(next, frame), (reason) => fail(reason, frame))
      else apply(result, frame)
    } catch (reason) {
      fail(reason, frame)
    }
  }

  function drawHeader(frame: Frame): void {
    if (screen === null) {
      text(frame, 1, 0, "mcp-audit", frame.theme.heading, frame.rect)
      text(frame, 11, 0, loading ? "lendo configs…" : error === "" ? "" : error, frame.theme.muted, frame.rect)
      return
    }
    let x = text(frame, 1, 0, screen.title, frame.theme.heading, frame.rect)
    const right = frame.rect.columns - 2 - screen.subtitle.length
    if (right > x + 2) text(frame, right, 0, screen.subtitle, frame.theme.muted, frame.rect)
    else text(frame, x + 2, 0, screen.subtitle, frame.theme.muted, frame.rect)
    x = 1
    if (loading) text(frame, x, 1, "recalculando…", frame.theme.muted, frame.rect)
    if (error !== "") text(frame, x, 1, error, frame.theme.destructive, frame.rect)
  }

  function drawDetail(frame: Frame, at: number): void {
    const lines = screen?.detail.get(cursor) ?? []
    let y = 3
    for (const line of lines) {
      if (y >= frame.rect.rows - 1) break
      const style = y === 3 ? SEV_STYLE("high", frame) : frame.theme.muted
      text(frame, 2, y, line, y === 3 ? style : undefined, frame.rect)
      y++
    }
    text(frame, 1, at, "esc volta · r recalcula · q sai", frame.theme.muted, frame.rect)
  }

  function drawList(frame: Frame, at: number): void {
    if (frame.rect.rows < 6) {
      text(frame, 2, 2, "terminal pequeno demais", frame.theme.muted, frame.rect)
      return
    }
    const rows = screen?.rows ?? []
    if (rows.length === 0) {
      text(frame, 2, 3, screen === null ? "carregando…" : "nenhum achado.", frame.theme.muted, frame.rect)
      text(frame, 1, at, "r recalcula · q sai", frame.theme.muted, frame.rect)
      return
    }
    const rect = { x: 1, y: 3, columns: frame.rect.columns - 2, rows: frame.rect.rows - 5 }
    Table.Root(
      frame,
      {
        id: "achados",
        label: "Achados",
        columns: screen?.columns ?? [],
        rows,
        value: "",
        highlighted: cursor,
        loop: false,
        onHighlight: (value) => {
          cursor = value
        },
        onValueChange: () => {
          mode = "detail"
          frame.redraw()
        },
      },
      (root) => {
        navigate = root.api.navigate
        Table.Content(root, rect)
      },
    )
    text(frame, 1, at, "↑↓ navega · enter detalhe · r recalcula · q sai", frame.theme.muted, frame.rect)
  }

  return {
    view: (frame) => {
      load(frame)
      drawHeader(frame)
      if (mode === "detail") drawDetail(frame, frame.rect.rows - 1)
      else drawList(frame, frame.rect.rows - 1)
    },
    keys: (key, frame) => {
      if (matchesShortcut(key, "q") || matchesShortcut(key, "ctrl+c")) {
        onQuit()
        return true
      }
      if (matchesShortcut(key, "r")) {
        loadedAt = 0
        error = ""
        load(frame)
        return true
      }
      if (mode === "detail") {
        if (matchesShortcut(key, "escape") || matchesShortcut(key, "enter")) {
          mode = "list"
          frame.redraw()
          return true
        }
        return false
      }
      if (matchesShortcut(key, "enter")) {
        mode = "detail"
        frame.redraw()
        return true
      }
      if (matchesShortcut(key, "up") || matchesShortcut(key, "down") || matchesShortcut(key, "home") || matchesShortcut(key, "end")) {
        return navigate?.(key) ?? false
      }
      return false
    },
  }
}
