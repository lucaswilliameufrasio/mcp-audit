import assert from "node:assert/strict"
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { test } from "node:test"

import { currentProfiles, parseDuration, revertProfile, saveProfile, useProfile } from "../src/switch.ts"

function configNamed(dir: string, name: string, servers: Record<string, unknown>): string {
  const path = join(dir, name)
  writeFileSync(path, JSON.stringify({ model: "x", mcp: servers }))
  return path
}

function config(dir: string, servers: Record<string, unknown>): string {
  const path = join(dir, "config.json")
  writeFileSync(path, JSON.stringify({ model: "x", mcp: servers }))
  return path
}

test("profile: save, troca lossless e current", () => {
  const dir = mkdtempSync(join(tmpdir(), "mcp-profile-"))
  const previous = process.env.MCP_PROFILE_STATE
  process.env.MCP_PROFILE_STATE = join(dir, "state")
  try {
    const dev = config(dir, { browser: { command: ["browser"] }, git: { command: ["git"] } })
    saveProfile("dev", "opencode", dev)

    const ops = config(dir, { jira: { command: ["jira"] }, git: { command: ["git"] } })
    saveProfile("ops", "opencode", ops)

    const dry = useProfile("dev", "opencode", { config: ops, dryRun: true })
    assert.deepEqual(dry.added, ["browser"])
    assert.deepEqual(dry.removed, ["jira"])

    useProfile("dev", "opencode", { config: ops })
    const after = JSON.parse(readFileSync(ops, "utf8")) as { model: string; mcp: Record<string, unknown> }
    assert.equal(after.model, "x")
    assert.ok("browser" in after.mcp)
    assert.ok(!("jira" in after.mcp))
    assert.deepEqual(currentProfiles("opencode", ops), ["dev"])
    assert.ok(existsSync(join(dir, "state", ".previous")))
  } finally {
    if (previous === undefined) delete process.env.MCP_PROFILE_STATE
    else process.env.MCP_PROFILE_STATE = previous
    rmSync(dir, { recursive: true, force: true })
  }
})

test("profile: parseDuration e revert", () => {
  assert.equal(parseDuration("30m"), 1_800_000)
  assert.equal(parseDuration("2h"), 7_200_000)
  assert.throws(() => parseDuration("30x"))

  const dir = mkdtempSync(join(tmpdir(), "mcp-revert-"))
  const previous = process.env.MCP_PROFILE_STATE
  process.env.MCP_PROFILE_STATE = join(dir, "state")
  try {
    const dev = configNamed(dir, "dev.json", { browser: { command: ["browser"] }, git: { command: ["git"] } })
    saveProfile("dev", "opencode", dev)
    const ops = configNamed(dir, "ops.json", { jira: { command: ["jira"] }, git: { command: ["git"] } })
    saveProfile("ops", "opencode", ops)
    useProfile("ops", "opencode", { config: dev })

    const result = revertProfile("opencode", { config: dev })
    assert.deepEqual(result.added, ["browser"])
    assert.deepEqual(result.removed, ["jira"])
    const after = JSON.parse(readFileSync(dev, "utf8")) as { mcp: Record<string, unknown> }
    assert.ok("browser" in after.mcp)
    assert.ok(!("jira" in after.mcp))
  } finally {
    if (previous === undefined) delete process.env.MCP_PROFILE_STATE
    else process.env.MCP_PROFILE_STATE = previous
    rmSync(dir, { recursive: true, force: true })
  }
})
