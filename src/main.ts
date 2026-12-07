#!/usr/bin/env node
import { runApp } from "tui"

import { createAuditApp, reportScreen } from "./app.ts"
import { runCli, scan } from "./core.ts"
import { policyCli } from "./policy.ts"
import { sessionCli } from "./session.ts"
import { profileCli } from "./switch.ts"
import { destinationsCli } from "./destinations.ts"

const argv = process.argv.slice(2)
const wantsTui = process.stdout.isTTY && (argv.length === 0 || argv[0] === "tui")

if (wantsTui) {
  runApp(createAuditApp({ load: () => reportScreen(scan()) }))
} else if (argv[0] === "profiles" || argv[0] === "instructions") {
  process.exitCode = sessionCli(argv)
} else if (argv[0] === "profile") {
  process.exitCode = profileCli(argv.slice(1))
} else if (argv[0] === "destinations") {
  process.exitCode = destinationsCli(argv.slice(1))
} else if (argv[0] === "check" || argv[0] === "render" || argv[0] === "apply" || (argv[0] === "panel" && argv.includes("--policy"))) {
  process.exitCode = policyCli(argv)
} else {
  process.exitCode = runCli(argv)
}
