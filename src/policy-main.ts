#!/usr/bin/env node
/**
 * Entrypoint sem `tui`: `check`, `render` e `panel` para máquinas onde o
 * repositório não tem node_modules (o Mac da empresa). `scan`/`diff` rodam
 * direto em core.ts.
 */
import { policyCli } from "./policy.ts"
import { sessionCli } from "./session.ts"
import { profileCli } from "./switch.ts"
import { destinationsCli } from "./destinations.ts"

const argv = process.argv.slice(2)
process.exitCode = argv[0] === "profiles" || argv[0] === "instructions"
  ? sessionCli(argv)
  : argv[0] === "profile"
    ? profileCli(argv.slice(1))
    : argv[0] === "destinations"
      ? destinationsCli(argv.slice(1))
      : policyCli(argv)
