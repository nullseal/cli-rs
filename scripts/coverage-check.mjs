#!/usr/bin/env node
// Per-file coverage ratchet for the Rust CLI workspace. No dependencies — plain Node.
//   node scripts/coverage-check.mjs [--update [--prune]] [--report <json>] [--baseline <json>] [--root <dir>]
// Thin CLI over scripts/coverage-lib.mjs. It has no entry guard: it always runs, so no way of
// invoking it (symlink, wrapper, relative path) can end in a silent exit 0.
// Exit codes: 0 checked and clean; 1 ratchet violated or baseline stale; 2 bad input.
// Rules, update/prune semantics, logic diagram: docs/testing/coverage/cli.md, docs/architecture/logic/coverage-check.md
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { run, listSources } from './coverage-lib.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
process.exitCode = run(
  process.argv.slice(2),
  {
    readFile: (f) => fs.readFileSync(f, 'utf8'),
    writeFile: (f, s) => fs.writeFileSync(f, s),
    stdout: (s) => process.stdout.write(s),
    stderr: (s) => process.stderr.write(s),
    listSources,
    mtimeMs: (f) => fs.statSync(f).mtimeMs,
  },
  root,
);
