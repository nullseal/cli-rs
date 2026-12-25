// Tests for the npm launcher, npm/nullseal/bin/nullseal.js.
//   node --test scripts/launcher.test.mjs
// They live here, not in npm/nullseal/, so they are never published. The launcher is copied into a made-up
// install (node_modules/nullseal beside node_modules/@nullseal/<platform>) whose program is a stand-in
// script: it finds the stand-in the way it finds the real program, so it needs no switch for tests.
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';

const LAUNCHER = fileURLToPath(new URL('../npm/nullseal/bin/nullseal.js', import.meta.url));
const unix = { skip: process.platform === 'win32' ? 'a stand-in script needs a #! line' : false, timeout: 10_000 };

// The stand-in's first argument says what it does. One that waits prints its process id once it is ready.
// Its first two lines are for sh, which starts it again under this Node; to Node they are a #! line and a comment.
// A #! line cannot name this Node itself: it ends at the first blank of a path, and at 255 characters on Linux.
const STAND_IN = `#!/bin/sh
':' //; exec '${process.execPath.replaceAll("'", "'\\''")}' "$0" "$@"
const [what, ...rest] = process.argv.slice(2);
if (what === 'exit') process.exitCode = Number(rest[0]);
if (what === 'args') console.log(JSON.stringify(rest));
if (what === 'copy') process.stdin.pipe(process.stdout);
if (what === 'complain') console.error(rest[0]);
if (what === 'finish') { process.on(rest[0], () => process.exit(7)); console.log(process.pid); setTimeout(() => {}, 60_000); }
`;
// Like the real program, it leaves every signal its default action (Node would open its debugger on SIGUSR1).
const WAITS = '#!/bin/sh\necho $$\nexec sleep 60\n';

function install(t, { program = STAND_IN, mode = 0o755, platform = `${process.platform}-${process.arch}`, binName = 'nullseal' } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'launcher-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const launcher = path.join(root, 'node_modules/nullseal/bin/nullseal.js');
  fs.mkdirSync(path.dirname(launcher), { recursive: true });
  fs.copyFileSync(LAUNCHER, launcher);
  if (platform !== null) {
    const pkg = path.join(root, `node_modules/@nullseal/${platform}`);
    fs.mkdirSync(path.join(pkg, 'bin'), { recursive: true });
    fs.writeFileSync(path.join(pkg, 'package.json'), '{}');
    if (program !== null) fs.writeFileSync(path.join(pkg, 'bin', binName), program, { mode });
  }
  return launcher;
}

/** A file that Node runs before the launcher (`--require`), to put it in a situation a test cannot make otherwise. */
function preload(launcher, code) {
  const file = path.join(path.dirname(launcher), 'preload.cjs');
  fs.writeFileSync(file, code);
  return ['--require', file];
}

const pretend = (platform, arch) =>
  `Object.defineProperty(process, 'platform', { value: '${platform}' });\n` +
  `Object.defineProperty(process, 'arch', { value: '${arch}' });\n`;

function start(t, launcher, args, nodeArgs = []) {
  // A group of its own: a signal to the group is what a terminal sends for Ctrl-C.
  // Settings of the caller's shell that make Node itself write to standard error are left out.
  const env = { ...process.env, NODE_OPTIONS: '', NODE_DEBUG: '', NODE_EXTRA_CA_CERTS: '' };
  const child = spawn(process.execPath, [...nodeArgs, launcher, ...args], { detached: true, env });
  t.after(() => { try { process.kill(-child.pid, 'SIGKILL'); } catch { /* all ended */ } });
  const run = { child, out: '', err: '', ended: once(child, 'close') };
  child.stdout.on('data', (d) => { run.out += d; });
  child.stderr.on('data', (d) => { run.err += d; });
  return run;
}

async function startWaiting(t, program = WAITS, args = []) {
  const run = start(t, install(t, { program }), args);
  while (!run.out.includes('\n')) await once(run.child.stdout, 'data');
  run.program = Number(run.out);
  return run;
}

const isRunning = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };

/** How the launcher ended; fails if it has not ended within five seconds. */
async function endOf(run) {
  let timer;
  const late = new Promise((_, no) => { timer = setTimeout(() => no(new Error('the launcher or the program is still running')), 5000); });
  try { const [code, signal] = await Promise.race([run.ended, late]); return { code, signal }; } finally { clearTimeout(timer); }
}

// At the same time: a launcher that fails these waits out its five seconds in most of them.
describe('the npm launcher', { concurrency: 8 }, () => {
  for (const name of ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGQUIT', 'SIGUSR1', 'SIGUSR2']) {
    test(`${name} to the launcher alone ends the program too, and the launcher ends by ${name}`, unix, async (t) => {
      const run = await startWaiting(t);
      process.kill(run.child.pid, name);
      assert.deepEqual(await endOf(run), { code: null, signal: name });
      assert.equal(isRunning(run.program), false);
    });

    test(`a program ended by ${name} is reported as ended by ${name}`, unix, async (t) => {
      const run = await startWaiting(t);
      process.kill(run.program, name);
      assert.deepEqual(await endOf(run), { code: null, signal: name });
    });

    test(`${name} to the launcher: a program that finishes by itself decides the exit code`, unix, async (t) => {
      const run = await startWaiting(t, STAND_IN, ['finish', name]);
      process.kill(run.child.pid, name);
      assert.deepEqual(await endOf(run), { code: 7, signal: null });
    });
  }

  test('a program that is killed outright is reported as killed', unix, async (t) => {
    const run = await startWaiting(t);
    process.kill(run.program, 'SIGKILL');
    assert.deepEqual(await endOf(run), { code: null, signal: 'SIGKILL' });
  });

  test('a signal that does not end Node gives 128 + its number', unix, async (t) => {
    // Node ignores SIGPIPE, as process 1 of a container ignores SIGTERM.
    const run = start(t, install(t, { program: '#!/bin/sh\nkill -PIPE $$\n' }), []);
    assert.deepEqual(await endOf(run), { code: 141, signal: null });
  });

  test('SIGINT to the whole group (Ctrl-C) ends both by SIGINT', unix, async (t) => {
    const run = await startWaiting(t);
    process.kill(-run.child.pid, 'SIGINT');
    assert.deepEqual(await endOf(run), { code: null, signal: 'SIGINT' });
  });

  for (const code of [0, 1, 2]) {
    test(`exit code ${code} is passed back`, unix, async (t) => {
      assert.deepEqual(await endOf(start(t, install(t), ['exit', String(code)])), { code, signal: null });
    });
  }

  test('the arguments reach the program unchanged', unix, async (t) => {
    const args = ['', 'two words', '--pipe', '"q"', 'é', '*'];
    const run = start(t, install(t), ['args', ...args]);
    await endOf(run);
    assert.deepEqual(JSON.parse(run.out), args);
  });

  test('standard input and output pass through whole', unix, async (t) => {
    const run = start(t, install(t), ['copy']);
    const text = 'x'.repeat(1_000_000);
    run.child.stdin.end(text);
    assert.deepEqual(await endOf(run), { code: 0, signal: null });
    assert.equal(run.out === text, true);
  });

  test('what the program writes to standard error comes out', unix, async (t) => {
    const run = start(t, install(t), ['complain', 'made-up error']);
    assert.deepEqual(await endOf(run), { code: 0, signal: null });
    assert.equal(run.err, 'made-up error\n');
  });

  test('the program stays in the process group of the launcher, where the terminal finds it', unix, async (t) => {
    const run = await startWaiting(t);
    t.after(() => { try { process.kill(run.program, 'SIGKILL'); } catch { /* ended */ } });
    process.kill(-run.child.pid, 'SIGKILL');
    assert.deepEqual(await endOf(run), { code: null, signal: 'SIGKILL' });
  });

  for (const [what, options] of [['is missing', { program: null }], ['may not be run', { mode: 0o644 }]]) {
    test(`a program that ${what} gives one sentence and exit 1`, unix, async (t) => {
      const run = start(t, install(t, options), ['exit', '0']);
      assert.deepEqual(await endOf(run), { code: 1, signal: null });
      assert.match(run.err, /^nullseal: could not start the program: .+\n$/);
    });
  }

  // The signal arrives the moment the program has been started, before the launcher runs another line.
  test('a signal that arrives right at the start ends the program too', unix, async (t) => {
    const launcher = install(t, { program: WAITS });
    const run = start(t, launcher, [], preload(launcher, `
      const childProcess = require('child_process');
      const { spawn } = childProcess;
      childProcess.spawn = (...args) => {
        const child = spawn(...args);
        require('fs').writeSync(2, String(child.pid));
        process.kill(process.pid, 'SIGTERM');
        return child;
      };
    `));
    assert.deepEqual(await endOf(run), { code: null, signal: 'SIGTERM' });
    assert.equal(isRunning(Number(run.err)), false);
  });

  // Node reports a few start errors with the `error` event and throws the others.
  test('an error thrown by spawn itself gives one sentence and exit 1', unix, async (t) => {
    const launcher = install(t);
    const run = start(t, launcher, ['exit', '0'], preload(launcher,
      "require('child_process').spawn = () => { throw new Error('made-up start error'); };\n"));
    assert.deepEqual(await endOf(run), { code: 1, signal: null });
    assert.equal(run.err, 'nullseal: could not start the program: made-up start error\n');
  });

  test('a platform that is not supported is named, with the supported ones', unix, async (t) => {
    const launcher = install(t);
    const run = start(t, launcher, [], preload(launcher, pretend('freebsd', 'x64')));
    assert.deepEqual(await endOf(run), { code: 1, signal: null });
    assert.equal(run.err,
      'nullseal: unsupported platform freebsd-x64\n' +
      'Supported: linux-x64, linux-arm64, darwin-arm64, darwin-x64, win32-x64\n');
  });

  test('a missing platform package is named, with the command that installs it', unix, async (t) => {
    const run = start(t, install(t, { platform: null }), []);
    assert.deepEqual(await endOf(run), { code: 1, signal: null });
    const pkg = `@nullseal/${process.platform}-${process.arch}`;
    assert.equal(run.err,
      `nullseal: could not find package "${pkg}".\n` +
      'This usually means the optional dependency was not installed.\n' +
      `Try: npm install ${pkg}\n`);
  });

  // These two pin what the launcher decides when it takes itself to be on Windows, not what Windows does.
  const windows = (t, program) => {
    const launcher = install(t, { program, platform: 'win32-x64', binName: 'nullseal.exe' });
    return [launcher, preload(launcher, pretend('win32', 'x64'))];
  };

  test('on win32 the program is nullseal.exe and its exit code is passed back', unix, async (t) => {
    const [launcher, nodeArgs] = windows(t, STAND_IN);
    assert.deepEqual(await endOf(start(t, launcher, ['exit', '3'], nodeArgs)), { code: 3, signal: null });
  });

  test('on win32 no signal is passed on', unix, async (t) => {
    const [launcher, nodeArgs] = windows(t, WAITS);
    const run = start(t, launcher, [], nodeArgs);
    while (!run.out.includes('\n')) await once(run.child.stdout, 'data');
    // 'exit', not 'close': the program is left running and still holds the pipes.
    const ended = once(run.child, 'exit');
    process.kill(run.child.pid, 'SIGTERM');
    assert.deepEqual(await ended, [null, 'SIGTERM']);
    assert.equal(isRunning(Number(run.out)), true);
  });
});
