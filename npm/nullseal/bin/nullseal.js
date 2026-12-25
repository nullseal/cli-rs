#!/usr/bin/env node

const { spawn } = require("child_process");
const os = require("os");
const path = require("path");

const PLATFORMS = {
  "linux-x64": "@nullseal/linux-x64",
  "linux-arm64": "@nullseal/linux-arm64",
  "darwin-arm64": "@nullseal/darwin-arm64",
  "darwin-x64": "@nullseal/darwin-x64",
  "win32-x64": "@nullseal/win32-x64",
};

function getBinaryPath() {
  const platform = process.platform;
  const arch = process.arch;
  const key = `${platform}-${arch}`;
  const pkg = PLATFORMS[key];

  if (!pkg) {
    console.error(
      `nullseal: unsupported platform ${platform}-${arch}\n` +
        `Supported: ${Object.keys(PLATFORMS).join(", ")}`
    );
    process.exit(1);
  }

  try {
    const binName = process.platform === "win32" ? "nullseal.exe" : "nullseal";
    return path.join(require.resolve(`${pkg}/package.json`), "..", "bin", binName);
  } catch {
    console.error(
      `nullseal: could not find package "${pkg}".\n` +
        `This usually means the optional dependency was not installed.\n` +
        `Try: npm install ${pkg}`
    );
    process.exit(1);
  }
}

// The signals that ask a program to end. A signal sent to this process alone (`kill`, a supervisor, a
// parent program) does not reach the program, so it is passed on. SIGUSR1 is here for one more reason: Node
// would open its debugger port on it. On Windows there is nothing to pass: the console tells both processes,
// and Node's kill() there ends a program outright.
const PASSED_ON =
  process.platform === "win32" ? [] : ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT", "SIGUSR1", "SIGUSR2"];

function couldNotStart(err) {
  console.error(`nullseal: could not start the program: ${err.message}`);
  process.exit(1);
}

function run(bin, args) {
  let child;
  // Listen before the start, so that no signal can end this process and leave the program behind.
  // A signal to the whole group (Ctrl-C) reaches the program twice, once from the terminal and once from here.
  // That is harmless while the program has no signal handler of its own; look again if it ever gets one.
  for (const name of PASSED_ON) process.on(name, () => child.kill(name));

  try {
    child = spawn(bin, args, { stdio: "inherit" });
  } catch (err) {
    couldNotStart(err);
  }
  child.on("error", couldNotStart);
  child.on("exit", (code, signal) => {
    if (signal === null) process.exit(code);
    // End the way the program ended, so that a calling shell or supervisor sees the same signal.
    for (const name of PASSED_ON) process.removeAllListeners(name);
    process.kill(process.pid, signal);
    // Still here: the signal does not end this process (process 1 of a container).
    process.exit(128 + os.constants.signals[signal]);
  });
}

run(getBinaryPath(), process.argv.slice(2));
