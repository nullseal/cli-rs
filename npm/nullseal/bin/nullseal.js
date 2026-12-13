#!/usr/bin/env node

const { execFileSync } = require("child_process");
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

const bin = getBinaryPath();
const result = require("child_process").spawnSync(bin, process.argv.slice(2), {
  stdio: "inherit",
});

process.exit(result.status ?? 1);
