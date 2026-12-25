#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$SCRIPT_DIR"

# ── Args ─────────────────────────────────────────────────────────────────────
BUMP="${1:-patch}"
if [[ "$BUMP" != "patch" && "$BUMP" != "minor" && "$BUMP" != "major" ]]; then
  echo "Usage: ./publish.sh [patch|minor|major]"
  exit 1
fi

# ── Pre-flight checks ───────────────────────────────────────────────────────
# shellcheck source=scripts/publish-lib.sh
source "$SCRIPT_DIR/scripts/publish-lib.sh"

for cmd in node npm docker; do
  command -v "$cmd" >/dev/null || { echo "❌ $cmd not found"; exit 1; }
done

if ! docker info >/dev/null 2>&1; then
  echo "❌ Docker is not running"
  exit 1
fi

# The launcher passes signals and exit codes on (nothing is bumped or built yet).
node --test scripts/launcher.test.mjs >/dev/null \
  || { echo "❌ The launcher's tests fail: node --test scripts/launcher.test.mjs"; exit 1; }

# The owner publishes from their own machine, logged in with `npm login`.
publish_check_login "$SCRIPT_DIR" || exit 1

# ── Load release config ──────────────────────────────────────────────────────
ENV_RELEASE="$SCRIPT_DIR/.env.release.local"
[[ -f "$ENV_RELEASE" ]] || ENV_RELEASE="$SCRIPT_DIR/.env.release"
if [[ ! -f "$ENV_RELEASE" ]]; then
  echo "❌ No .env.release.local or .env.release found"
  exit 1
fi

# ── Production .env ──────────────────────────────────────────────────────────
# Copy release config as .env but drop any token line an old file may still hold
ENV_FILE="$SCRIPT_DIR/.env"
grep -v '^NPM_TOKEN=' "$ENV_RELEASE" > "$ENV_FILE"
echo "✅ Production .env written (from $(basename "$ENV_RELEASE"))"

# ── Bump version ─────────────────────────────────────────────────────────────
cd npm/nullseal
VERSION=$(npm version "$BUMP" --no-git-tag-version | tr -d 'v')
cd "$SCRIPT_DIR"

for pkg in linux-x64 linux-arm64 darwin-arm64 darwin-x64 win32-x64; do
  cd "npm/$pkg"
  npm version "$VERSION" --no-git-tag-version --allow-same-version
  cd "$SCRIPT_DIR"
done

# Update optionalDependencies versions
cd npm/nullseal
node -e "
  const pkg = require('./package.json');
  for (const dep of Object.keys(pkg.optionalDependencies)) {
    pkg.optionalDependencies[dep] = '$VERSION';
  }
  require('fs').writeFileSync('package.json', JSON.stringify(pkg, null, 2) + '\n');
"
cd "$SCRIPT_DIR"

# Sync Cargo.toml
sed -i '' "s/^version = \".*\"/version = \"$VERSION\"/" Cargo.toml

echo "✅ Version bumped to $VERSION"

# ── Build Linux (Docker) ─────────────────────────────────────────────────────
DIST_DIR="$SCRIPT_DIR/.dist"
rm -rf "$DIST_DIR"

for arch in amd64 arm64; do
  case "$arch" in
    amd64) PKG="linux-x64";   CROSS_IMAGE="messense/rust-musl-cross:x86_64-musl";  RUST_TARGET="x86_64-unknown-linux-musl" ;;
    arm64) PKG="linux-arm64"; CROSS_IMAGE="messense/rust-musl-cross:aarch64-musl"; RUST_TARGET="aarch64-unknown-linux-musl" ;;
  esac

  # Cross-compile from the native host arch (NO --platform / no emulation): the
  # target is chosen by RUST_TARGET, the builder runs on $BUILDPLATFORM. This
  # avoids the emulated apt/gpgv "invalid signature" failure. See Dockerfile.linux.
  echo "🔨 Building $RUST_TARGET via Docker (native cross-compile)..."
  mkdir -p "npm/$PKG/bin"
  docker buildx build \
    -f Dockerfile.linux \
    --build-arg "CROSS_IMAGE=$CROSS_IMAGE" \
    --build-arg "RUST_TARGET=$RUST_TARGET" \
    --output "type=local,dest=npm/$PKG/bin" \
    .
  chmod +x "npm/$PKG/bin/nullseal"
  echo "  ✅ $PKG"
done

# ── Build macOS arm64 (native) ────────────────────────────────────────────────
echo "🔨 Building macOS arm64 (native)..."
rustup target add aarch64-apple-darwin >/dev/null 2>&1 || true
cargo build --release --target aarch64-apple-darwin
mkdir -p npm/darwin-arm64/bin
cp target/aarch64-apple-darwin/release/nullseal npm/darwin-arm64/bin/nullseal
chmod +x npm/darwin-arm64/bin/nullseal
echo "  ✅ darwin-arm64"

# ── Build macOS x64 / Intel (cross-compile; Apple SDK is universal) ───────────
echo "🔨 Building macOS x64 (Intel)..."
rustup target add x86_64-apple-darwin >/dev/null 2>&1 || true
cargo build --release --target x86_64-apple-darwin
mkdir -p npm/darwin-x64/bin
cp target/x86_64-apple-darwin/release/nullseal npm/darwin-x64/bin/nullseal
chmod +x npm/darwin-x64/bin/nullseal
echo "  ✅ darwin-x64"

# ── Build Windows x64 (Docker cross-compile, mingw-w64; vendored OpenSSL) ─────
echo "🔨 Building Windows x64 (x86_64-pc-windows-gnu) via Docker (native cross-compile)..."
mkdir -p npm/win32-x64/bin
docker buildx build \
  -f Dockerfile.windows \
  --build-arg "RUST_TARGET=x86_64-pc-windows-gnu" \
  --output "type=local,dest=npm/win32-x64/bin" \
  .
echo "  ✅ win32-x64"

echo "✅ All platforms built"

# ── Publish to npm ───────────────────────────────────────────────────────────
echo ""
echo "🔎 Checking that every package ships its program..."
publish_check_contents "$SCRIPT_DIR"

echo ""
echo "📦 Publishing v$VERSION to npm..."
echo ""

# Five programs, a wait until they can be downloaded, then the launcher (which
# becomes `latest`). A failure still restores the dev settings below.
PUBLISH_RC=0
publish_release "$SCRIPT_DIR" "$VERSION" || PUBLISH_RC=$?

# ── Git commit & tag ─────────────────────────────────────────────────────────
# Restore local dev .env
cat > "$ENV_FILE" <<'EOF'
CLI_APPS_CORE_URL=http://127.0.0.1:3001
CLI_APPS_USER_URL=http://127.0.0.1:3000
EOF

cd "$SCRIPT_DIR/.."
# git add cli-rs/
# git commit -m "cli: v$VERSION"
# git tag "cli-v$VERSION"
# git push && git push --tags

if [ "$PUBLISH_RC" -ne 0 ]; then
  echo ""
  echo "❌ nullseal@$VERSION was NOT fully released (see above)"
  exit "$PUBLISH_RC"
fi

echo ""
echo "🚀 Published nullseal@$VERSION"
