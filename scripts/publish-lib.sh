#!/usr/bin/env bash
# Publish steps for publish.sh, as functions so scripts/publish-lib.test.sh can
# run them against a stub `npm`. Source this file; it runs nothing by itself.
#
# The script holds no npm token: npm uses the owner's own login (`npm login`).
#
# Release order (task 298, note 290):
#   0. publish_check_login     `npm whoami` succeeds, before anything is bumped or built
#   1. publish_check_contents  every package has the file it must ship (no registry call)
#   2. publish_release         five programs, launcher under `next`, wait until the
#                              five programs can be downloaded, then move `latest`

PUBLISH_PROGRAMS=(linux-x64 linux-arm64 darwin-arm64 darwin-x64 win32-x64)
PUBLISH_POLL_INTERVAL=10   # seconds between download checks
PUBLISH_GATE_TIMEOUT=600   # seconds to wait for all five programs, at most
PUBLISH_ROUND_MAX=150      # a round of five downloads, each cut at 30 s, takes at most this long

# The file a package must ship, relative to its folder.
_publish_required_file() {
  case "$1" in
    nullseal)  echo "bin/nullseal.js" ;;
    win32-x64) echo "bin/nullseal.exe" ;;
    *)         echo "bin/nullseal" ;;
  esac
}

# publish_check_login ROOT
# Stops (returns 1) when an older run left its npm config file in ROOT (never read) or npm has no login,
# so nothing is bumped, built or published. npm runs in ROOT/npm/nullseal, the folder
# the publishes use, so it reads the same npm config as they do.
publish_check_login() {
  local root="$1"
  if [ -e "$root/.npmrc" ]; then
    echo '❌ cli-rs/.npmrc is still there: an older publish.sh left it, and it may hold an old npm token. Delete it without opening it (rm -f cli-rs/.npmrc), then run again.' >&2
    return 1
  fi
  if ! (cd "$root/npm/nullseal" && npm whoami >/dev/null); then
    echo '❌ Not logged in to npm. Run "npm login" first.' >&2
    return 1
  fi
  return 0
}

# publish_check_contents ROOT
# `npm pack --dry-run --json` (local, offline) on the six package folders under
# ROOT/npm. Returns 1 and names the package and the file on the first miss.
publish_check_contents() {
  local root="$1" pkg required listing
  for pkg in "${PUBLISH_PROGRAMS[@]}" nullseal; do
    required="$(_publish_required_file "$pkg")"
    if ! listing="$(cd "$root/npm/$pkg" && npm pack --dry-run --json 2>/dev/null)"; then
      echo "❌ npm pack --dry-run failed for npm/$pkg; nothing was published" >&2
      return 1
    fi
    if ! grep -Fq "\"path\": \"$required\"" <<<"$listing"; then
      echo "❌ npm/$pkg would ship without $required; nothing was published" >&2
      return 1
    fi
  done
  return 0
}

# publish_wait_for_programs ROOT VERSION
# Polls until each program's tarball can be downloaded (fetch + integrity check),
# not merely listed. A program that passed is not asked again.
publish_wait_for_programs() {
  local root="$1" version="$2" pkg tmp start pending=("${PUBLISH_PROGRAMS[@]}") still
  tmp="$(mktemp -d)"
  start=$SECONDS
  while :; do
    still=()
    for pkg in "${pending[@]}"; do
      if (cd "$root/npm/nullseal" && npm pack "@nullseal/$pkg@$version" --pack-destination "$tmp" \
           --cache "$tmp/cache" --prefer-online \
           --fetch-timeout 30000 --fetch-retries 0 >/dev/null 2>&1); then
        echo "  ✅ @nullseal/$pkg@$version can be downloaded"
      else
        still+=("$pkg")
      fi
    done
    pending=("${still[@]+"${still[@]}"}")
    if [ "${#pending[@]}" -eq 0 ]; then
      rm -rf "$tmp"
      return 0
    fi
    # no new round unless a whole one still fits in the time left
    if (( SECONDS - start + PUBLISH_ROUND_MAX >= PUBLISH_GATE_TIMEOUT )); then
      rm -rf "$tmp"
      PUBLISH_NOT_READY=("${pending[@]}")
      return 1
    fi
    sleep "$PUBLISH_POLL_INTERVAL"
  done
}

# publish_release ROOT VERSION
publish_release() {
  local root="$1" version="$2" pkg
  PUBLISH_NOT_READY=()

  for pkg in "${PUBLISH_PROGRAMS[@]}"; do
    echo "  Publishing @nullseal/$pkg..."
    (cd "$root/npm/$pkg" && npm publish --access public) || return 1
  done

  echo "  Publishing nullseal@$version under the next tag (latest stays where it is)..."
  (cd "$root/npm/nullseal" && npm publish --access public --tag next) || return 1

  echo "  Waiting until the five programs can be downloaded (at most ${PUBLISH_GATE_TIMEOUT}s)..."
  if ! publish_wait_for_programs "$root" "$version"; then
    {
      echo "❌ Timed out: not downloadable yet: ${PUBLISH_NOT_READY[*]}"
      echo "   latest was NOT moved; it stays on the previous version."
      echo "   nullseal@$version is published under the next tag."
      echo "   When the programs can be downloaded, finish with:"
      echo "     npm dist-tag add \"nullseal@$version\" latest"
    } >&2
    return 1
  fi

  echo "  Moving latest to nullseal@$version..."
  if ! (cd "$root/npm/nullseal" && npm dist-tag add "nullseal@$version" latest); then
    {
      echo "❌ npm dist-tag add failed."
      echo "   latest was NOT moved; it stays on the previous version."
      echo "   nullseal@$version is published under the next tag."
      echo "   To finish, run:"
      echo "     npm dist-tag add \"nullseal@$version\" latest"
    } >&2
    return 1
  fi
  return 0
}
