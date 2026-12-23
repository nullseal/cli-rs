#!/usr/bin/env bash
# Publish steps for publish.sh, as functions so scripts/publish-lib.test.sh can
# run them against a stub `npm`. Source this file; it runs nothing by itself.
#
# The script holds no npm token: npm uses the owner's own login (`npm login`).
#
# Release order (task 298, note 290):
#   0. publish_check_login     `npm whoami` succeeds, before anything is bumped or built
#   1. publish_check_contents  every package has the file it must ship (no registry call)
#   2. publish_release         five programs, wait until they can be downloaded,
#                              then the launcher, which also makes it `latest`
#
# The launcher goes last so that `latest` never names a launcher whose programs
# cannot be installed. Nothing moves `latest` on its own (task 317): npm cannot
# do that with a browser-confirmed login.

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

# _publish_stopped VERSION WHEN FOLDER...
# What a stopped release leaves, and the commands that finish it, from the
# project root. Each command is its own subshell, so it works in a new terminal.
# Pasted as one block, a failed line does not stop the next one, so the
# launcher's line checks for itself that all five programs can be downloaded.
_publish_stopped() {
  local version="$1" when="$2" pkg check=""
  shift 2
  for pkg in "${PUBLISH_PROGRAMS[@]}"; do check="$check @nullseal/$pkg@$version"; done
  echo "   nullseal@$version was NOT published; installs still get the previous version."
  echo "   $when, from the project root:"
  for pkg in "$@"; do
    if [ "$pkg" = nullseal ]; then
      echo "     (cd cli-rs/npm/nullseal && npm pack --dry-run --prefer-online$check && npm publish --access public)"
    else
      echo "     (cd cli-rs/npm/$pkg && npm publish --access public)"
    fi
  done
  echo "   The last command publishes the launcher only if all five programs can be downloaded; if it stops with a 404 or \"No matching version found\", wait a minute and repeat it."
  echo "   If npm says \"cannot publish over the previously published versions\", above or later, that package is already up: go on with the next command, if there is one."
}

# publish_release ROOT VERSION
publish_release() {
  local root="$1" version="$2" pkg i
  PUBLISH_NOT_READY=()

  for i in "${!PUBLISH_PROGRAMS[@]}"; do
    pkg="${PUBLISH_PROGRAMS[$i]}"
    echo "  Publishing @nullseal/$pkg..."
    if ! (cd "$root/npm/$pkg" && npm publish --access public); then
      {
        echo "❌ npm publish of @nullseal/$pkg failed."
        if [ "$i" -eq 0 ]; then
          echo "   It was the first one. If, a minute from now, \"npm view @nullseal/$pkg@$version version\" says E404, nothing is up: undo the version bump"
          echo "   (git -C cli-rs checkout -- npm Cargo.toml Cargo.lock) and run the release again. If it is up, do not undo."
        else
          echo "   A version number whose programs are partly up cannot be published a second time: do not undo the version bump."
        fi
        _publish_stopped "$version" "To finish this version, run these one after the other" \
          "${PUBLISH_PROGRAMS[@]:$i}" nullseal
      } >&2
      return 1
    fi
  done

  echo "  Waiting until the five programs can be downloaded (at most ${PUBLISH_GATE_TIMEOUT}s)..."
  if ! publish_wait_for_programs "$root" "$version"; then
    {
      echo "❌ Timed out: not downloadable yet: ${PUBLISH_NOT_READY[*]}"
      _publish_stopped "$version" "When the programs can be downloaded, finish with" nullseal
    } >&2
    return 1
  fi

  echo "  Publishing nullseal@$version (this makes it latest)..."
  if ! (cd "$root/npm/nullseal" && npm publish --access public); then
    {
      echo "❌ npm publish of the launcher failed."
      echo "   If npm says \"cannot publish over the previously published versions\", above or after the command below, nullseal@$version is up and is latest: nothing is left to publish."
      echo "   Otherwise installs still get the previous version. To finish, from the project root:"
      echo "     (cd cli-rs/npm/nullseal && npm publish --access public)"
    } >&2
    return 1
  fi
  return 0
}
