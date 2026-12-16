#!/usr/bin/env bash
# Tests for scripts/publish-lib.sh and the way publish.sh uses it.
# Run: bash scripts/publish-lib.test.sh      (exit 0 only if every case passes)
#
# `npm` is a stub script put first on PATH: it logs every call and answers from
# a scenario. The real `npm publish`, `npm dist-tag` and `npm version` are never
# called; the only real npm call is `npm pack --dry-run --json` on a local folder
# (the stub passes exactly that through). No real sleep: the cases replace
# `sleep` with a function that moves bash's SECONDS clock forward.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
LIB="$HERE/publish-lib.sh"
CASE_LIMIT=30   # seconds per case; a dropped timeout shows as a failure, not a hang
PROGRAMS=(linux-x64 linux-arm64 darwin-arm64 darwin-x64 win32-x64)
VERSION="9.9.9"
CANARY="test-token-300-canary"

REAL_NPM="$(command -v npm || true)"

# ── fixtures ────────────────────────────────────────────────────────────────

# make_stub DIR: write DIR/npm. Scenario variables (read by the stub):
#   STUB_LOG    log file, one line per call: "<folder>|<arguments>"; successful
#               downloads also log "PACK-OK|<program>"
#   STUB_STATE  folder for per-program call counters
#   STUB_FAIL_<program>=N   the first N downloads of <program> fail (404); "inf" = always
#   STUB_VIEW_OK=1          `npm view` succeeds
#   STUB_DISTTAG_FAIL=1     `npm dist-tag add` fails
#   STUB_PUBLISH_FAIL=<folder>  `npm publish` in that folder fails
#   STUB_WHOAMI_FAIL=1      `npm whoami` fails (not logged in)
make_stub() {
  cat > "$1/npm" <<STUB
#!/usr/bin/env bash
if [ "\${1:-}" = pack ] && [[ " \$* " == *" --dry-run "* ]]; then
  exec "$REAL_NPM" "\$@"
fi
printf '%s|%s\n' "\$(basename "\$PWD")" "\$*" >> "\$STUB_LOG"
case "\${1:-}" in
  pack)
    spec="\${2:-}"; prog="\${spec#@nullseal/}"; prog="\${prog%@*}"
    var="STUB_FAIL_\${prog//-/_}"; limit="\${!var:-0}"
    n=\$(( \$(cat "\$STUB_STATE/\$prog" 2>/dev/null || echo 0) + 1 )); echo "\$n" > "\$STUB_STATE/\$prog"
    if [ "\$limit" = inf ] || [ "\$n" -le "\$limit" ]; then
      echo "npm error code E404" >&2; exit 1
    fi
    echo "PACK-OK|\$prog" >> "\$STUB_LOG"; exit 0 ;;
  view) [ "\${STUB_VIEW_OK:-}" = 1 ] && exit 0; exit 1 ;;
  publish) [ "\$(basename "\$PWD")" = "\${STUB_PUBLISH_FAIL:-}" ] && { echo 'npm error code E403' >&2; exit 1; }; exit 0 ;;
  whoami) [ "\${STUB_WHOAMI_FAIL:-}" = 1 ] && { echo 'npm error code E401' >&2; exit 1; }; echo stub-user; exit 0 ;;
  version) exit 0 ;;
  dist-tag) [ "\${STUB_DISTTAG_FAIL:-}" = 1 ] && { echo 'npm error code E403' >&2; exit 1; }; exit 0 ;;
  *) echo "stub npm: unexpected call: \$*" >&2; exit 99 ;;
esac
STUB
  chmod +x "$1/npm"
}

# new_env: a scratch folder with the stub first on PATH and a fixture copy of
# the six package folders (manifests copied, empty stand-in binaries).
new_env() {
  T="$(mktemp -d)"
  trap 'rm -rf "$T"' EXIT
  mkdir -p "$T/bin" "$T/state" "$T/fixture/npm"
  make_stub "$T/bin"
  export STUB_LOG="$T/log" STUB_STATE="$T/state"
  : > "$STUB_LOG"
  export PATH="$T/bin:$PATH"
  local p
  for p in "${PROGRAMS[@]}" nullseal; do
    mkdir -p "$T/fixture/npm/$p/bin"
    cp "$ROOT/npm/$p/package.json" "$T/fixture/npm/$p/package.json"
  done
  for p in linux-x64 linux-arm64 darwin-arm64 darwin-x64; do : > "$T/fixture/npm/$p/bin/nullseal"; done
  : > "$T/fixture/npm/win32-x64/bin/nullseal.exe"
  : > "$T/fixture/npm/nullseal/bin/nullseal.js"
  FIX="$T/fixture"
  # shellcheck source=publish-lib.sh
  source "$LIB"
  sleep() { SECONDS=$(( SECONDS + $1 )); }   # fake clock, no real wait
}

# run the publish.sh sequence: content check, then the release
flow() { publish_check_contents "$FIX" && publish_release "$FIX" "$VERSION"; }

log_line() { grep -n -m1 -F -- "$1" "$STUB_LOG" | cut -d: -f1; }   # first line number, empty if none
fail() { echo "    $*" >&2; return 1; }

# ── cases ───────────────────────────────────────────────────────────────────

case_order() {
  new_env
  export STUB_FAIL_darwin_arm64=3
  flow >"$T/out" 2>"$T/err" || fail "flow exited non-zero: $(cat "$T/err")" || return 1
  grep -q '^nullseal|publish .*--tag next' "$STUB_LOG" || fail "launcher publish lacks --tag next" || return 1
  [ "$(grep -c '^nullseal|publish' "$STUB_LOG")" = 1 ] || fail "launcher published more than once" || return 1
  local tag p ok writes last first_pack_ok
  tag="$(log_line "|dist-tag add nullseal@$VERSION latest")"
  [ -n "$tag" ] || fail "no dist-tag add nullseal@$VERSION latest" || return 1
  for p in "${PROGRAMS[@]}"; do
    ok="$(log_line "PACK-OK|$p")"
    [ -n "$ok" ] && [ "$ok" -lt "$tag" ] || fail "dist-tag moved before $p could be downloaded" || return 1
    [ "$(grep -c "^$p|publish" "$STUB_LOG")" = 1 ] || fail "$p not published exactly once" || return 1
  done
  [ "$(grep -c '|pack @nullseal/darwin-arm64' "$STUB_LOG")" = 4 ] \
    || fail "darwin-arm64 should be asked 4 times (3 misses, 1 hit)" || return 1
  if grep '|pack @nullseal/' "$STUB_LOG" | grep -v -- '--fetch-timeout 30000 --fetch-retries 0' | grep -q .; then fail "a gate pack call lacks --fetch-timeout 30000 --fetch-retries 0"; return 1; fi
  [ "$(grep -c '|pack @nullseal/linux-x64' "$STUB_LOG")" = 1 ] || fail "a program that passed was asked again" || return 1
  writes="$(grep -n '|publish \||dist-tag ' "$STUB_LOG" | tail -1 | cut -d: -f1)"
  [ "$writes" = "$tag" ] || fail "dist-tag add is not the last registry write" || return 1
}

case_timeout() {   # every one of the five, in turn, never downloadable
  local missing
  for missing in "${PROGRAMS[@]}"; do
    (
      new_env
      var="STUB_FAIL_${missing//-/_}"; export "$var=inf"
      if flow >"$T/out" 2>"$T/err"; then fail "flow exited 0 although $missing never downloads"; exit 1; fi
      grep -q '|dist-tag' "$STUB_LOG" && { fail "dist-tag ran although $missing never downloads"; exit 1; }
      if grep '^nullseal|publish' "$STUB_LOG" | grep -qv -- '--tag next'; then fail "launcher published without --tag next"; exit 1; fi
      # Rounds: one starts at elapsed 0, 10, 20 ... (fake sleep adds 10 s); none starts once
      # elapsed + 150 >= 600, i.e. elapsed >= 450, so the last round starts at 450: 46 rounds.
      [ "$(grep -c "|pack @nullseal/$missing@" "$STUB_LOG")" = 46 ] || { fail "$missing polled $(grep -c "|pack @nullseal/$missing@" "$STUB_LOG") times, expected 46"; exit 1; }
      grep -q "$missing" "$T/err" || { fail "message does not name $missing"; exit 1; }
      grep -q 'latest' "$T/err" && grep -q 'dist-tag add' "$T/err" || { fail "message lacks the latest/dist-tag instructions"; exit 1; }
      grep -Fqx "     npm dist-tag add \"nullseal@$VERSION\" latest" "$T/err" || { fail "finishing command is not exactly: npm dist-tag add \"nullseal@$VERSION\" latest"; exit 1; }
    ) || return 1
  done
}

case_view_is_not_enough() {
  new_env
  export STUB_VIEW_OK=1 STUB_FAIL_darwin_x64=inf
  if flow >/dev/null 2>&1; then fail "flow exited 0 although pack fails"; return 1; fi
  if grep -q '|dist-tag' "$STUB_LOG"; then fail "latest moved although the tarball cannot be downloaded"; return 1; fi
}

case_content_check() {
  local p
  # all present: the publishes go ahead
  (
    new_env
    flow >/dev/null 2>"$T/err" || { fail "complete fixture refused: $(cat "$T/err")"; exit 1; }
    grep -q '|publish ' "$STUB_LOG" || { fail "no publish on a complete fixture"; exit 1; }
  ) || return 1
  # launcher without bin/nullseal.js, and each program without its binary
  for p in nullseal "${PROGRAMS[@]}"; do
    (
      new_env
      rm -f "$FIX/npm/$p"/bin/nullseal "$FIX/npm/$p"/bin/nullseal.js "$FIX/npm/$p"/bin/nullseal.exe
      if flow >"$T/out" 2>"$T/err"; then fail "flow accepted npm/$p with no binary"; exit 1; fi
      grep -q '|publish \||dist-tag ' "$STUB_LOG" && { fail "npm publish or dist-tag called although npm/$p is empty"; exit 1; }
      grep -q "npm/$p" "$T/err" || { fail "message does not name npm/$p"; exit 1; }
      grep -Eq 'bin/nullseal(\.js|\.exe)?( |;)' "$T/err" || { fail "message does not name the missing file"; exit 1; }
    ) || return 1
  done
}

case_real_launcher_contents() {
  [ -n "$REAL_NPM" ] || fail "npm not found" || return 1
  local listing
  listing="$(cd "$ROOT/npm/nullseal" && "$REAL_NPM" pack --dry-run --json 2>/dev/null)" || fail "npm pack --dry-run failed" || return 1
  grep -Eq '"path": *"bin/nullseal\.js"' <<<"$listing" || fail "bin/nullseal.js is not in the launcher's file list" || return 1
}

case_publish_sh_uses_library() {
  local f="$ROOT/publish.sh" a b d
  bash -n "$f" || fail "bash -n publish.sh failed" || return 1
  bash -n "$LIB" || fail "bash -n publish-lib.sh failed" || return 1
  grep -Eq '^[[:space:]]*(source|\.)[[:space:]].*scripts/publish-lib\.sh' "$f" || fail "publish.sh does not source scripts/publish-lib.sh" || return 1
  if grep -Ev '^[[:space:]]*#' "$f" | grep -Eq 'npm publish|npm dist-tag'; then fail "publish.sh has its own npm publish / dist-tag"; return 1; fi
  a="$(grep -n 'All platforms built' "$f" | head -1 | cut -d: -f1)"
  b="$(grep -n '^[^#]*publish_check_contents' "$f" | head -1 | cut -d: -f1)"
  d="$(grep -n '^[^#]*publish_release' "$f" | head -1 | cut -d: -f1)"
  [ -n "$a" ] && [ -n "$b" ] && [ -n "$d" ] || fail "cannot find the build/check/release lines (a=$a b=$b d=$d)" || return 1
  [ "$a" -lt "$b" ] && [ "$b" -lt "$d" ] \
    || fail "order must be builds($a) < content check($b) < release($d)" || return 1
  grep -Fq '|| PUBLISH_RC=$?' "$f" || fail "publish.sh ignores publish_release's status" || return 1
  grep -Fq 'if [ "$PUBLISH_RC" -ne 0 ]; then' "$f" && grep -Fq 'exit "$PUBLISH_RC"' "$f" \
    || fail "publish.sh does not exit non-zero after a failed release" || return 1
}

case_no_user_config() {   # task 300: the script uses the owner's own npm login, nothing else
  new_env
  flow >/dev/null 2>&1 || fail "flow failed" || return 1
  [ "$(grep -c '|publish \||dist-tag ' "$STUB_LOG")" = 7 ] || fail "expected 7 registry writes" || return 1
  if grep -q -- '--userconfig' "$STUB_LOG"; then fail "an npm call carries --userconfig"; return 1; fi
  if [ -n "$(find "$T" -name '.npmrc' 2>/dev/null)" ]; then fail "a .npmrc file was created"; return 1; fi
  if grep -rlF '_authToken' "$FIX" >/dev/null 2>&1; then fail "a file under the repository copy holds _authToken"; return 1; fi
}

case_token_ignored() {
  new_env
  export NPM_TOKEN="$CANARY"
  flow >"$T/out" 2>"$T/err" || fail "flow failed" || return 1
  if grep -qF -- "$CANARY" "$STUB_LOG" "$T/out" "$T/err"; then fail "the canary reached an npm argument, stdout or stderr"; return 1; fi
  if grep -rlF -- "$CANARY" "$FIX" >/dev/null 2>&1; then fail "the canary was written under the repository copy"; return 1; fi
}

case_login_check() {
  (
    new_env
    export STUB_WHOAMI_FAIL=1
    if publish_check_login "$FIX" >"$T/out" 2>"$T/err"; then fail "login check passed although whoami fails"; exit 1; fi
    grep -Fqx '❌ Not logged in to npm. Run "npm login" first.' "$T/err" "$T/out" || { fail "message missing or different"; exit 1; }
    if grep -Eq '\|(version|pack|publish|dist-tag) ' "$STUB_LOG"; then fail "version, pack, publish or dist-tag was called"; exit 1; fi
  ) || return 1
  (
    new_env
    publish_check_login "$FIX" >/dev/null 2>&1 || { fail "login check failed although whoami succeeds"; exit 1; }
    flow >/dev/null 2>&1 || { fail "run did not go on after a good login"; exit 1; }
  ) || return 1
}

case_source_order() {
  local f="$ROOT/publish.sh" s w v b
  s="$(grep -n '^[^#]*scripts/publish-lib\.sh' "$f" | head -1 | cut -d: -f1)"
  w="$(grep -n '^[^#]*publish_check_login' "$f" | head -1 | cut -d: -f1)"
  v="$(grep -n '^[^#]*npm version' "$f" | head -1 | cut -d: -f1)"
  b="$(grep -n '^[^#]*\(docker buildx build\|cargo build\)' "$f" | head -1 | cut -d: -f1)"
  [ -n "$s" ] && [ -n "$w" ] && [ -n "$v" ] && [ -n "$b" ] || fail "cannot find source/login/version/build lines (s=$s w=$w v=$v b=$b)" || return 1
  [ "$s" -lt "$w" ] && [ "$w" -lt "$v" ] && [ "$v" -lt "$b" ] || fail "order must be source($s) < login check($w) < npm version($v) < first build($b)" || return 1
  [ "$(grep -c '^[^#]*publish_check_login' "$f")" = 1 ] || fail "login check must appear once" || return 1
  grep -Fxq 'publish_check_login "$SCRIPT_DIR" || exit 1' "$f" || fail "login check failure is not an exit" || return 1
  if grep -n -e '--userconfig' -e '_authToken' -e '\.npmrc' "$f"; then fail "forbidden token/userconfig text in publish.sh"; return 1; fi
  if grep -n -e '--userconfig' -e '_authToken' "$LIB"; then fail "forbidden token/userconfig text in the library"; return 1; fi
  # the library names .npmrc only to refuse a leftover one: the test and its message
  [ "$(grep -c '\.npmrc' "$LIB")" = 2 ] || fail ".npmrc must appear in the library only in the leftover check and its message" || return 1
  grep '\.npmrc' "$LIB" | grep -Fq -e '-e "$root/.npmrc"' || fail "the leftover test is not on ROOT/.npmrc" || return 1
  [ "$(grep -c 'NPM_TOKEN' "$f")" = 1 ] || fail "NPM_TOKEN must appear exactly once in publish.sh" || return 1
  grep 'NPM_TOKEN' "$f" | grep -Fq "grep -v '^NPM_TOKEN='" || fail "NPM_TOKEN is not only the line that drops it" || return 1
  if grep -q 'NPM_TOKEN' "$LIB"; then fail "NPM_TOKEN in the library"; return 1; fi
}

case_leftover_npmrc() {
  new_env
  printf '//registry/:_authToken=%s\n' "$CANARY" > "$FIX/.npmrc"
  if publish_check_login "$FIX" >"$T/out" 2>"$T/err"; then fail "login check passed with a leftover .npmrc"; return 1; fi
  grep -Fqx '❌ cli-rs/.npmrc is still there: an older publish.sh left it, and it may hold an old npm token. Delete it without opening it (rm -f cli-rs/.npmrc), then run again.' "$T/err" || fail "message missing or different" || return 1
  if grep -qF -- "$CANARY" "$T/out" "$T/err" "$STUB_LOG"; then fail "the canary was read or printed"; return 1; fi
  if grep -q '|whoami' "$STUB_LOG"; then fail "npm whoami ran although a .npmrc was left"; return 1; fi
}

case_npm_runs_in_package_folder() {   # every npm call reads the config of a package folder, never the root's
  new_env
  flow >/dev/null 2>&1 || fail "flow failed" || return 1
  publish_check_login "$FIX" >/dev/null 2>&1 || fail "login check failed" || return 1
  local bad
  bad="$(grep -v '^PACK-OK|' "$STUB_LOG" | cut -d'|' -f1 | sort -u | grep -Evx 'linux-x64|linux-arm64|darwin-arm64|darwin-x64|win32-x64|nullseal')"
  [ -z "$bad" ] || fail "npm ran in a folder that is not a package folder: $bad" || return 1
  grep -q '^nullseal|whoami' "$STUB_LOG" || fail "whoami did not run in npm/nullseal" || return 1
  grep -q '^nullseal|pack @nullseal/' "$STUB_LOG" || fail "the gate pack did not run in npm/nullseal" || return 1
  grep -q '^nullseal|dist-tag add' "$STUB_LOG" || fail "dist-tag add did not run in npm/nullseal" || return 1
}

case_timeout_message() {
  new_env
  export STUB_FAIL_linux_x64=inf
  flow >"$T/out" 2>"$T/err" && fail "flow exited 0" && return 1
  grep -Fqx "     npm dist-tag add \"nullseal@$VERSION\" latest" "$T/err" || fail "timeout message lacks the plain finishing command" || return 1
  if grep -q -- '--userconfig' "$T/err" "$T/out"; then fail "timeout message names --userconfig"; return 1; fi
}

case_gitignore() {
  local g ok=0 p
  g="$(mktemp -d)"
  cp "$ROOT/.gitignore" "$g/.gitignore"
  git -C "$g" init -q || { rm -rf "$g"; fail "git init failed"; return 1; }
  if git -C "$g" check-ignore --no-index -q npm/nullseal/bin/nullseal.js; then fail "npm/nullseal/bin/nullseal.js is ignored"; ok=1; fi
  for p in linux-x64 linux-arm64 darwin-arm64 darwin-x64; do
    git -C "$g" check-ignore --no-index -q "npm/$p/bin/nullseal" || { fail "npm/$p/bin/nullseal is not ignored"; ok=1; }
  done
  git -C "$g" check-ignore --no-index -q npm/win32-x64/bin/nullseal.exe || { fail "npm/win32-x64/bin/nullseal.exe is not ignored"; ok=1; }
  git -C "$g" check-ignore --no-index -q .npmrc || { fail ".npmrc at the root is not ignored"; ok=1; }
  rm -rf "$g"
  return "$ok"
}

case_publish_failure_stops() {
  local bad
  for bad in linux-arm64 nullseal; do
    (
      new_env
      export STUB_PUBLISH_FAIL="$bad"
      if flow >/dev/null 2>&1; then fail "flow exited 0 although publishing $bad failed"; exit 1; fi
      grep -q '|dist-tag' "$STUB_LOG" && { fail "latest moved although publishing $bad failed"; exit 1; }
      if [ "$bad" = linux-arm64 ] && grep -q '^nullseal|publish' "$STUB_LOG"; then fail "launcher published after a program publish failed"; exit 1; fi
    ) || return 1
  done
}

case_disttag_failure() {
  new_env
  export STUB_DISTTAG_FAIL=1
  if flow >"$T/out" 2>"$T/err"; then fail "flow exited 0 although dist-tag add failed"; return 1; fi
  grep -q 'latest was NOT moved' "$T/err" || fail "message does not say latest was not moved" || return 1
  grep -q 'under the next tag' "$T/err" || fail "message does not say the launcher is under next" || return 1
  grep -Fqx "     npm dist-tag add \"nullseal@$VERSION\" latest" "$T/err" || fail "message lacks the plain finishing command" || return 1
}

# ── runner ──────────────────────────────────────────────────────────────────

CASES=(order timeout view_is_not_enough content_check real_launcher_contents publish_sh_uses_library publish_failure_stops disttag_failure no_user_config token_ignored login_check source_order timeout_message gitignore leftover_npmrc npm_runs_in_package_folder)

if [ "${1:-}" = "--case" ]; then
  "case_$2"
  exit $?
fi

failed=0
for c in "${CASES[@]}"; do
  if out="$(timeout "$CASE_LIMIT" bash "$0" --case "$c" 2>&1)"; then
    echo "PASS $c"
  else
    rc=$?
    [ "$rc" = 124 ] && out="$out"$'\n'"    (exceeded ${CASE_LIMIT}s: hang)"
    echo "FAIL $c"; [ -n "$out" ] && echo "$out"
    failed=$((failed + 1))
  fi
done
echo "$((${#CASES[@]} - failed)) passed, $failed failed"
[ "$failed" = 0 ]
