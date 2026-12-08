#!/usr/bin/env bash
# Tests for file_permission_auditor_tools.sh
#
# Run with: bash test_file_permission_auditor_tools.sh
#
# The tests create a temporary tree with known permission bits and assert on
# the exact output of the functions. We never assert on wall-clock time and
# never sleep.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=file_permission_auditor_tools.sh
source "$SCRIPT_DIR/file_permission_auditor_tools.sh"

PASS=0
FAIL=0

assert_eq() {
  local expected="$1"
  local actual="$2"
  local label="${3:-assertion}"
  if [[ "$expected" == "$actual" ]]; then
    PASS=$((PASS + 1))
    printf 'ok %d - %s\n' "$PASS" "$label"
  else
    FAIL=$((FAIL + 1))
    printf 'not ok %d - %s\n' "$FAIL" "$label"
    printf '#   expected: %q\n' "$expected"
    printf '#   actual:   %q\n' "$actual"
  fi
}

# Build a fresh sandbox for each test. Using a function keeps the cleanup
# logic in one place and avoids leaking temp dirs if an assertion fails.
make_sandbox() {
  local d
  d="$(mktemp -d)"
  printf '%s\n' "$d"
}

cleanup() {
  if [[ -n "${SANDBOX:-}" && -d "$SANDBOX" ]]; then
    chmod -R u+rwX "$SANDBOX" 2>/dev/null || true
    rm -rf "$SANDBOX"
  fi
}
trap cleanup EXIT

# --- Test 1: empty directory reports nothing -------------------------------

SANDBOX="$(make_sandbox)"
result="$(fpa_find_suspicious "$SANDBOX")"
assert_eq "" "$result" "empty directory yields no output"
assert_eq "0" "$(fpa_count "$SANDBOX")" "empty directory counts zero"

# --- Test 2: a world-writable file is reported -----------------------------

touch "$SANDBOX/ww.txt"
chmod 666 "$SANDBOX/ww.txt"
result="$(fpa_find_suspicious "$SANDBOX")"
assert_eq "world-writable $SANDBOX/ww.txt" "$result" "world-writable file reported"

# --- Test 3: a setuid file is reported -------------------------------------

touch "$SANDBOX/su.txt"
chmod 4755 "$SANDBOX/su.txt"
result="$(fpa_find_suspicious "$SANDBOX")"
# Two suspicious files now: ww.txt and su.txt. Sort by path for stable order.
expected="$(printf 'setuid         %s\nworld-writable %s\n' "$SANDBOX/su.txt" "$SANDBOX/ww.txt")"
actual="$(printf '%s\n' "$result" | sort)"
assert_eq "$expected" "$actual" "setuid and world-writable both reported"

# --- Test 4: a file with both bits is labelled 'both' ----------------------

chmod 6777 "$SANDBOX/ww.txt"
result="$(fpa_find_suspicious "$SANDBOX" | grep ww.txt)"
assert_eq "both           $SANDBOX/ww.txt" "$result" "file with both bits labelled both"

# --- Test 5: an ordinary file is not reported ------------------------------

SANDBOX="$(make_sandbox)"
touch "$SANDBOX/plain.txt"
chmod 644 "$SANDBOX/plain.txt"
result="$(fpa_find_suspicious "$SANDBOX")"
assert_eq "" "$result" "ordinary file not reported"

# --- Test 6: nested directories are scanned ---------------------------------

SANDBOX="$(make_sandbox)"
mkdir -p "$SANDBOX/a/b/c"
touch "$SANDBOX/a/b/c/deep.txt"
chmod 666 "$SANDBOX/a/b/c/deep.txt"
result="$(fpa_find_suspicious "$SANDBOX")"
assert_eq "world-writable $SANDBOX/a/b/c/deep.txt" "$result" "nested file reported"

# --- Test 7: a directory with the world-writable bit is not reported -------
# The brief says "files", and `find -type f` enforces that. This test pins
# the behaviour so a future change to `-type d` would be caught.

SANDBOX="$(make_sandbox)"
mkdir "$SANDBOX/wwdir"
chmod 777 "$SANDBOX/wwdir"
result="$(fpa_find_suspicious "$SANDBOX")"
assert_eq "" "$result" "world-writable directory not reported"

# --- Test 8: missing directory returns 2 -----------------------------------

set +e
fpa_find_suspicious "$SANDBOX/does-not-exist" >/dev/null 2>&1
rc=$?
set -e
assert_eq "2" "$rc" "missing directory returns 2"

# --- Test 9: no argument returns 2 -----------------------------------------

set +e
fpa_find_suspicious >/dev/null 2>&1
rc=$?
set -e
assert_eq "2" "$rc" "no argument returns 2"

# --- Test 10: fpa_count matches the number of reported lines ---------------

SANDBOX="$(make_sandbox)"
touch "$SANDBOX/one.txt" "$SANDBOX/two.txt" "$SANDBOX/three.txt"
chmod 666 "$SANDBOX/one.txt"
chmod 4755 "$SANDBOX/two.txt"
chmod 644 "$SANDBOX/three.txt"
assert_eq "2" "$(fpa_count "$SANDBOX")" "count matches reported files"

# --- Test 11: fpa_main exits 1 when suspicious files exist -----------------

set +e
fpa_main "$SANDBOX" >/dev/null 2>&1
rc=$?
set -e
assert_eq "1" "$rc" "fpa_main exits 1 on findings"

# --- Test 12: fpa_main exits 0 when the tree is clean ----------------------

SANDBOX="$(make_sandbox)"
touch "$SANDBOX/clean.txt"
chmod 644 "$SANDBOX/clean.txt"
set +e
fpa_main "$SANDBOX" >/dev/null 2>&1
rc=$?
set -e
assert_eq "0" "$rc" "fpa_main exits 0 on clean tree"

# --- Test 13: symlinks are not followed ------------------------------------
# A symlink's own mode bits are always 0777, so following it would report
# every symlink. We pin the non-following behaviour here.

SANDBOX="$(make_sandbox)"
touch "$SANDBOX/target.txt"
chmod 644 "$SANDBOX/target.txt"
ln -s "$SANDBOX/target.txt" "$SANDBOX/link.txt"
result="$(fpa_find_suspicious "$SANDBOX")"
assert_eq "" "$result" "symlink to ordinary file not reported"

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
if [[ $FAIL -gt 0 ]]; then
  exit 1
fi
