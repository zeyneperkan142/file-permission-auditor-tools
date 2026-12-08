#!/usr/bin/env bash
# file_permission_auditor_tools.sh
#
# Scans a directory tree and reports files with world-writable or setuid bits set.
#
# Design decision: we use `find` with explicit `-perm` predicates rather than
# walking the tree in bash. Bash cannot stat a file without forking a helper,
# and `find` is the standard tool that already knows how to traverse trees and
# test permission bits portably. The trade-off is that we depend on GNU-ish
# `find` semantics for the `-perm -MODE` form, which is the only portable way
# to ask "does this file have all of these bits set".
#
# This file is meant to be sourced. It defines functions and does not run
# anything on load.

# Guard against double-sourcing. Sourcing twice would redefine functions,
# which is harmless, but the guard documents intent and avoids surprise if a
# future version adds top-level state.
if [[ -n "${__FPA_TOOLS_SOURCED:-}" ]]; then
  return 0
fi
__FPA_TOOLS_SOURCED=1

# fpa_usage
# Print a short usage line to stderr.
fpa_usage() {
  printf 'usage: %s <directory>\n' "${0##*/}" >&2
}

# fpa_find_suspicious <directory>
#
# Print one line per file under <directory> that has the world-writable bit
# or the setuid bit set. Lines are prefixed with the reason so callers can
# tell the two cases apart without re-statting.
#
# Output format:
#   world-writable <path>
#   setuid         <path>
#   both           <path>
#
# We deliberately do NOT follow symlinks. A symlink's own mode bits are
# meaningless on Linux (they are always 0777), so following them would report
# every symlink as world-writable. `find` does not follow symlinks by default,
# which is exactly what we want.
#
# Returns 0 on success, 2 if the directory does not exist or is not a
# directory, 1 for any other find failure.
fpa_find_suspicious() {
  local dir="${1:-}"

  if [[ -z "$dir" ]]; then
    fpa_usage
    return 2
  fi

  if [[ ! -d "$dir" ]]; then
    printf 'error: not a directory: %s\n' "$dir" >&2
    return 2
  fi

  # -perm -0002 matches files where the world-writable bit is set.
  # -perm -4000 matches files where the setuid bit is set.
  # We ask find for both and then classify in awk so that a file matching
  # both predicates is reported once, as "both".
  #
  # `find` exits non-zero if it cannot read a subdirectory. We treat that as
  # a real failure (return 1) rather than silently dropping entries, because
  # an auditor that silently skips unreadable subtrees is worse than useless.
  local output
  if ! output="$(find "$dir" -type f \( -perm -0002 -o -perm -4000 \) -print 2>/dev/null)"; then
    printf 'error: find failed while scanning %s\n' "$dir" >&2
    return 1
  fi

  if [[ -z "$output" ]]; then
    return 0
  fi

  # Re-stat each candidate to decide which bits are set. We already know at
  # least one is set, but we need the exact set to label the line correctly.
  # Using `find` again with each predicate keeps us in one tool instead of
  # shelling out to `stat` per file.
  local path
  while IFS= read -r path; do
    [[ -z "$path" ]] && continue
    local ww=0 su=0
    if [[ -n "$(find "$path" -maxdepth 0 -perm -0002 -print 2>/dev/null)" ]]; then
      ww=1
    fi
    if [[ -n "$(find "$path" -maxdepth 0 -perm -4000 -print 2>/dev/null)" ]]; then
      su=1
    fi
    if [[ $ww -eq 1 && $su -eq 1 ]]; then
      printf 'both           %s\n' "$path"
    elif [[ $ww -eq 1 ]]; then
      printf 'world-writable %s\n' "$path"
    else
      printf 'setuid         %s\n' "$path"
    fi
  done <<<"$output"
}

# fpa_count <directory>
#
# Print the number of suspicious files under <directory>. This is a thin
# wrapper so callers do not have to pipe through `wc -l` and strip
# whitespace themselves.
fpa_count() {
  local dir="${1:-}"
  local lines
  if ! lines="$(fpa_find_suspicious "$dir")"; then
    return $?
  fi
  if [[ -z "$lines" ]]; then
    printf '0\n'
    return 0
  fi
  printf '%s\n' "$lines" | wc -l | tr -d ' '
}

# fpa_main <directory>
#
# Entry point for running the tool as a script. Prints a report and exits
# non-zero (1) if any suspicious file was found, so it can be used in CI.
fpa_main() {
  local dir="${1:-}"
  if [[ -z "$dir" ]]; then
    fpa_usage
    return 2
  fi

  local report
  if ! report="$(fpa_find_suspicious "$dir")"; then
    return $?
  fi

  if [[ -z "$report" ]]; then
    printf 'no suspicious files found in %s\n' "$dir"
    return 0
  fi

  printf '%s\n' "$report"
  return 1
}

# Only run fpa_main when this file is executed directly, not when sourced.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  fpa_main "$@"
fi
