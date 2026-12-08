# file-permission-auditor-tools

Scans a directory tree and reports files with world-writable or setuid bits set.

```bash
source file_permission_auditor_tools.sh

# List suspicious files, one per line, prefixed by reason.
fpa_find_suspicious /var/www
# world-writable /var/www/uploads
# setuid         /var/www/bin/helper

# Count them without parsing the report yourself.
fpa_count /var/www
# 2

# Run as a CI gate: exits 1 if anything was found, 0 if the tree is clean.
fpa_main /var/www
```

## Why this exists

Permission audits are usually done by piping `find` output through `grep` and
hoping the quoting survives. That breaks on paths with spaces and makes it hard
to tell a setuid binary from a world-writable upload directory in the output.
This library wraps the two `find` predicates in functions that emit a stable,
parseable line format (`reason<space>path`) and return meaningful exit codes,
so a shell script can call them directly instead of re-implementing the
matching logic.

The trade-off is that we shell out to `find` once per candidate file to label
it. A single `find` invocation with `-printf` could do it in one pass, but
`-printf` is a GNU extension and the point of this library is to stay on
portable `find` semantics. For the tree sizes this is meant for (a web root,
a home directory) the extra forks are not the bottleneck.

## API

- `fpa_find_suspicious <dir>` — prints one line per suspicious file:
  `world-writable <path>`, `setuid         <path>`, or `both           <path>`.
  Returns 2 if the argument is missing or not a directory, 1 if `find` fails
  (for example an unreadable subdirectory), 0 otherwise.
- `fpa_count <dir>` — prints the number of suspicious files. Propagates the
  exit code of `fpa_find_suspicious`.
- `fpa_main <dir>` — prints the report and returns 0 if the tree is clean,
  1 if anything was found, 2 on a bad argument. Intended as a CI gate.
- `fpa_usage` — prints a usage line to stderr.

## The awkward edge

`find` does not follow symlinks by default, and neither does this library. A
symlink's own permission bits are always `0777` on Linux, so following them
would mark every symlink as world-writable. If you need to audit the target of
a symlink, pass the resolved path explicitly. Directories are also not
reported, even when world-writable, because the brief asks about files; if you
want directory permissions audited, that is a different tool.

Sourcing the script twice is safe: a guard at the top returns early on the
second source.
