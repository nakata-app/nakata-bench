#!/usr/bin/env bash
# Harbor/container installer: install only a validated Linux x64 ELF, no source.
set -euo pipefail

BIN=""
DEST="/usr/local/bin/nakata"
EXPECTED=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --binary) [ "$#" -ge 2 ] || exit 2; BIN="$2"; shift 2 ;;
    --destination) [ "$#" -ge 2 ] || exit 2; DEST="$2"; shift 2 ;;
    --sha256) [ "$#" -ge 2 ] || exit 2; EXPECTED="$2"; shift 2 ;;
    *) echo "error: unknown binary installer option" >&2; exit 2 ;;
  esac
done

if [ ! -f "$BIN" ] || [ -L "$BIN" ] || [ ! -s "$BIN" ]; then
  echo "error: regular nonempty executable required" >&2
  exit 2
fi
if [[ ! "$EXPECTED" =~ ^[0-9a-f]{64}$ ]]; then
  echo "error: explicit 64-character SHA-256 required" >&2
  exit 2
fi
DEST_PARENT="$(dirname "$DEST")"
if [ -L "$DEST" ] || [ -d "$DEST" ] || [ ! -d "$DEST_PARENT" ] || [ -L "$DEST_PARENT" ]; then
  echo "error: destination parent must exist and destination must not be a symlink" >&2
  exit 2
fi

# Validate bytes and ELF architecture before installation. Reject Mach-O,
# scripts, archives, non-x64 ELF and corrupted artifacts.
MAGIC="$(od -An -tx1 -N4 "$BIN" | tr -d ' \n')"
ARCH="$(od -An -tu1 -j18 -N2 "$BIN" | xargs)"
CLASS="$(od -An -tu1 -j4 -N1 "$BIN" | xargs)"
if [ "$MAGIC" != "7f454c46" ] || [ "$CLASS" != "2" ] || [ "$ARCH" != "62 0" ]; then
  echo "error: not a Linux x64 ELF executable" >&2
  exit 1
fi

digest() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}
if [ "$(digest "$BIN")" != "$EXPECTED" ]; then
  echo "error: binary SHA-256 mismatch" >&2
  exit 1
fi

# A valid ELF can still fail at exec time when its shared runtime is absent.
# Check dependencies only after the exact approved bytes have been hashed and
# before writing anything to DEST. Suppress host paths and library details.
if ! command -v ldd >/dev/null 2>&1; then
  echo "error: Linux runtime dependency checker is unavailable" >&2
  exit 1
fi
if DEPENDENCIES="$(ldd "$BIN" 2>&1)"; then
  LDD_STATUS=0
else
  LDD_STATUS=$?
fi
if printf '%s\n' "$DEPENDENCIES" | grep -Eqi '=>[[:space:]]*not found|Error loading shared library|No such file or directory'; then
  echo "error: required Linux runtime dependency is missing" >&2
  exit 1
fi
if [ "$LDD_STATUS" -ne 0 ] && ! printf '%s\n' "$DEPENDENCIES" | grep -qi "not a dynamic executable"; then
  echo "error: Linux runtime dependency inspection failed" >&2
  exit 1
fi

# Never write directly to DEST: ENOSPC/interruption could otherwise corrupt
# a previously verified executable. Stage on the SAME filesystem for rename.
STAGED="$(mktemp "$DEST_PARENT/.nakata-install-XXXXXXXX")" || {
  echo "error: unable to stage Harbor binary" >&2
  exit 1
}
cleanup() { [ -z "$STAGED" ] || rm -f -- "$STAGED"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
install -m 0755 "$BIN" "$STAGED"
# Verify the exact bytes that will be published. The source may have changed
# between the initial check and the copy; never publish a changed artifact.
if [ "$(digest "$STAGED")" != "$EXPECTED" ]; then
  echo "error: staged binary failed SHA-256 verification" >&2
  exit 1
fi
if [ -L "$DEST" ] || [ -d "$DEST" ]; then
  echo "error: unsafe destination changed before publication" >&2
  exit 1
fi
mv -f -- "$STAGED" "$DEST"
STAGED=""
if [ "$(digest "$DEST")" != "$EXPECTED" ]; then
  echo "error: installed binary failed SHA-256 verification" >&2
  exit 1
fi
echo "Harbor binary-only install verified: $DEST"
