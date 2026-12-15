#!/bin/bash
# Checks the NTFS root partition of a disk image after FerNT has run, with
# the native read-only ntfscheck example (storage/ntfs/examples/ntfscheck.rs).
#   check-root.sh <disk image> <byte offset of the root partition>
# Prints key=value lines for scripts/test.ps1.
set -u
IMG="$1"
OFF="$2"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
run() {
    (cd "$ROOT" && cargo run -q --locked -p fernt-ntfs --example ntfscheck -- "$IMG" "$OFF" "$@" 2>/dev/null)
}
field() {
    printf '%s\n' "$1" | sed -n "s/^$2=//p" | head -1
}
check="$(run check)"
echo "check=$(field "$check" check)"
echo "dirty=$(field "$check" dirty)"
echo "label=$(field "$check" label)"
echo "summary=$(field "$check" summary)"
echo "hello=$(run cat /fernt-out/hello-from-fernt.txt)"
echo "worker=$(run cat /fernt-out/from-worker.txt)"
pattern_info="$(run info /fernt-out/pattern.bin)"
echo "pattern_sha256=$(field "$pattern_info" sha256)"
echo "expected_sha256=$(python3 -c "import sys; sys.stdout.buffer.write(bytes((i*31+5)%256 for i in range(200000)))" | sha256sum | cut -d' ' -f1)"
echo "deep=$(run cat /fernt-out/moved/c/deep.txt)"
echo "link=$(run readlink /fernt-out/deep-link)"
private_info="$(run info /fernt-out/private.txt)"
echo "private_mode=$(field "$private_info" mode)"
temp_info="$(run info /fernt-out/temp.txt)"
echo "temp_gone=$(printf '%s\n' "$temp_info" | grep -c '^exists=0$')"
