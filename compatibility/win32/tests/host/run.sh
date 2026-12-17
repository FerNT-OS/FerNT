#!/bin/sh
# Runs the host tests for compatibility/win32/src/shelllink.rs and path.rs.
# fernt-win32 itself is a freestanding no_std binary, so the tests include
# the modules with stubs for the runtime calls they touch.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=$(mktemp -d "${TMPDIR:-/tmp}/fernt-shelllink-host.XXXXXX")
trap 'rm -rf "$out"' EXIT
rustc --edition 2021 --crate-name os_std --crate-type rlib "$here/os_std_stub.rs" -o "$out/libos_std.rlib"
filekit=$(CDPATH= cd -- "$here/../../../../userspace/filekit" && pwd)
CARGO_MANIFEST_DIR="$filekit" rustc --edition 2021 --test "$here/shelllink_host.rs" --extern "os_std=$out/libos_std.rlib" -o "$out/shelllink_host"
"$out/shelllink_host"
rustc --edition 2021 --crate-name os_sys --crate-type rlib "$here/os_sys_stub.rs" -o "$out/libos_sys.rlib"
rustc --edition 2021 --crate-name fernt_abi --crate-type rlib "$here/fernt_abi_stub.rs" -o "$out/libfernt_abi.rlib"
rustc --edition 2021 --test "$here/path_host.rs" --extern "os_std=$out/libos_std.rlib" --extern "os_sys=$out/libos_sys.rlib" --extern "fernt_abi=$out/libfernt_abi.rlib" -o "$out/path_host"
"$out/path_host"
