#!/bin/sh
# Runs the host tests for ole32/oleaut32/propsys/comctl32.
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
src=$(CDPATH= cd -- "$here/../../src" && pwd)
out=$(mktemp -d "${TMPDIR:-/tmp}/fernt-com-host.XXXXXX")
trap 'rm -rf "$out"' EXIT
mkdir -p "$out/src/oleaut32"
cp "$src/ole32.rs" "$src/propsys.rs" "$src/comctl32.rs" "$src/oleaut32.rs" "$out/src/"
cp "$src/oleaut32/coerce.rs" "$out/src/oleaut32/"
cp "$here/com_host.rs" "$out/src/com_host.rs"
build() {
    rustc --edition 2021 --crate-name "$1" --crate-type rlib "$here/$2" -o "$out/lib$1.rlib"
}
build os_std com_os_std_stub.rs
build os_sys com_os_sys_stub.rs
build fernt_abi com_fernt_abi_stub.rs
build prism_client com_prism_stub.rs
build fernt_ui com_fernt_ui_stub.rs
rustc --edition 2021 --test -C debug-assertions=off "$out/src/com_host.rs" \
    --extern "os_std=$out/libos_std.rlib" \
    --extern "os_sys=$out/libos_sys.rlib" \
    --extern "fernt_abi=$out/libfernt_abi.rlib" \
    --extern "prism_client=$out/libprism_client.rlib" \
    --extern "fernt_ui=$out/libfernt_ui.rlib" \
    -o "$out/com_host"
"$out/com_host" "$@"
