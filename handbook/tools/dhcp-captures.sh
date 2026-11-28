#!/bin/sh
# Captures for the vbsd-dhcp chapter: the real, current vbsd-dhcp reading a prepared example router (tools/fixtures/dhcp*,
# made by make-dhcp-dns.py, through tools/fake-ssh). Nothing is applied.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-python3}
BIN=${VBSD_DHCP:-$HERE/../../vbsd-dhcp/target/release/vbsd-dhcp}
cap() { # NAME FIXTURE STEP...
    n=$1; fx=$2; shift 2
    "$PY" "$HERE/capture.py" --name "$n" --tty --local --cols 124 --rows 28 --start-wait 3 \
        --shown "vbsd-dhcp --host router.example" \
        --env "PATH=$HERE/bin:$PATH" --env "FIXTURE=$HERE/fixtures/$fx" --env "HOME=/tmp/hb/home" \
        --cmd "$BIN --host router.example --user dhcpadmin" "$@"
}
python3 "$HERE/fixtures/make-dhcp-dns.py"
cap 10-overview dhcp
cap 10-overview-new dhcp-new
cap 10-setup dhcp-new S
cap 10-subnets dhcp 2
cap 10-edit-form dhcp 2 e
cap 10-edit-preview dhcp 2 e ENTER CTRLU "192.0.2.20 - 192.0.2.150" ENTER ENTER ENTER ENTER ENTER ENTER ENTER
cap 10-edit-lease dhcp 2 e ENTER ENTER ENTER ENTER ENTER ENTER CTRLU 30m ENTER ENTER
cap 10-add-form dhcp 2 a
cap 10-remove-preview dhcp 2 j d
cap 10-listening dhcp 3
cap 10-listen-preview dhcp 3 a ENTER
cap 10-eject dhcp E
cap 10-undo dhcp 2 u
cap 10-help dhcp "?"
