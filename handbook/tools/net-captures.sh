#!/bin/sh
# Captures for the vbsd-net chapter: the real, current vbsd-net reading a prepared example router
# (tools/fixtures/net) through tools/fake-ssh. Nothing here changes anything.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-python3}
BIN=${VBSD_NET:-$HERE/../../vbsd-net/target/release/vbsd-net}
cap() { # NAME STEP...
    n=$1; shift
    "$PY" "$HERE/capture.py" --name "$n" --tty --local --cols 120 --rows 26 --start-wait 3 \
        --shown "vbsd-net --host router.example" \
        --env "PATH=$HERE/bin:$PATH" --env "FIXTURE=$HERE/fixtures/net" --env "HOME=/tmp/hb/home" \
        --cmd "$BIN --host router.example --user netadmin" "$@"
}
cap 06-list
cap 06-detail ENTER
cap 06-first-summary f
cap 06-first-role f ENTER
cap 06-edit-static j j j e "Servers" ENTER s "10.20.0.1/24" ENTER ENTER
cap 06-edit-lockout j e ENTER ENTER CTRLU "192.0.2.2/24" ENTER ENTER ENTER
cap 06-vlan-preview j j v 30 ENTER Guests ENTER s "10.30.0.1/24" ENTER ENTER
cap 06-gateways g
cap 06-forwarding g ENTER ENTER
cap 06-advanced a
cap 06-advanced-preview a 34 ENTER
cap 06-global A
cap 06-global-preview A 2
cap 06-help "?"
