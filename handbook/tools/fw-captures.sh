#!/bin/sh
# Captures for the vbsd-fw chapter: the real, current vbsd-fw reading a prepared example router
# (tools/fixtures/fw*, through tools/fake-ssh). Nothing is applied.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-python3}
BIN=${VBSD_FW:-$HERE/../../vbsd-fw/target/release/vbsd-fw}
cap() { # NAME FIXTURE STEP...
    n=$1; fx=$2; shift 2
    "$PY" "$HERE/capture.py" --name "$n" --tty --local --cols 124 --rows 28 --start-wait 3 \
        --shown "vbsd-fw --host router.example" \
        --env "PATH=$HERE/bin:$PATH" --env "FIXTURE=$HERE/fixtures/$fx" --env "HOME=/tmp/hb/home" \
        --cmd "$BIN --host router.example --user fwadmin" "$@"
}
cap 07-list fw
cap 07-detail fw ENTER
cap 07-reset-states fw X
cap 07-new fw-new
cap 07-place-where fw-new p n
cap 07-place-preview fw-new p n ENTER
cap 07-nat-iface fw a n
cap 07-nat-source fw a n ENTER
cap 07-nat-preview fw a n ENTER CTRLU "198.51.100.0/24" ENTER ENTER
cap 07-forward-preview fw a f ENTER t 443 ENTER "192.0.2.10" ENTER ENTER https ENTER
cap 07-policy-preview fw a b igb1.20 ENTER i b 4 ENTER
cap 07-policy-lockout fw-wan a b CTRLU igb0 ENTER i b 4 ENTER
cap 07-allow-form fw a s igb1.20 ENTER
cap 07-allow-preview fw a s igb1.20 ENTER d 4 ENTER
cap 07-net-form fw a r
cap 07-net-preview fw a r igb1.20 ENTER b a n t 10.0.0.0/8 ENTER ENTER
cap 07-net-hosts-preview fw a r igb1.20 ENTER p t h 198.51.100.40 ENTER h 192.0.2.30 ENTER 445 ENTER ENTER
cap 07-apart-preview fw a k igb1.20 ENTER 4
cap 07-card-filter fw TAB TAB
cap 07-packet-blocked fw T 192.0.2.77 TAB 192.0.2.1 TAB 80
cap 07-packet-forward fw T UP UP LEFT TAB TAB 198.18.0.5 TAB 203.0.113.10 TAB 8080
cap 07-pfconf fw w
cap 07-loaded fw s
cap 07-help fw "?"
