#!/bin/sh
# Captures for the vbsd-dns chapter: the real, current vbsd-dns reading a prepared example router (tools/fixtures/dns*,
# made by make-dhcp-dns.py, through tools/fake-ssh). Nothing is applied.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-python3}
BIN=${VBSD_DNS:-$HERE/../../vbsd-dns/target/release/vbsd-dns}
cap() { # NAME FIXTURE STEP...
    n=$1; fx=$2; shift 2
    "$PY" "$HERE/capture.py" --name "$n" --tty --local --cols 124 --rows 28 --start-wait 3 \
        --shown "vbsd-dns --host router.example" \
        --env "PATH=$HERE/bin:$PATH" --env "FIXTURE=$HERE/fixtures/$fx" --env "HOME=/tmp/hb/home" \
        --cmd "$BIN --host router.example --user dnsadmin" "$@"
}
python3 "$HERE/fixtures/make-dhcp-dns.py"
cap 11-overview dns
cap 11-overview-new dns-new
cap 11-names dns 2
cap 11-add-name dns 2 a
cap 11-add-name-preview dns 2 a camera.home.example ENTER 192.0.2.40 ENTER ENTER
cap 11-add-alias-preview dns 2 c wiki.home.example ENTER nas.home.example ENTER
cap 11-add-zone dns 2 z
cap 11-upstreams dns 3
cap 11-upstream-everything dns 3 a ENTER 192.0.2.99 ENTER ENTER
cap 11-upstream-tls dns 3 a tls.example ENTER "192.0.2.53@853#dns.example" ENTER SPACE ENTER
cap 11-blocked dns 4
cap 11-block-preview dns 4 a ads2.example ENTER
cap 11-access dns 5
cap 11-rule-preview dns 5 a CTRLU 203.0.113.0/24 ENTER SPACE ENTER
cap 11-port dns 5 p 5353 ENTER
cap 11-remove-preview dns 2 j d
cap 11-help dns "?"
