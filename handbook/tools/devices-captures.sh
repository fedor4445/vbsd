#!/bin/sh
# Captures for the vbsd-devices chapter: the real, current vbsd-devices reading a prepared example
# router (tools/fixtures/devices*, made by make-devices.py, through tools/fake-ssh). Nothing is applied.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-python3}
BIN=${VBSD_DEVICES:-$HERE/../../vbsd-devices/target/release/vbsd-devices}
cap() { # NAME FIXTURE STEP...
    n=$1; fx=$2; shift 2
    "$PY" "$HERE/capture.py" --name "$n" --tty --local --cols 124 --rows 28 --start-wait 3 \
        --shown "vbsd-devices --host router.example" \
        --env "PATH=$HERE/bin:$PATH" --env "FIXTURE=$HERE/fixtures/$fx" --env "HOME=/tmp/hb/home" \
        --cmd "$BIN --host router.example --user devadmin" "$@"
}
python3 "$HERE/fixtures/make-devices.py"
cap 08-list devices
cap 08-detail devices j j j j j ENTER
cap 08-subnet devices TAB
cap 08-filter devices / tv
cap 08-setup devices-new S
cap 08-pin-name devices j j j p
cap 08-pin-description devices j j j p garage-camera ENTER ENTER
cap 08-pin-preview devices j j j p garage-camera ENTER ENTER "Camera over the garage door" ENTER
cap 08-add-mac devices a scanner ENTER
cap 08-add-preview devices a scanner ENTER "aa:bb:cc:01:00:77" ENTER ENTER "Flatbed scanner" ENTER
cap 08-change-preview devices j e CTRLU office-printer ENTER ENTER ENTER
cap 08-remove-preview devices j j d
cap 08-wake devices j w
cap 08-tidy devices t
cap 08-help devices "?"
