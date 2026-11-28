#!/bin/sh
# Captures for the vbsd-ids chapter, on the test VM: the real, current vbsd-ids in local mode, with a
# stand-in `sudo` that answers from synthetic data (a demo kit kept outside this repo: made-up alerts and addresses in
# documentation ranges, public rule texts) and changes nothing. Settings and the rule browser read the
# VM's own Suricata files, so those screens are the test machine's real ones.
# Setup once:  copy the demo kit's build/{data,bin} to ~/demo-ids on the VM; build vbsd-ids in ~/vbsd-ids-src.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-python3}
cap() { # NAME STEP...
    n=$1; shift
    "$PY" "$HERE/capture.py" --name "$n" --tty --cols 124 --rows 30 --start-wait 4 --shown "vbsd-ids --local" \
        --cmd 'env PATH=$HOME/demo-ids/bin:$PATH $HOME/vbsd-ids-src/target/release/vbsd-ids --config $HOME/demo-ids/data/config.toml --local' "$@"
}
cap 09-list
cap 09-hide-info i
cap 09-detail ENTER
cap 09-rule ENTER r
cap 09-disable ENTER r d
cap 09-raw ENTER w
cap 09-older "]"
cap 09-rules 2
cap 09-rules-search 2 / spamhaus ENTER
cap 09-updates 4
cap 09-thresholds 5
cap 09-settings 6
cap 09-help "?"
