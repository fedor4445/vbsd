#!/bin/sh
# The three tools share one detection module. This fails if the copies differ.
# Run it from anywhere:  sh tools/check-nics.sh
cd "$(dirname "$0")/.." || exit 2
a=vbsd-net/src/nics.rs
for b in vbsd-fw/src/nics.rs vbsd-ids/src/nics.rs; do
    cmp -s "$a" "$b" || { echo "DIFFERENT: $a and $b"; exit 1; }
done
echo "nics.rs is identical in vbsd-net, vbsd-fw and vbsd-ids"
