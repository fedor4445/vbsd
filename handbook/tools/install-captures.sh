#!/bin/sh
# Captures for the Installing chapter (the chooser screens), on the test VM: the real, current
# vbsd-install chooser. Nothing is ever confirmed with `y`, so nothing is installed or removed.
# Setup once on the VM: the chooser built in ~/vi3/vbsd-install; ~/whysrc/vbsd-NAME/contrib/why.txt copied
# from each tool; ~/capbin holding symlinks to sudo, git and cargo only (a PATH with no vbsd- tool on it,
# so the first screens show a machine where nothing is installed yet).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-python3}
CH='$HOME/vi3/vbsd-install/target/release/vbsd-install-chooser --from $HOME/whysrc'
cap() { # NAME PATHVALUE STEP...
    n=$1; p=$2; shift 2
    "$PY" "$HERE/capture.py" --name "$n" --tty --cols 80 --rows 24 --start-wait 3 --shown "sh vbsd-install" \
        --cmd "env PATH=$p $CH" "$@"
}
EMPTY='$HOME/capbin:/usr/bin:/bin:/usr/sbin:/sbin'
cap 02-screen-list "$EMPTY"
cap 02-screen-chosen "$EMPTY" DOWN SPACE DOWN DOWN DOWN DOWN SPACE
cap 02-screen-detail "$EMPTY" DOWN ENTER
cap 02-screen-confirm "$EMPTY" SPACE DOWN SPACE i
# Download: without --from (with it there is nothing to download).
"$PY" "$HERE/capture.py" --name 02-screen-download --tty --cols 80 --rows 24 --start-wait 3 --shown "sh vbsd-install" \
    --cmd "env PATH=$EMPTY \$HOME/vi3/vbsd-install/target/release/vbsd-install-chooser" DOWN SPACE d
# Removal: the tool as installed on the machine (normal PATH), sources in the installer's own folder.
"$PY" "$HERE/capture.py" --name 02-screen-remove --tty --cols 80 --rows 24 --start-wait 3 --shown "sh vbsd-install" \
    --cmd '$HOME/vi3/vbsd-install/target/release/vbsd-install-chooser' SPACE x
cap 02-screen-health '$HOME/bin:/usr/local/bin:/usr/bin:/bin' h WAIT=4

# The plain questions and output (what scripts get, and what --ask shows), from the same program.
B='$HOME/vi3/vbsd-install/target/release/vbsd-install-chooser'
"$PY" "$HERE/capture.py" --name 02-list --shown "sh vbsd-install --list" --cmd "$B --list"
"$PY" "$HERE/capture.py" --name 02-dry-run --shown "sh vbsd-install --apps net,vpn --account admin --jail web --dry-run" \
    --cmd "$B --apps net,vpn --account ${HANDBOOK_ACCOUNT:?set HANDBOOK_ACCOUNT, see tools/README.md} --jail web --dry-run"
"$PY" "$HERE/capture.py" --name 02-menu --tty --cols 120 --rows 24 --start-wait 3 --prompt --shown "sh vbsd-install --ask --dry-run" \
    --cmd "$B --ask --dry-run" "1 3" ENTER ENTER
