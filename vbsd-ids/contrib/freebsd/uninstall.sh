#!/bin/sh
# Remove vbsd-ids's local mode from a router.
#
#     sudo sh contrib/freebsd/uninstall.sh [--and-prev]
#
# Removes only what install.sh put in: the two programs and the sudoers file. It
# does not touch Suricata, its rules or its config (vbsd-ids only ever changed
# Suricata's own disable.conf, enable.conf and threshold.config, and those stay
# as they are), does not stop or reload anything, and leaves your
# ~/.config/vbsd-ids alone. The *.prev copies of older versions are kept unless you
# pass --and-prev. Nothing on the router depends on vbsd-ids, so Suricata and the
# router keep running exactly as before.
#
# DESTDIR works as usual for packagers and for the tests: with it set, the paths
# live under that directory and the root, FreeBSD and visudo checks are skipped.
set -eu

AND_PREV=no
for a in "$@"; do
    case "$a" in
        --and-prev) AND_PREV=yes ;;
        *) echo "usage: sudo sh contrib/freebsd/uninstall.sh [--and-prev]"; exit 1 ;;
    esac
done

D=${DESTDIR:-}
if [ -z "$D" ]; then
    [ "$(id -u)" = 0 ] || { echo "run this as root: sudo sh contrib/freebsd/uninstall.sh"; exit 1; }
    [ "$(uname -s)" = FreeBSD ] || { echo "this script is for FreeBSD"; exit 1; }
fi

BIN=$D/usr/local/bin/vbsd-ids
ADMIN=$D/usr/local/sbin/vbsd-ids-admin
SD=$D/usr/local/etc/sudoers.d/vbsd-ids
# An install from before the program was renamed (it was called suritui).
OLD_BIN=$D/usr/local/bin/suritui
OLD_ADMIN=$D/usr/local/sbin/suritui-admin
OLD_SD=$D/usr/local/etc/sudoers.d/suritui

found=no
for f in "$BIN" "$ADMIN" "$SD" "$OLD_BIN" "$OLD_ADMIN" "$OLD_SD"; do
    if [ -e "$f" ] || [ -L "$f" ]; then found=yes; fi
done
if [ "$found" = no ]; then
    echo "vbsd-ids is not installed here (nothing at $BIN, $ADMIN or $SD); nothing changed"
    exit 0
fi

# The sudoers entry goes first, so the helper can no longer be run with sudo while
# the programs are being removed. A missing or odd sudoers.d is not an error.
for sd in "$SD" "$OLD_SD"; do
    if [ -e "$sd" ] || [ -L "$sd" ]; then
        cp -p "$sd" "$sd.uninstall-rollback"
        rm -f "$sd"
        if [ -z "$D" ] && command -v visudo >/dev/null && ! visudo -c >/dev/null 2>&1; then
            echo "the sudoers files do not parse after the removal; putting the entry back"
            mv -f "$sd.uninstall-rollback" "$sd"
            visudo -c
            echo "nothing was removed"
            exit 1
        fi
        rm -f "$sd.uninstall-rollback"
        echo "removed $sd"
    fi
done

for f in "$ADMIN" "$BIN" "$OLD_ADMIN" "$OLD_BIN"; do
    if [ -e "$f" ] || [ -L "$f" ]; then
        rm -f "$f"
        echo "removed $f"
    fi
done

if [ "$AND_PREV" = yes ]; then
    for f in "$ADMIN.prev" "$BIN.prev" "$OLD_ADMIN.prev" "$OLD_BIN.prev"; do
        if [ -e "$f" ]; then
            rm -f "$f"
            echo "removed $f"
        fi
    done
fi

echo
echo "vbsd-ids is removed. Left alone on purpose:"
echo "  - Suricata and all its files, including any rules you switched off with vbsd-ids"
echo "    (disable.conf, enable.conf, threshold.config): they are ordinary Suricata files"
[ "$AND_PREV" = yes ] || echo "  - the *.prev copies of older versions (remove them with --and-prev)"
echo "  - your settings in ~/.config/vbsd-ids (or ~/.config/suritui from before the rename; delete the folder if you want it gone)"
echo "  - the ownership of /var/lib/suricata, if you ran the optional chown that install.sh"
echo "    mentions; root ownership there is harmless to Suricata"
# Profiles (extra Suricata instances made with the Instances screen) are plain rc scripts and files: they
# keep working without this tool. Say so, and say how to remove one by hand.
if [ -d /usr/local/etc/suricata/profiles ] && [ -n "$(ls /usr/local/etc/suricata/profiles 2>/dev/null)" ]; then
    echo "  - the Suricata profiles you made (they keep running and starting at boot on their own):"
    for d in /usr/local/etc/suricata/profiles/*; do
        n=${d##*/}
        echo "      $n: service suricata_$n stop; remove /usr/local/etc/rc.d/suricata_$n, $d,"
        echo "          /var/db/vbsd-ids/profiles/$n (its rules), and the suricata_${n}_enable / suricata_${n}_interface"
        echo "          lines of /etc/rc.conf"
    done
fi
