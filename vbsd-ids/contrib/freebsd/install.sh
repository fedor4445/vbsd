#!/bin/sh
# Install vbsd-ids for local mode (vbsd-ids running ON the Suricata router).
#
#     cargo build --release
#     sudo sh contrib/freebsd/install.sh ACCOUNT
#
# ACCOUNT is the unix account that will run vbsd-ids. Run this from the top of
# the source tree. The script changes nothing if a check fails, keeps the
# previous versions as *.prev, and puts the old sudoers file back if the
# combined sudoers files no longer parse. It does not start, stop or reload
# Suricata, and it does not change any Suricata file.
set -eu
cd "$(dirname "$0")/../.."

[ "$(id -u)" = 0 ] || { echo "run this as root: sudo sh contrib/freebsd/install.sh ACCOUNT"; exit 1; }
[ "$#" = 1 ] || { echo "usage: sudo sh contrib/freebsd/install.sh ACCOUNT"; exit 1; }
ACCOUNT=$1
[ "$ACCOUNT" != root ] || { echo "ACCOUNT must be the ordinary account that runs vbsd-ids, not root"; exit 1; }
id "$ACCOUNT" >/dev/null 2>&1 || { echo "no such account: $ACCOUNT"; exit 1; }
[ "$(uname -s)" = FreeBSD ] || { echo "this installer is for FreeBSD"; exit 1; }
for f in target/release/vbsd-ids target/release/vbsd-ids-admin; do
    [ -f "$f" ] && [ ! -L "$f" ] || { echo "$f is missing: run cargo build --release first"; exit 1; }
done
command -v visudo >/dev/null || { echo "visudo not found: install sudo first"; exit 1; }
[ -d /usr/local/etc/sudoers.d ] || { echo "/usr/local/etc/sudoers.d does not exist"; exit 1; }
grep -Eq '^[#@]includedir[[:space:]]+/usr/local/etc/sudoers.d' /usr/local/etc/sudoers \
    || { echo "/usr/local/etc/sudoers does not include sudoers.d; nothing changed"; exit 1; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
# The file is made by the program you just built, so it always matches it.
target/release/vbsd-ids print-sudoers "$ACCOUNT" > "$TMP/vbsd-ids.sudoers"
visudo -cf "$TMP/vbsd-ids.sudoers" >/dev/null || { echo "the generated sudoers file is not valid; nothing changed"; exit 1; }
echo "checks passed"

mkdir -p /usr/local/bin /usr/local/sbin
if [ -f /usr/local/bin/vbsd-ids ]; then cp -p /usr/local/bin/vbsd-ids /usr/local/bin/vbsd-ids.prev; fi
if [ -f /usr/local/sbin/vbsd-ids-admin ]; then cp -p /usr/local/sbin/vbsd-ids-admin /usr/local/sbin/vbsd-ids-admin.prev; fi
install -m 755 -o root -g wheel target/release/vbsd-ids-admin /usr/local/sbin/vbsd-ids-admin
install -m 755 -o root -g wheel target/release/vbsd-ids /usr/local/bin/vbsd-ids

# The sudoers file goes in last, and is undone at once if the combined sudoers
# files do not parse (a broken sudoers could lock you out of sudo).
SD=/usr/local/etc/sudoers.d/vbsd-ids
if [ -f "$SD" ]; then cp -p "$SD" "$SD.rollback"; fi
install -m 440 -o root -g wheel "$TMP/vbsd-ids.sudoers" "$SD"
if ! visudo -c >/dev/null 2>&1; then
    echo "the sudoers files do not parse together; putting the old one back"
    if [ -f "$SD.rollback" ]; then mv -f "$SD.rollback" "$SD"; else rm -f "$SD"; fi
    visudo -c
    echo "the programs are installed, but the sudoers entries were NOT"
    exit 1
fi
rm -f "$SD.rollback"

# An install from before the program was renamed (it was called suritui): its sudoers entry goes
# first (so the old helper can no longer be run), then its programs. Undone if sudoers stops parsing.
OLD_SD=/usr/local/etc/sudoers.d/suritui
if [ -e "$OLD_SD" ]; then
    cp -p "$OLD_SD" "$OLD_SD.rollback"
    rm -f "$OLD_SD"
    if ! visudo -c >/dev/null 2>&1; then
        echo "the sudoers files do not parse without the old suritui entry; putting it back"
        mv -f "$OLD_SD.rollback" "$OLD_SD"
        exit 1
    fi
    rm -f "$OLD_SD.rollback"
    echo "removed the old $OLD_SD"
fi
for old in /usr/local/sbin/suritui-admin /usr/local/bin/suritui; do
    if [ -e "$old" ]; then rm -f "$old"; echo "removed the old $old"; fi
done
echo "installed. Previous versions, if there were any: *.prev next to each program"
echo
echo "Optional, to let vbsd-ids switch rule sources and store keys (screen 3), once, as root:"
echo "    chown root:wheel /var/lib/suricata /var/lib/suricata/update"
echo "The helper refuses source and key changes while Suricata's own account owns those"
echo "folders (it could otherwise swap them). Suricata's rules folder stays as it is."
echo
echo "Then run, as $ACCOUNT:  vbsd-ids --local"
if [ -d "/home/$ACCOUNT/.config/suritui" ] || [ -d "/usr/home/$ACCOUNT/.config/suritui" ]; then
    echo "Your settings in ~/.config/suritui are still read until you create ~/.config/vbsd-ids."
fi
