#!/bin/sh
# Install vbsd-fw on the FreeBSD router (the root helper, the program and the ssh gate).
#
#     cargo build --release
#     sudo sh contrib/freebsd/install.sh ACCOUNT [--jail NAME]...
#
# ACCOUNT is the unix account that will run vbsd-fw on the router, or the dedicated account that
# remote copies of vbsd-fw log in as (see README.txt). Run this from the top of the source tree.
# The script changes nothing if a check fails, keeps the previous versions as *.prev, and puts the
# old sudoers file back if the combined sudoers files no longer parse. It does not touch
# /etc/pf.conf.
set -eu
cd "$(dirname "$0")/../.."

USAGE="usage: sudo sh contrib/freebsd/install.sh ACCOUNT [--jail NAME]..."
[ "$#" -ge 1 ] || { echo "$USAGE"; exit 1; }
ACCOUNT=$1
shift
NEWJAILS=
while [ "$#" -gt 0 ]; do
    [ "$1" = --jail ] && [ "$#" -ge 2 ] || { echo "$USAGE"; exit 1; }
    case "$2" in
        '' | -* | *[!A-Za-z0-9_-]*) echo "$2 is not a usable jail name (letters, digits, _ -; at most 32)"; exit 1 ;;
    esac
    [ "${#2}" -le 32 ] || { echo "$2 is not a usable jail name (letters, digits, _ -; at most 32)"; exit 1; }
    NEWJAILS="$NEWJAILS $2"
    shift 2
done
[ "$(id -u)" = 0 ] || { echo "run this as root: sudo sh contrib/freebsd/install.sh ACCOUNT"; exit 1; }
[ "$ACCOUNT" != root ] || { echo "ACCOUNT must be an ordinary account, not root"; exit 1; }
id "$ACCOUNT" >/dev/null 2>&1 || { echo "no such account: $ACCOUNT"; exit 1; }
[ "$(uname -s)" = FreeBSD ] || { echo "this installer is for FreeBSD"; exit 1; }
for f in target/release/vbsd-fw target/release/vbsd-fw-admin contrib/freebsd/vbsd-fw-gate contrib/freebsd/vbsd-fw-jail; do
    [ -f "$f" ] && [ ! -L "$f" ] || { echo "$f is missing: run cargo build --release first"; exit 1; }
done
command -v visudo >/dev/null || { echo "visudo not found: install sudo first"; exit 1; }
[ -d /usr/local/etc/sudoers.d ] || { echo "/usr/local/etc/sudoers.d does not exist"; exit 1; }
grep -Eq '^[#@]includedir[[:space:]]+/usr/local/etc/sudoers.d' /usr/local/etc/sudoers \
    || { echo "/usr/local/etc/sudoers does not include sudoers.d; nothing changed"; exit 1; }

SD=/usr/local/etc/sudoers.d/vbsd-fw
ALLOW=/usr/local/etc/vbsd-jails.allow
HELPER_IN_JAIL=/usr/local/sbin/vbsd-fw-admin
for j in $NEWJAILS; do
    jls -j "$j" jid >/dev/null 2>&1 || { echo "the jail $j is not running: start it first; nothing changed"; exit 1; }
    case "$(jls -j "$j" vnet 2>/dev/null)" in
        1 | new) ;;
        *) echo "the jail $j has no network stack of its own (vnet): vbsd-fw would change the host's; nothing changed"; exit 1 ;;
    esac
done
# The jails this program already serves are the ones named in its sudoers file.
OLDJAILS=
if [ -f "$SD" ]; then
    OLDJAILS=$(sed -n 's#.*/vbsd-fw-jail \([A-Za-z0-9_-]*\) .*#\1#p' "$SD" | sort -u | tr '\n' ' ')
fi
ALLJAILS=$(printf '%s\n' $OLDJAILS $NEWJAILS | grep -v '^$' | sort -u | tr '\n' ' ')

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
# The file is made by the program you just built, so it always matches it.
# shellcheck disable=SC2086  # the jail names are checked words
target/release/vbsd-fw-admin print-sudoers "$ACCOUNT" $ALLJAILS > "$TMP/vbsd-fw.sudoers"
visudo -cf "$TMP/vbsd-fw.sudoers" >/dev/null || { echo "the generated sudoers file is not valid; nothing changed"; exit 1; }
echo "checks passed"

mkdir -p /usr/local/bin /usr/local/sbin /usr/local/libexec
for f in /usr/local/bin/vbsd-fw /usr/local/sbin/vbsd-fw-admin /usr/local/libexec/vbsd-fw-gate; do
    if [ -f "$f" ]; then cp -p "$f" "$f.prev"; fi
done
install -m 755 -o root -g wheel target/release/vbsd-fw-admin /usr/local/sbin/vbsd-fw-admin
install -m 755 -o root -g wheel target/release/vbsd-fw /usr/local/bin/vbsd-fw
install -m 755 -o root -g wheel contrib/freebsd/vbsd-fw-gate /usr/local/libexec/vbsd-fw-gate

# The sudoers file goes in last, and is undone at once if the combined sudoers files do not parse
# (a broken sudoers could lock you out of sudo).
# Each new jail: the helper goes in through a process inside the jail, then the name goes on the
# allowlist. A failure removes the allowlist lines this run added and stops.
ADDED=
undo_allow() {
    for a in $ADDED; do
        { grep -v -x "$a" "$ALLOW" > "$ALLOW.new" || [ "$?" = 1 ]; } && mv -f "$ALLOW.new" "$ALLOW"
    done
}
if [ -n "$ALLJAILS" ]; then
    install -m 755 -o root -g wheel contrib/freebsd/vbsd-fw-jail /usr/local/libexec/vbsd-fw-jail
fi
for j in $NEWJAILS; do
    if ! jexec "$j" sh -c "mkdir -p /usr/local/sbin && cat > $HELPER_IN_JAIL.new && chmod 755 $HELPER_IN_JAIL.new && mv -f $HELPER_IN_JAIL.new $HELPER_IN_JAIL" < target/release/vbsd-fw-admin; then
        echo "could not put the helper into the jail $j (is /usr/local/sbin writable inside it?)."
        echo "Put $HELPER_IN_JAIL into the jail's template yourself, add 'NAME /path/to/helper' to $ALLOW, and run this again."
        undo_allow
        exit 1
    fi
    if ! grep -q -x "$j" "$ALLOW" 2>/dev/null; then
        [ -f "$ALLOW" ] || install -m 644 -o root -g wheel /dev/null "$ALLOW"
        printf '%s\n' "$j" >> "$ALLOW"
        ADDED="$ADDED $j"
    fi
    echo "the helper is in the jail $j and the jail is on $ALLOW"
done

if [ -f "$SD" ]; then cp -p "$SD" "$SD.rollback"; fi
install -m 440 -o root -g wheel "$TMP/vbsd-fw.sudoers" "$SD"
if ! visudo -c >/dev/null 2>&1; then
    echo "the sudoers files do not parse together; putting the old one back"
    if [ -f "$SD.rollback" ]; then mv -f "$SD.rollback" "$SD"; else rm -f "$SD"; fi
    visudo -c
    echo "the programs are installed, but the sudoers entries were NOT"
    undo_allow
    exit 1
fi
rm -f "$SD.rollback"
echo "installed. Previous versions, if there were any: *.prev next to each program"
[ -z "$ALLJAILS" ] || echo "For a jail: vbsd-fw --jail NAME   (jails set up: $ALLJAILS)"
echo
echo "On the router, as $ACCOUNT:   vbsd-fw --local"
echo "From another machine:        vbsd-fw --host <router> --user $ACCOUNT   (see README.txt for the key)
The first run adds nothing to /etc/pf.conf: press p in the program to place the three blocks."
echo "A change over the network always starts a rollback timer: confirm it, or the router puts"
echo "the old /etc/pf.conf back by itself."
