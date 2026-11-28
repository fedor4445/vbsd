#!/bin/sh
# Remove vbsd-dns from a router.
#
#     sudo sh contrib/freebsd/uninstall.sh
#     sudo sh contrib/freebsd/uninstall.sh --jail NAME
#
# Removes only what install.sh put in: the two programs, the gate, the jail wrapper (when no jail uses
# it) and the sudoers file. It never changes the resolver: the file vbsd-dns wrote
# (/var/unbound/conf.d/vbsd-dns.conf) is an ordinary Unbound drop-in, so it stays and keeps working, the
# backups (/var/db/vbsd-dns/backups) stay, and so does ~/.config/vbsd-dns. It does not stop or reload
# anything. To drop the settings too, delete that one file and reload the resolver yourself.
#
# --jail NAME removes the helper from that running jail (with a process inside the jail), takes the
# name off the allowlist /usr/local/etc/vbsd-jails.allow and out of the sudoers file, and does
# nothing else. The plain uninstall leaves the helpers in the jails and tells you which jails still
# have one.
#
# DESTDIR works as usual for packagers and for the tests: with it set the paths live under that
# directory and the root and FreeBSD checks are skipped.
set -eu

JAIL=
USAGE="usage: sudo sh contrib/freebsd/uninstall.sh | --jail NAME"
while [ "$#" -gt 0 ]; do
    case "$1" in
        --jail)
            [ "$#" -ge 2 ] || { echo "$USAGE"; exit 1; }
            case "$2" in
                '' | -* | *[!A-Za-z0-9_-]*) echo "$2 is not a usable jail name (letters, digits, _ -; at most 32)"; exit 1 ;;
            esac
            [ "${#2}" -le 32 ] || { echo "$2 is not a usable jail name (letters, digits, _ -; at most 32)"; exit 1; }
            JAIL=$2
            shift 2
            ;;
        *) echo "$USAGE"; exit 1 ;;
    esac
done

D=${DESTDIR:-}
if [ -z "$D" ]; then
    [ "$(id -u)" = 0 ] || { echo "run this as root: sudo sh contrib/freebsd/uninstall.sh"; exit 1; }
    [ "$(uname -s)" = FreeBSD ] || { echo "this script is for FreeBSD"; exit 1; }
fi

BIN=$D/usr/local/bin/vbsd-dns
ADMIN=$D/usr/local/sbin/vbsd-dns-admin
GATE=$D/usr/local/libexec/vbsd-dns-gate
SD=$D/usr/local/etc/sudoers.d/vbsd-dns

ALLOW=$D/usr/local/etc/vbsd-jails.allow
WRAPPER=$D/usr/local/libexec/vbsd-dns-jail

if [ -n "$JAIL" ]; then
    # Only this jail: the helper inside it, its allowlist line and its sudoers entries.
    OWN=$(grep -c "/vbsd-dns-jail $JAIL " "$SD" 2>/dev/null || true)
    if ! { [ -f "$ALLOW" ] && grep -q -E "^$JAIL( |\$)" "$ALLOW"; } && [ "${OWN:-0}" = 0 ]; then
        echo "the jail $JAIL is not on the allowlist; nothing changed"
        exit 0
    fi
    HELPER_IN_JAIL=$(sed -n "s#^$JAIL \(/[^ ]*\)\$#\1#p" "$ALLOW" | head -n 1)
    [ -n "$HELPER_IN_JAIL" ] || HELPER_IN_JAIL=/usr/local/sbin/vbsd-dns-admin
    jls -j "$JAIL" jid >/dev/null 2>&1 || { echo "the jail $JAIL is not running: start it, or remove the helper from it by hand; nothing changed"; exit 1; }
    jexec "$JAIL" rm -f "$HELPER_IN_JAIL" "$HELPER_IN_JAIL.new"
    echo "removed the helper from the jail $JAIL"
    # The allowlist is shared by every vbsd tool: the name stays while another tool's sudoers file
    # still lists the jail.
    OTHERS=$(grep -l "/vbsd-[a-z]*-jail $JAIL " "$D"/usr/local/etc/sudoers.d/vbsd-* 2>/dev/null | grep -v -x "$SD" || true)
    if [ -n "$OTHERS" ]; then
        echo "$JAIL stays on $ALLOW: another vbsd tool still uses that jail"
    elif [ -f "$ALLOW" ]; then
        grep -v -E "^$JAIL( |\$)" "$ALLOW" > "$ALLOW.new" || [ "$?" = 1 ]
        mv -f "$ALLOW.new" "$ALLOW"
        echo "removed $JAIL from $ALLOW"
    fi
    if [ -f "$SD" ] && [ -x "$ADMIN" ]; then
        ACCOUNT=$(sed -n 's/^\([A-Za-z_][A-Za-z0-9_.-]*\) ALL=(root) NOPASSWD: VBSD_DNS$/\1/p' "$SD" | head -n 1)
        REST=$(sed -n 's#.*/vbsd-dns-jail \([A-Za-z0-9_-]*\) .*#\1#p' "$SD" | sort -u | grep -v -x "$JAIL" | tr '\n' ' ' || true)
        if [ -n "$ACCOUNT" ]; then
            TMP=$(mktemp -d)
            # shellcheck disable=SC2086  # the jail names are checked words
            "$ADMIN" print-sudoers "$ACCOUNT" $REST > "$TMP/s" || { echo "could not write the new sudoers file; the old one is left"; rm -rf "$TMP"; exit 1; }
            if [ -z "$D" ] && command -v visudo >/dev/null; then visudo -cf "$TMP/s" >/dev/null || { echo "the new sudoers file is not valid; the old one is left"; rm -rf "$TMP"; exit 1; }; fi
            cp -p "$SD" "$SD.uninstall-rollback"
            cat "$TMP/s" > "$SD"
            rm -rf "$TMP"
            if [ -z "$D" ] && command -v visudo >/dev/null && ! visudo -c >/dev/null 2>&1; then
                mv -f "$SD.uninstall-rollback" "$SD"
                echo "the sudoers files do not parse after the change; the old entry is back"
                exit 1
            fi
            rm -f "$SD.uninstall-rollback"
            echo "updated $SD"
        fi
        [ -n "$REST" ] || rm -f "$WRAPPER"
    fi
    exit 0
fi

found=no
for f in "$BIN" "$ADMIN" "$GATE" "$SD"; do
    if [ -e "$f" ] || [ -L "$f" ]; then found=yes; fi
done
if [ "$found" = no ]; then
    echo "vbsd-dns is not installed here (nothing at $BIN, $ADMIN, $GATE or $SD); nothing changed"
    exit 0
fi

if [ -e "$SD" ] || [ -L "$SD" ]; then
    cp -p "$SD" "$SD.uninstall-rollback"
    rm -f "$SD"
    if [ -z "$D" ] && command -v visudo >/dev/null && ! visudo -c >/dev/null 2>&1; then
        echo "the sudoers files do not parse after the removal; putting the entry back"
        mv -f "$SD.uninstall-rollback" "$SD"
        visudo -c
        echo "nothing was removed"
        exit 1
    fi
    rm -f "$SD.uninstall-rollback"
    echo "removed $SD"
fi

for f in "$GATE" "$WRAPPER" "$ADMIN" "$BIN"; do
    if [ -e "$f" ] || [ -L "$f" ]; then
        rm -f "$f"
        echo "removed $f"
    fi
done
if [ -f "$ALLOW" ] && grep -q -v -E '^[[:space:]]*(#|$)' "$ALLOW"; then
    echo "jails are still on $ALLOW; any helper put into them stays there. To remove one, run (before the"
    echo "uninstall next time): sudo sh contrib/freebsd/uninstall.sh --jail NAME"
fi

echo
echo "vbsd-dns is removed. Left alone on purpose:"
echo "  - the resolver and the file vbsd-dns wrote (/var/unbound/conf.d/vbsd-dns.conf): it keeps working as it is"
echo "  - the backups in /var/db/vbsd-dns/backups"
echo "  - your settings in ~/.config/vbsd-dns (delete the folder if you want it gone)"
echo "  - the remote account and its authorized_keys line, if you made them (remove them by hand)"
