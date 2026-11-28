#!/bin/sh
# Remove vbsd-dhcp from a router.
#
#     sudo sh contrib/freebsd/uninstall.sh
#     sudo sh contrib/freebsd/uninstall.sh --jail NAME
#
# Removes only what install.sh put in: the two programs and the sudoers file. It never deletes
# the subnet file vbsd-dhcp made (subnets.json), the backups (/var/db/vbsd-dhcp/backups),
# your Kea config, or ~/.config/vbsd-dhcp. It does not stop or reload anything.
#
# If your Kea config still includes subnets.json, that file must stay where it is or Kea will not
# start. The script then stops and asks you to run vbsd-dhcp and press E (eject) first, which puts the
# subnet list back inline so nothing in your config refers to vbsd-dhcp any more.
#
# --jail NAME removes the helper from that running jail (with a process inside the jail), takes the
# name off the allowlist /usr/local/etc/vbsd-jails.allow and out of the sudoers file, and does
# nothing else; it refuses while the jail's Kea config still includes files vbsd-dhcp made. The
# plain uninstall leaves the helpers in the jails and tells you which jails still have one.
#
# KEA_CONF overrides the Kea config location (default /usr/local/etc/kea/kea-dhcp4.conf).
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

BIN=$D/usr/local/bin/vbsd-dhcp
ADMIN=$D/usr/local/sbin/vbsd-dhcp-admin
GATE=$D/usr/local/libexec/vbsd-dhcp-gate
SD=$D/usr/local/etc/sudoers.d/vbsd-dhcp
KEA=${KEA_CONF:-$D/usr/local/etc/kea/kea-dhcp4.conf}

ALLOW=$D/usr/local/etc/vbsd-jails.allow
WRAPPER=$D/usr/local/libexec/vbsd-dhcp-jail

if [ -n "$JAIL" ]; then
    # Only this jail: the helper inside it, its allowlist line and its sudoers entries.
    OWN=$(grep -c "/vbsd-dhcp-jail $JAIL " "$SD" 2>/dev/null || true)
    if ! { [ -f "$ALLOW" ] && grep -q -E "^$JAIL( |\$)" "$ALLOW"; } && [ "${OWN:-0}" = 0 ]; then
        echo "the jail $JAIL is not on the allowlist; nothing changed"
        exit 0
    fi
    HELPER_IN_JAIL=$(sed -n "s#^$JAIL \(/[^ ]*\)\$#\1#p" "$ALLOW" | head -n 1)
    [ -n "$HELPER_IN_JAIL" ] || HELPER_IN_JAIL=/usr/local/sbin/vbsd-dhcp-admin
    jls -j "$JAIL" jid >/dev/null 2>&1 || { echo "the jail $JAIL is not running: start it, or remove the helper from it by hand; nothing changed"; exit 1; }
    if jexec "$JAIL" sh -c 'cat /usr/local/etc/kea/kea-dhcp4.conf 2>/dev/null' | grep -v -E '^[[:space:]]*(#|//)' | grep -q -E '<\?include[[:space:]]+"[^"]*/subnets\.json"[[:space:]]*\?>'; then
        echo "the Kea config inside the jail $JAIL still includes the subnet file made by vbsd-dhcp."
        echo "Run vbsd-dhcp --jail $JAIL and press E (eject) first. Nothing was removed."
        exit 1
    fi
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
        ACCOUNT=$(sed -n 's/^\([A-Za-z_][A-Za-z0-9_.-]*\) ALL=(root) NOPASSWD: VBSD_DHCP$/\1/p' "$SD" | head -n 1)
        REST=$(sed -n 's#.*/vbsd-dhcp-jail \([A-Za-z0-9_-]*\) .*#\1#p' "$SD" | sort -u | grep -v -x "$JAIL" | tr '\n' ' ' || true)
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
    echo "vbsd-dhcp is not installed here (nothing at $BIN, $ADMIN, $GATE or $SD); nothing changed"
    exit 0
fi

# Refuse while the Kea config still includes a file vbsd-dhcp made: removing vbsd-dhcp is safe, but those
# files must stay, and the person should be told how to leave a plain config behind.
if [ -f "$KEA" ] \
    && grep -v -E '^[[:space:]]*(#|//)' "$KEA" \
    | grep -q -E '<\?include[[:space:]]+"[^"]*/subnets\.json"[[:space:]]*\?>'; then
    echo "your Kea config ($KEA) still includes the subnet file made by vbsd-dhcp."
    echo "Run vbsd-dhcp and press E (eject) first: it puts the subnet list back inline and removes"
    echo "that include line. Then run this uninstall again. Nothing was removed."
    exit 1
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
echo "vbsd-dhcp is removed. Left alone on purpose:"
echo "  - your Kea config and the subnet file vbsd-dhcp made (subnets.json)"
echo "  - the backups in /var/db/vbsd-dhcp/backups"
echo "  - /var/db/vbsd-kea.lock, an empty lock file shared with the other Kea tool (safe to delete when neither is installed)"
echo "  - your settings in ~/.config/vbsd-dhcp (delete the folder if you want it gone)"
echo "  - the remote account and its authorized_keys line, if you made them (remove them by hand)"
