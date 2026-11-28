#!/bin/sh
# Remove vbsd-fw from a router.
#
#     sudo sh contrib/freebsd/uninstall.sh [--strip-markers] [--purge]
#
# Removes only what install.sh put in: the programs, the ssh gate and the sudoers file. It never
# changes the rules in /etc/pf.conf (the lines vbsd-fw wrote are ordinary pf rules and stay valid),
# nor the backups in /var/db/vbsd-fw/backups. It does not reload or restart anything.
#
# It refuses while a rollback guard is waiting (a change was applied over the network and not yet
# confirmed): the guard would put the old pf.conf back after the helper is gone.
#
# --strip-markers also removes the `# vbsd-fw begin/end` comment lines from /etc/pf.conf (the rules
# between them stay; a copy of the file is kept next to it as pf.conf.before-vbsd-fw-removal).
# --purge also removes /var/db/vbsd-fw (the backups of pf.conf and the guard's state files).
#
# DESTDIR works as usual for packagers and for the tests: with it set, the paths live under that
# directory and the root, FreeBSD and visudo checks are skipped.
set -eu

JAIL=
if [ "${1:-}" = --jail ]; then
    [ "$#" = 2 ] || { echo "usage: sudo sh contrib/freebsd/uninstall.sh --jail NAME"; exit 1; }
    case "$2" in
        '' | -* | *[!A-Za-z0-9_-]*) echo "$2 is not a usable jail name (letters, digits, _ -; at most 32)"; exit 1 ;;
    esac
    [ "${#2}" -le 32 ] || { echo "$2 is not a usable jail name (letters, digits, _ -; at most 32)"; exit 1; }
    JAIL=$2
    set --
fi
PURGE=no
STRIP=no
for a in "$@"; do
    case "$a" in
        --purge) PURGE=yes ;;
        --strip-markers) STRIP=yes ;;
        *) echo "usage: sudo sh contrib/freebsd/uninstall.sh [--strip-markers] [--purge]"; exit 1 ;;
    esac
done

D=${DESTDIR:-}
if [ -z "$D" ]; then
    [ "$(id -u)" = 0 ] || { echo "run this as root: sudo sh contrib/freebsd/uninstall.sh"; exit 1; }
    [ "$(uname -s)" = FreeBSD ] || { echo "this script is for FreeBSD"; exit 1; }
fi

BIN=$D/usr/local/bin/vbsd-fw
ADMIN=$D/usr/local/sbin/vbsd-fw-admin
GATE=$D/usr/local/libexec/vbsd-fw-gate
SD=$D/usr/local/etc/sudoers.d/vbsd-fw
STATE=$D/var/db/vbsd-fw
PF=$D/etc/pf.conf

ALLOW=$D/usr/local/etc/vbsd-jails.allow
WRAPPER=$D/usr/local/libexec/vbsd-fw-jail

if [ -n "$JAIL" ]; then
    # Only this jail: the helper inside it, its allowlist line and its sudoers entries. The tunnels,
    # firewall rules or settings inside the jail stay as they are.
    OWN=$(grep -c "/vbsd-fw-jail $JAIL " "$SD" 2>/dev/null || true)
    if ! { [ -f "$ALLOW" ] && grep -q -E "^$JAIL( |\$)" "$ALLOW"; } && [ "${OWN:-0}" = 0 ]; then
        echo "the jail $JAIL is not on the allowlist; nothing changed"
        exit 0
    fi
    HELPER_IN_JAIL=$(sed -n "s#^$JAIL \(/[^ ]*\)\$#\1#p" "$ALLOW" | head -n 1)
    [ -n "$HELPER_IN_JAIL" ] || HELPER_IN_JAIL=/usr/local/sbin/vbsd-fw-admin
    jls -j "$JAIL" jid >/dev/null 2>&1 || { echo "the jail $JAIL is not running: start it, or remove the helper from it by hand; nothing changed"; exit 1; }
    PENDING=$(jexec "$JAIL" cat /var/db/vbsd-fw/pending 2>/dev/null | cut -d' ' -f1 || true)
    if [ -n "$PENDING" ] && ! jexec "$JAIL" test -e "/var/db/vbsd-fw/decision-$PENDING"; then
        echo "a rollback guard is waiting for a confirmation inside the jail $JAIL."
        echo "Confirm or undo it first (vbsd-fw --jail $JAIL). Nothing was removed."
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
        ACCOUNT=$(sed -n 's/^\([A-Za-z_][A-Za-z0-9_.-]*\) ALL=(root) NOPASSWD: VBSD_FW$/\1/p' "$SD" | head -n 1)
        REST=$(sed -n 's#.*/vbsd-fw-jail \([A-Za-z0-9_-]*\) .*#\1#p' "$SD" | sort -u | grep -v -x "$JAIL" | tr '\n' ' ' || true)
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
    echo "vbsd-fw is not installed here (nothing at $BIN, $ADMIN, $GATE or $SD); nothing changed"
    exit 0
fi

# A guard that was never decided is still waiting (or died with the box): do not remove the helper
# it would run.
if [ -f "$STATE/pending" ]; then
    id=$(cut -d' ' -f1 "$STATE/pending")
    if [ -n "$id" ] && [ ! -e "$STATE/decision-$id" ]; then
        echo "a rollback guard is waiting for a confirmation (a change was applied and not confirmed)."
        echo "Confirm it with: vbsd-fw-admin confirm $id   (keeps the change)"
        echo "or undo it with:  vbsd-fw-admin restore      (puts the old pf.conf back)"
        echo "If it is left over from a restart: vbsd-fw-admin guard-clear. Then run this again."
        echo "Nothing was removed."
        exit 1
    fi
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

if [ "$STRIP" = yes ] && [ -f "$PF" ]; then
    # Build the new file next to the old one (same mode and owner), check grep really worked, and
    # only then swap it in: an error must never leave pf.conf empty or half written.
    cp -p "$PF" "$PF.before-vbsd-fw-removal"
    cp -p "$PF" "$PF.vbsd-fw-new"
    rc=0
    grep -v -E '^# vbsd-fw (begin|end) (nat|rdr|filter)[[:space:]]*$' "$PF.before-vbsd-fw-removal" > "$PF.vbsd-fw-new" || rc=$?
    if [ "$rc" -gt 1 ]; then
        rm -f "$PF.vbsd-fw-new"
        echo "could not remove the marker comments from $PF (grep failed); the file was not changed"
        exit 1
    fi
    mv -f "$PF.vbsd-fw-new" "$PF"
    echo "removed the vbsd-fw marker comments from $PF (copy kept as $PF.before-vbsd-fw-removal)"
fi

if [ "$PURGE" = yes ] && [ -d "$STATE" ]; then
    rm -rf "$STATE"
    echo "removed $STATE"
fi

echo
echo "vbsd-fw is removed. Left alone on purpose:"
echo "  - /etc/pf.conf: the rules vbsd-fw wrote are plain pf rules and keep working"
[ "$STRIP" = yes ] || echo "  - the # vbsd-fw begin/end comment lines in /etc/pf.conf (use --strip-markers to remove them)"
[ "$PURGE" = yes ] || echo "  - the backups of pf.conf in /var/db/vbsd-fw/backups (use --purge to remove them)"
echo "  - your settings in ~/.config/vbsd-fw (delete the folder if you want it gone)"
echo "  - the remote account and its authorized_keys line, if you made them (remove them by hand)"
