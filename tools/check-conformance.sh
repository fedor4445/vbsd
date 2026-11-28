#!/bin/sh
# The tools of the toolkit share patterns that are copied, not shared as a crate. This fails if they drift:
#   1. nics.rs is byte-identical in net, fw and ids (check-nics.sh)
#   2. every tool accepts and refuses the same account names (through its print-sudoers)
#   3. the shared lock paths are the same constant in both tools that use them
# Run it from anywhere:  sh tools/check-conformance.sh
# It builds the debug binaries of the seven crates (cargo build, nothing is installed or run as root).
cd "$(dirname "$0")/.." || exit 2
fail=0

sh tools/check-nics.sh || fail=1

for r in vbsd-net vbsd-fw vbsd-vpn vbsd-devices vbsd-dns vbsd-dhcp vbsd-ids; do
    (cd "$r" && cargo build --quiet 2>/dev/null) || { echo "BUILD FAILED: $r"; exit 2; }
done

# The command that renders the sudoers file for NAME, per tool: it exits 0 only for a usable name.
accepts() { # tool name
    case "$1" in
        vbsd-ids) ./vbsd-ids/target/debug/vbsd-ids print-sudoers "$2" >/dev/null 2>&1 ;;
        *) "./$1/target/debug/$1-admin" print-sudoers "$2" >/dev/null 2>&1 ;;
    esac
}

NAMES='alice
net-admin
_svc
a.b
a-b
x1
root
ALL
ADMINS
A_1
A1
Alice
-x
1abc
a;b
a b
a,b
a:b
a/b
.hidden
a$b
a`b
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
user!
%wheel
+x'

ref=""
for t in vbsd-net vbsd-fw vbsd-vpn vbsd-devices vbsd-dns vbsd-dhcp vbsd-ids; do
    out=""
    for n in $NAMES; do
        if accepts "$t" "$n"; then out="$out Y"; else out="$out n"; fi
    done
    if [ -z "$ref" ]; then ref="$out"; reft="$t"; fi
    if [ "$out" != "$ref" ]; then
        echo "DIFFERENT account-name rules: $t vs $reft"
        echo "  $reft:$ref"
        echo "  $t:$out"
        fail=1
    fi
done
[ "$fail" = 0 ] && echo "account-name rules are the same in all seven tools"

lock() { grep -ho "$2: &str = \"[^\"]*\"" "$1/src/change.rs" 2>/dev/null; }
k1=$(lock vbsd-dhcp SHARED_KEA_LOCK); k2=$(lock vbsd-devices SHARED_KEA_LOCK)
if [ -n "$k1" ] && [ "$k1" = "$k2" ]; then echo "Kea lock path is the same in vbsd-dhcp and vbsd-devices"; else echo "Kea lock path DIFFERS or is missing: [$k1] [$k2]"; fail=1; fi
r1=$(lock vbsd-net SHARED_RC_LOCK); r2=$(lock vbsd-vpn SHARED_RC_LOCK)
if [ -n "$r1" ] && [ "$r1" = "$r2" ]; then echo "rc.conf lock path is the same in vbsd-net and vbsd-vpn"; else echo "rc.conf lock path DIFFERS or is missing: [$r1] [$r2]"; fail=1; fi

# 4. six tools share /usr/local/etc/vbsd-jails.allow: their install and uninstall code for it must agree
for kind in install uninstall; do
    ref=""
    for t in vbsd-net vbsd-fw vbsd-vpn vbsd-devices vbsd-dns vbsd-dhcp; do
        h=$(grep 'ALLOW' "$t/contrib/freebsd/$kind.sh" | sed 's/vbsd-[a-z]*/T/g' | cksum)
        [ -z "$ref" ] && { ref="$h"; reft="$t"; }
        [ "$h" = "$ref" ] || { echo "DIFFERENT jails.allow handling in $kind.sh: $t vs $reft"; fail=1; }
    done
done
[ "$fail" = 0 ] && echo "jails.allow handling is the same in the six install and uninstall scripts"

# 5. every tool has a why.txt with the four headings the chooser shows
for t in vbsd-net vbsd-fw vbsd-vpn vbsd-dhcp vbsd-dns vbsd-devices vbsd-ids; do
    for head in "Why:" "Needs:" "Adds:" "Removing:"; do
        [ "$(grep -c "^$head" "$t/contrib/why.txt" 2>/dev/null)" = 1 ] || { echo "$t/contrib/why.txt: needs exactly one '$head' line"; fail=1; }
    done
done
[ "$fail" = 0 ] && echo "every tool has contrib/why.txt with its four headings"

exit $fail
