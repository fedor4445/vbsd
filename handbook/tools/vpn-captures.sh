#!/bin/sh
# Regenerates the captures for the vbsd-vpn chapter on the test VM (vbsd-vpn installed for the
# account `admin`). It builds a small made-up setup from nothing, one step at a time, so every
# screen is the real program. Needs: tools/capture.py's requirements (pexpect, pyte).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PYTHON:-python3}
HOST=${HANDBOOK_HOST:?set HANDBOOK_HOST, see tools/README.md}
SSHC=${HANDBOOK_SSH_CONNECTION:?set HANDBOOK_SSH_CONNECTION, see tools/README.md}
cap() { # NAME STEP...  (the TUI on the router, as admin, with an ssh session on the VM's own address)
    n=$1; shift
    "$PY" "$HERE/capture.py" --name "$n" --tty --cols 124 --rows 28 --shown "vbsd-vpn --local" \
        --cmd "sudo -n -u admin env SSH_CONNECTION=\"$SSHC\" vbsd-vpn --local" "$@"
}
vm() { ssh -o BatchMode=yes "$HOST" "$@"; }

echo "== clean slate"
vm 'sudo -n sh -c "service tailscaled onestop >/dev/null 2>&1; sysrc -x tailscaled_enable 2>/dev/null; rm -rf /var/db/tailscale /var/run/tailscale; ifconfig wg0 destroy 2>/dev/null; rm -rf /usr/local/etc/vbsd-vpn /etc/start_if.wg0 /var/db/vbsd-vpn; sysrc -x cloned_interfaces ifconfig_wg0 ifconfig_wg0_ipv6 ifconfig_wg0_descr 2>/dev/null; true"' >/dev/null
KEY=$(vm 'wg genkey | wg pubkey')

echo "== interfaces"
cap 04-empty
cap 04-add-iface-name a
cap 04-add-iface-preview a ENTER ENTER ENTER "fd00:77::1/64" ENTER "Phones" ENTER
cap 04-list a ENTER ENTER ENTER "fd00:77::1/64" ENTER "Phones" ENTER y WAIT=3
cap 04-iface-info i

echo "== peers"
cap 04-add-peer-key ENTER a "Phone" ENTER
cap 04-add-peer-preview ENTER a "Phone" ENTER "$KEY" ENTER ENTER ENTER 25 ENTER n
cap 04-peers ENTER a "Phone" ENTER "$KEY" ENTER ENTER ENTER 25 ENTER n y WAIT=3
cap 04-peer-detail ENTER ENTER
cap 04-client-config ENTER c
cap 04-config w
cap 04-status s

echo "== remote use: a restricted key for the account admin (the gate), the TUI run from 'another machine'"
vm 'sh -c "
  [ -f ~/.ssh/handbook_key ] || ssh-keygen -q -t ed25519 -N \"\" -f ~/.ssh/handbook_key
  PUB=\$(cat ~/.ssh/handbook_key.pub)
  sudo -n -u admin sh -c \"mkdir -p ~/.ssh && chmod 700 ~/.ssh && printf %s\\\\n \\\"restrict,from=\\\\\\\"127.0.0.1\\\\\\\",command=\\\\\\\"/usr/local/libexec/vbsd-vpn-gate\\\\\\\" \$PUB\\\" > ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys\"
  printf \"Host router.example\\n  HostName 127.0.0.1\\n  HostKeyAlias router.example\\n  User admin\\n  IdentityFile ~/.ssh/handbook_key\\n  IdentitiesOnly yes\\n\" > ~/.ssh/config; chmod 600 ~/.ssh/config
  grep -q \"^router.example \" ~/.ssh/known_hosts 2>/dev/null || ssh-keyscan 127.0.0.1 2>/dev/null | sed \"s/^127.0.0.1/router.example/\" >> ~/.ssh/known_hosts
"'
rcap() { # NAME STEP...  (run from "another machine")
    n=$1; shift
    "$PY" "$HERE/capture.py" --name "$n" --tty --cols 124 --rows 28 --shown "vbsd-vpn --host router.example --user admin" \
        --cmd 'vbsd-vpn --host router.example --user admin' --start-wait 5 "$@"
}
rcap 04-remote ENTER
# No countdown here on purpose: vbsd-vpn arms its timer only for a change that could cut the session.
# The countdown screen is captured from vbsd-net, which arms it for every remote change.

echo "== Tailscale (not logged in: the screens up to the login)"
cap 05-ts-notrunning t WAIT=2
cap 05-ts-enable t e
cap 05-ts-needs-login t e y WAIT=5
cap 05-ts-login-menu t e y WAIT=5 l
cap 05-ts-key-masked t e y WAIT=5 l k "tskey-auth-EXAMPLE-0123456789abcdef"
cap 05-ts-settings-refused t e y WAIT=5 p
cap 05-ts-help t e y WAIT=5 "?"
echo "== put the VM back"
cap 05-cleanup-ts t x y WAIT=4 >/dev/null
vm 'sudo -n sh -c "rm -rf /var/db/tailscale /var/run/tailscale; sysrc -x tailscaled_enable 2>/dev/null; ifconfig wg0 destroy 2>/dev/null; rm -rf /usr/local/etc/vbsd-vpn /etc/start_if.wg0 /var/db/vbsd-vpn /home/admin/.ssh; sysrc -x cloned_interfaces ifconfig_wg0 ifconfig_wg0_ipv6 ifconfig_wg0_descr 2>/dev/null; true"' >/dev/null
rm -f "$HERE/../captures/05-cleanup-ts.txt"
echo done
