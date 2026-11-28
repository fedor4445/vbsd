#!/bin/sh
# Sets up (up) or removes (down) what the vbsd-net remote captures need on the test VM:
#  - a restricted key (the gate) for the throwaway account `admin` to reach the account that vbsd-net is installed for
#  - an epair, a harmless virtual card to edit
# Usage: net-env.sh up|down [ACCOUNT]   (ACCOUNT: where vbsd-net is installed, default $HANDBOOK_ACCOUNT)
HOST=${HANDBOOK_HOST:?set HANDBOOK_HOST, see tools/README.md}
ACC=${2:-${HANDBOOK_ACCOUNT:?set HANDBOOK_ACCOUNT, see tools/README.md}}
case "$1" in
up)
ssh -o BatchMode=yes "$HOST" "sh -s" <<REMOTE
set -e
sudo -n -u admin sh -c 'mkdir -p ~/.ssh && chmod 700 ~/.ssh && [ -f ~/.ssh/handbook_key ] || ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/handbook_key'
PUB=\$(sudo -n cat /home/admin/.ssh/handbook_key.pub)
HOMEDIR=\$(eval echo ~$ACC)
touch \$HOMEDIR/.ssh/authorized_keys
grep -q "capture-handbook" \$HOMEDIR/.ssh/authorized_keys || printf 'restrict,from="127.0.0.1",command="/usr/local/libexec/vbsd-net-gate" %s capture-handbook\n' "\$PUB" >> \$HOMEDIR/.ssh/authorized_keys
sudo -n -u admin sh -c 'printf "Host router.example\n  HostName 127.0.0.1\n  HostKeyAlias router.example\n  User $ACC\n  IdentityFile ~/.ssh/handbook_key\n  IdentitiesOnly yes\n" > ~/.ssh/config; chmod 600 ~/.ssh/config; ssh-keyscan 127.0.0.1 2>/dev/null | sed "s/^127.0.0.1/router.example/" > ~/.ssh/known_hosts'
ifconfig epair0a >/dev/null 2>&1 || sudo -n ifconfig epair create >/dev/null
echo up
REMOTE
;;
down)
ssh -o BatchMode=yes "$HOST" "sh -s" <<REMOTE
HOMEDIR=\$(eval echo ~$ACC)
grep -v "capture-handbook" \$HOMEDIR/.ssh/authorized_keys > /tmp/ak.new && cat /tmp/ak.new > \$HOMEDIR/.ssh/authorized_keys; rm -f /tmp/ak.new
sudo -n rm -rf /home/admin/.ssh
sudo -n ifconfig epair0a destroy 2>/dev/null
echo down
REMOTE
;;
*) echo "usage: net-env.sh up|down [ACCOUNT]"; exit 2 ;;
esac
