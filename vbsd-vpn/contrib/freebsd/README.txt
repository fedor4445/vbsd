vbsd-vpn on your router
=======================

What this installs (install.sh):
  /usr/local/bin/vbsd-vpn              the program you run
  /usr/local/sbin/vbsd-vpn-admin       the root helper: the only thing that changes tunnel settings
  /usr/local/libexec/vbsd-vpn-gate     the ssh gate for the remote account (below)
  /usr/local/etc/sudoers.d/vbsd-vpn    lets ACCOUNT run the helper's verbs, nothing else

What vbsd-vpn changes, per tunnel interface (wg0, wg1, ...):
  /usr/local/etc/vbsd-vpn/wgN.conf     the tunnel's config and keys (root only, mode 0600)
  /etc/start_if.wgN                    three lines that load that config at boot
  rc.conf                              cloned_interfaces (only its own word), ifconfig_wgN,
                                       ifconfig_wgN_ipv6, ifconfig_wgN_descr
Each change is previewed, backed up in /var/db/vbsd-vpn/backups, applied live and checked, and
put back if any step fails. A config or a start_if file it did not write is never overwritten: the
interface is shown read-only. These are plain FreeBSD settings: if you uninstall vbsd-vpn the
tunnels stay and come back after a reboot.

Private keys are made on the router and never leave it: they are not shown on screen, not put in a
command line and not sent over ssh. Only public keys are shown.

Run it on the router
--------------------
  sudo sh contrib/freebsd/install.sh YOURACCOUNT
  vbsd-vpn --local

Nothing is changed until you press a and answer the questions. The firewall is not touched: open the
tunnel's udp port in pf yourself (vbsd-fw can do it) and turn on forwarding if peers should reach the
networks behind the router (vbsd-net can do it). vbsd-vpn warns when either is missing.

The rollback timer
------------------
When a change could cut your own connection (your ssh session arrives through the tunnel you are
editing), the helper first starts a separate rollback process, then applies the change. If you do
not press y to keep it within the time (60 seconds by default, guard_seconds in the config), or the
connection is lost, that process puts the old settings back by itself. Other changes need no timer.
Limit: the timer covers a lost session, not a power cut during the window.

Run it from another machine
---------------------------
vbsd-vpn runs ssh and talks to the same helper on the router. Make a dedicated account for it:

  pw useradd vpnadmin -m -s /bin/sh -w no          # no password
  sudo sh contrib/freebsd/install.sh vpnadmin      # its sudoers entry
  # in ~vpnadmin/.ssh/authorized_keys, one line (the key made on your workstation):
  restrict,from="<your workstation>",command="/usr/local/libexec/vbsd-vpn-gate" ssh-ed25519 AAAA... vbsd-vpn

Then on the workstation:  vbsd-vpn --host <router>     (add --user NAME if it is not vpnadmin)

The gate passes on only the helper's own commands. Whoever holds that key can change the router's
tunnel settings (only through this tool's forms), so keep the key private and keep the from="..."
restriction.

Run it for a jail
-----------------
For WireGuard interface that lives in a vnet jail (a vnet jail; any jail manager, only jls and jexec are used):
  sudo sh contrib/freebsd/install.sh YOURACCOUNT --jail NAME     # the jail must be running
  vbsd-vpn --jail NAME --local              (or: --host <router> --jail NAME)
The helper is put into the jail by a process inside the jail, the name goes on
/usr/local/etc/vbsd-jails.allow, and sudoers gets exact entries for that jail only. To remove it:
  sudo sh contrib/freebsd/uninstall.sh --jail NAME

Tailscale
---------
The Tailscale screen (key t) needs the tailscale package on the router: pkg install tailscale.
It runs through the same helper and the same sudoers file and gate (the new verbs are show-ts,
show-ts-prefs, ts-enable, ts-disable, ts-login-url, ts-login-key and ts-apply, which also takes
--guard for the rollback timer). The only rc.conf line
it writes is tailscaled_enable. An auth key travels on standard input only and is never stored.
Uninstall does not touch Tailscale: the service, its login and its settings stay as they are.

Leaving safely
--------------
  sudo sh contrib/freebsd/uninstall.sh [--purge]
Removes the programs, the gate and the sudoers file. The tunnels keep working: the keys and configs,
the start_if files and the rc.conf lines stay. --purge also removes the backups and the state
folder (the backups hold old configs and keys). It refuses while a rollback timer is waiting for a
confirmation. Remove the remote account and its authorized_keys line by hand if you made them.

What has not been tried
-----------------------
See the project README ("What has not been tested").
