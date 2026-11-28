vbsd-net on your router
=====================

What this installs (install.sh):
  /usr/local/bin/vbsd-net              the program you run
  /usr/local/sbin/vbsd-net-admin       the root helper: the only thing that changes /etc/rc.conf
  /usr/local/libexec/vbsd-net-gate     the ssh gate for the remote account (below)
  /usr/local/etc/sudoers.d/vbsd-net    lets ACCOUNT run the helper's verbs, nothing else

What vbsd-net changes: only the network lines of /etc/rc.conf (ifconfig_*, vlans_*, defaultrouter,
ipv6_defaultrouter, gateway_enable, ipv6_gateway_enable, rtadvd_*), always through `sysrc`, after a
backup in /var/db/vbsd-net/backups and a preview you confirm. Every other line is left as it is.
Those lines are ordinary FreeBSD settings: if you uninstall vbsd-net they stay valid and the box keeps
its network.

A change to a VLAN, or adding one, restarts its parent interface (a short flap of that interface and
its other VLANs); other changes restart only the interface they touch. Default routes are changed
with route(8) and forwarding with sysctl(8): the routing service is never restarted, because that
drops routes learned by DHCP.

Run it on the router
--------------------
  sudo sh contrib/freebsd/install.sh YOURACCOUNT
  vbsd-net --local

The first time on a fresh box press f (first setup): it walks every interface (role, IPv4, IPv6),
then default gateways and forwarding, shows exactly what will change, and ends with a list of
what is still missing (NAT and firewall rules, a DHCP server, DNS).

The rollback timer
------------------
When you change the network over an ssh session (or from another machine), the helper first starts
a separate rollback process, then applies the change. If you do not press y to keep it within the
time (60 seconds by default, guard_seconds in the config), or the connection is lost, that process
puts the old /etc/rc.conf back and restarts the affected interfaces by itself. It is independent of
your ssh session, so it still works when you are cut off. On a console there is no timer.
Limit: the timer covers a lost session, not a power cut during the window.

Run it from another machine
---------------------------
vbsd-net runs ssh and talks to the same helper on the router. Make a dedicated account for it:

  pw useradd netadmin -m -s /bin/sh -w no          # no password
  sudo sh contrib/freebsd/install.sh netadmin      # its sudoers entry
  # in ~netadmin/.ssh/authorized_keys, one line (the key made on your workstation):
  restrict,from="<your workstation>",command="/usr/local/libexec/vbsd-net-gate" ssh-ed25519 AAAA... vbsd-net

Then on the workstation:  vbsd-net --host <router>     (add --user NAME if it is not netadmin)

The gate passes on only the helper's own commands. Whoever holds that key can change the router's
network settings (only the variables above, always with the rollback timer), so keep the key private
and keep the from="..." restriction.

Run it for a jail
-----------------
For a vnet jail's own network settings (a vnet jail; any jail manager, only jls and jexec are used):
  sudo sh contrib/freebsd/install.sh YOURACCOUNT --jail NAME     # the jail must be running
  vbsd-net --jail NAME --local              (or: --host <router> --jail NAME)
The helper is put into the jail by a process inside the jail, the name goes on
/usr/local/etc/vbsd-jails.allow, and sudoers gets exact entries for that jail only. To remove it:
  sudo sh contrib/freebsd/uninstall.sh --jail NAME

Leaving safely
--------------
  sudo sh contrib/freebsd/uninstall.sh            removes the programs, the gate and the sudoers file
It never touches /etc/rc.conf, /etc/rc.conf.local or the backups (--purge removes the backups and
the state folder). It refuses while a rollback timer is waiting for a confirmation.
Remove the remote account and its authorized_keys line by hand if you made them.

What has not been tried
-----------------------
See the project README ("What it has not been tested on").
