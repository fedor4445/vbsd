vbsd-fw on your router
======================

What this installs (install.sh):
  /usr/local/bin/vbsd-fw              the program you run
  /usr/local/sbin/vbsd-fw-admin       the root helper: the only thing that changes /etc/pf.conf
  /usr/local/libexec/vbsd-fw-gate     the ssh gate for the remote account (below)
  /usr/local/etc/sudoers.d/vbsd-fw    lets ACCOUNT run the helper's verbs, nothing else

What vbsd-fw changes: only the lines between its own marker comments in /etc/pf.conf
("# vbsd-fw begin nat|rdr|filter" and "# vbsd-fw end ..."), after a backup in
/var/db/vbsd-fw/backups, a check of the whole new file with pfctl -nf, and a preview you confirm.
Every other byte of the file is left as it is. The rules are ordinary pf rules: if you uninstall
vbsd-fw they stay and pf keeps working.

Run it on the router
--------------------
  sudo sh contrib/freebsd/install.sh YOURACCOUNT
  vbsd-fw --local

The first time press p: the program shows pf.conf with line numbers and asks where each of the
three blocks goes. Nothing is added to pf.conf before that. pf must also be enabled at boot
(pf_enable="YES" in /etc/rc.conf); vbsd-fw tells you when it is not and never enables it itself.

The rollback timer
------------------
When you change the rules over an ssh session (or from another machine), the helper first starts a
separate rollback process, then applies the change. If you do not press y to keep it within the
time (60 seconds by default, guard_seconds in the config), or the connection is lost, that process
puts the old /etc/pf.conf back and loads it by itself. It is independent of your ssh session. On a
console there is no timer. Limit: the timer covers a lost session, not a power cut during the window.

Run it from another machine
---------------------------
vbsd-fw runs ssh and talks to the same helper on the router. Make a dedicated account for it:

  pw useradd fwadmin -m -s /bin/sh -w no           # no password
  sudo sh contrib/freebsd/install.sh fwadmin       # its sudoers entry
  # in ~fwadmin/.ssh/authorized_keys, one line (the key made on your workstation):
  restrict,from="<your workstation>",command="/usr/local/libexec/vbsd-fw-gate" ssh-ed25519 AAAA... vbsd-fw

Then on the workstation:  vbsd-fw --host <router>     (add --user NAME if it is not fwadmin)

The gate passes on only the helper's own commands. Whoever holds that key can change the router's
firewall rules (only through this tool's forms, always with the rollback timer), so keep the key
private and keep the from="..." restriction.

Run it for a jail
-----------------
For the pf rules of a vnet jail that runs pf (a vnet jail; any jail manager, only jls and jexec are used):
  sudo sh contrib/freebsd/install.sh YOURACCOUNT --jail NAME     # the jail must be running
  vbsd-fw --jail NAME --local              (or: --host <router> --jail NAME)
The helper is put into the jail by a process inside the jail, the name goes on
/usr/local/etc/vbsd-jails.allow, and sudoers gets exact entries for that jail only. To remove it:
  sudo sh contrib/freebsd/uninstall.sh --jail NAME

Leaving safely
--------------
  sudo sh contrib/freebsd/uninstall.sh [--strip-markers] [--purge]
Removes the programs, the gate and the sudoers file. It never changes a rule in /etc/pf.conf.
--strip-markers also removes the marker comment lines (a copy is kept as
/etc/pf.conf.before-vbsd-fw-removal); --purge removes the backups and the state folder. It refuses
while a rollback timer is waiting for a confirmation. Remove the remote account and its
authorized_keys line by hand if you made them.

What has not been tried
-----------------------
See the project README ("What has not been tested").
