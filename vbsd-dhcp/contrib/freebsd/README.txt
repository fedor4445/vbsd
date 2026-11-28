vbsd-dhcp on your router
========================

What this installs (install.sh):
  /usr/local/bin/vbsd-dhcp             the program you run
  /usr/local/sbin/vbsd-dhcp-admin      the root helper: the only thing that changes Kea's files
  /usr/local/libexec/vbsd-dhcp-gate    the ssh gate for the remote account (below)
  /usr/local/etc/sudoers.d/vbsd-dhcp   lets ACCOUNT run the helper's verbs, nothing else

What vbsd-dhcp changes: the file it owns (subnets.json next to your Kea config), the one line in the
Kea config that includes it (the setup; E, eject, puts the plain form back), and, when you ask, the
list of interfaces Kea listens on. Every change is checked with Kea's own checker on a scratch copy
first, backed up in /var/db/vbsd-dhcp/backups, and put back if Kea refuses it. Your reservations
(vbsd-devices' files, or written inline) are never touched. If you uninstall vbsd-dhcp after an
eject, your Kea config is a plain Kea config.

Run it on the router
--------------------
  sudo sh contrib/freebsd/install.sh YOURACCOUNT
  vbsd-dhcp

Run it from another machine
---------------------------
vbsd-dhcp runs ssh and talks to the same helper on the router, for reads and for changes. Make a
dedicated account for it:

  pw useradd dhcpadmin -m -s /bin/sh -w no          # no password
  sudo sh contrib/freebsd/install.sh dhcpadmin      # its sudoers entry
  # in ~dhcpadmin/.ssh/authorized_keys, one line (the key made on your workstation):
  restrict,from="<your workstation>",command="/usr/local/libexec/vbsd-dhcp-gate" ssh-ed25519 AAAA... vbsd-dhcp

Then on the workstation:  vbsd-dhcp --host <router>     (add --user NAME if it is not dhcpadmin)
or put  host = "<router>"  in ~/.config/vbsd-dhcp/config.toml.

The gate passes on only the helper's own commands. Whoever holds that key can read the Kea config and
the lease file and change the subnets through this tool's forms, so keep the key private and keep
the from="..." restriction. A remote change has no rollback timer, because a DHCP change cannot cut
your ssh session; the helper puts the old file back when Kea refuses a new one.

Run it for a jail
-----------------
If Kea runs in a jail (any jail manager; only jls and jexec are used):
  sudo sh contrib/freebsd/install.sh YOURACCOUNT --jail NAME     # the jail must be running
  vbsd-dhcp --jail NAME                (or: --host <router> --jail NAME)
The helper is put into the jail by a process inside the jail, the name goes on
/usr/local/etc/vbsd-jails.allow, and sudoers gets exact entries for that jail only. To remove it
(press E to eject first):  sudo sh contrib/freebsd/uninstall.sh --jail NAME

Leaving safely
--------------
Press E (eject) in the program, then:
  sudo sh contrib/freebsd/uninstall.sh
Removes the programs, the gate and the sudoers file. It never changes Kea's files. It refuses
while the Kea config still includes the file vbsd-dhcp made (eject first). Remove the remote
account and its authorized_keys line by hand if you made them.
