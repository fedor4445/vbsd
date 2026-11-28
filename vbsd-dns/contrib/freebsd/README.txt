vbsd-dns on your router
=======================

What this installs (install.sh):
  /usr/local/bin/vbsd-dns              the program you run
  /usr/local/sbin/vbsd-dns-admin       the root helper: the only thing that changes the resolver's files
  /usr/local/libexec/vbsd-dns-gate     the ssh gate for the remote account (below)
  /usr/local/etc/sudoers.d/vbsd-dns    lets ACCOUNT run the helper's verbs, nothing else

What vbsd-dns changes: one file, /var/unbound/conf.d/vbsd-dns.conf, an ordinary drop-in of the
base system's resolver (local_unbound), which already reads every *.conf in that folder. Nothing
else is edited, so there is no setup step and no eject. Every change is checked with the resolver's
own checker on a scratch copy first, backed up in /var/db/vbsd-dns/backups, and put back if the
resolver does not accept it or stops answering. If you uninstall vbsd-dns, the file stays and the
resolver keeps working.

Run it on the router
--------------------
  sudo sh contrib/freebsd/install.sh YOURACCOUNT
  vbsd-dns

Run it from another machine
---------------------------
vbsd-dns runs ssh and talks to the same helper on the router, for reads and for changes. Make a
dedicated account for it:

  pw useradd dnsadmin -m -s /bin/sh -w no          # no password
  sudo sh contrib/freebsd/install.sh dnsadmin      # its sudoers entry
  # in ~dnsadmin/.ssh/authorized_keys, one line (the key made on your workstation):
  restrict,from="<your workstation>",command="/usr/local/libexec/vbsd-dns-gate" ssh-ed25519 AAAA... vbsd-dns

Then on the workstation:  vbsd-dns --host <router>     (add --user NAME if it is not dnsadmin)
or put  host = "<router>"  in ~/.config/vbsd-dns/config.toml.

The gate passes on only the helper's own commands. Whoever holds that key can read the resolver's
drop-in and forwarder file and the interface list, flush the cache, and change the settings through
this tool's forms, so keep the key private and keep the from="..." restriction. A remote change has
no rollback timer, because a DNS change cannot cut your ssh session; the helper puts the old file
back when the resolver refuses a new one or stops answering.

Run it for a jail
-----------------
If the resolver runs in a jail (any jail manager; only jls and jexec are used):
  sudo sh contrib/freebsd/install.sh YOURACCOUNT --jail NAME     # the jail must be running
  vbsd-dns --jail NAME                (or: --host <router> --jail NAME)
The helper is put into the jail by a process inside the jail, the name goes on
/usr/local/etc/vbsd-jails.allow, and sudoers gets exact entries for that jail only. To remove it:
  sudo sh contrib/freebsd/uninstall.sh --jail NAME

Leaving safely
--------------
  sudo sh contrib/freebsd/uninstall.sh
Removes the programs, the gate and the sudoers file. It never changes the resolver's files. Remove
the remote account and its authorized_keys line by hand if you made them.
