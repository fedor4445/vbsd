vbsd-devices on your router
===========================

What this installs (install.sh):
  /usr/local/bin/vbsd-devices              the program you run
  /usr/local/sbin/vbsd-devices-admin       the root helper: the only thing that changes Kea's files
  /usr/local/libexec/vbsd-devices-gate     the ssh gate for the remote account (below)
  /usr/local/etc/sudoers.d/vbsd-devices    lets ACCOUNT run the helper's verbs, nothing else

What vbsd-devices changes: only the reservation files it owns (reservations-N.json next to your Kea
config) and, once, the include lines in the Kea config itself (the setup; a revert puts the plain
form back). Every change is checked with Kea's own checker on a scratch copy first, backed up in
/var/db/vbsd-devices/backups, and put back if Kea refuses it. Your Kea and AdGuard Home files are
plain files in their own formats: if you uninstall vbsd-devices they stay and keep working.

Run it on the router
--------------------
  sudo sh contrib/freebsd/install.sh YOURACCOUNT
  vbsd-devices

Run it from another machine
---------------------------
vbsd-devices runs ssh and talks to the same helper on the router, for reads and for changes. Make a
dedicated account for it:

  pw useradd devadmin -m -s /bin/sh -w no          # no password
  sudo sh contrib/freebsd/install.sh devadmin      # its sudoers entry
  # in ~devadmin/.ssh/authorized_keys, one line (the key made on your workstation):
  restrict,from="<your workstation>",command="/usr/local/libexec/vbsd-devices-gate" ssh-ed25519 AAAA... vbsd-devices

Then on the workstation:  vbsd-devices --host <router>     (add --user NAME if it is not devadmin)
or put  host = "<router>"  in ~/.config/vbsd-devices/config.toml.

The gate passes on only the helper's own commands. Whoever holds that key can read the Kea config,
the leases and the neighbour table and can change the reservations through this tool's forms, so
keep the key private and keep the from="..." restriction. A remote change has no rollback timer: a
reservation cannot cut your session, and the helper puts the old file back when Kea refuses a new
one.

AdGuard Home is not tunnelled: the program talks to its web interface directly, using adguard_url
and the password file from the config on the machine you run it on. Over --host, point adguard_url
at the router (http://<router>:3000) or open an ssh tunnel yourself. The last-seen memory stays on
the machine the program runs on.

Run it for a jail
-----------------
If Kea and AdGuard Home run in a jail (any jail manager; only jls and jexec are used):
  sudo sh contrib/freebsd/install.sh YOURACCOUNT --jail NAME     # the jail must be running
  vbsd-devices --jail NAME                (or: --host <router> --jail NAME)
The helper is put into the jail by a process inside the jail, the name goes on
/usr/local/etc/vbsd-jails.allow, and sudoers gets exact entries for that jail only. To remove it
(press E to eject first):  sudo sh contrib/freebsd/uninstall.sh --jail NAME

Leaving safely
--------------
Press E (eject) in the program if you used the setup, then:
  sudo sh contrib/freebsd/uninstall.sh [--purge]
Removes the programs, the gate and the sudoers file. It never changes Kea's files. It refuses
while the Kea config still includes a file vbsd-devices made (eject first). Remove the remote
account and its authorized_keys line by hand if you made them.
