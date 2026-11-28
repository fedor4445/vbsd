# vbsd-net spike findings (scratch FreeBSD 15.1-RELEASE-p6 VM, 2026-11-15)

All checks on an `epair` and a VLAN over it, plus temp files. The VM's management interface was never reconfigured; its `rc.conf` was restored byte-identical afterwards.

## sysrc
* `sysrc -f FILE name` reads; for an absent variable it prints `sysrc: unknown variable 'name'` and exits 1.
* `sysrc -f FILE name=value` edits the line in place and keeps comments, blank lines and every other variable; a new variable is appended; an old `'single quoted'` value is rewritten with double quotes only when it is changed.
* A variable assigned twice: reading returns the last one; setting changes the last one and leaves the earlier line.
* `sysrc -f FILE -x name` deletes; deleting an absent one exits 1.
* **A value containing `"` (and in general `$`, a backtick, a backslash or a newline) is written verbatim and produces a broken rc.conf** (`q="a"b$c"`: afterwards every sysrc call on the file fails with "Syntax error"). The helper must refuse such values before calling sysrc.

## Applying
* `ifconfig_<if>_descr="LAN-test"` is honoured: `ifconfig <if>` shows `description: LAN-test`.
* `vlans_<if>="10"` plus `ifconfig_<if>_10="inet ..."`: `service netif start <if>` creates `<if>.10` with its address (vlan 10 over the parent). `ifconfig_<if>_ipv6="inet6 <addr> prefixlen 64"` works.
* `service netif restart <if>` changed only that interface: the management interface kept its address and a continuous ping to the VM had 0% loss.
* **`service routing restart` flushed the VM's DHCP-learned default route** (`defaultrouter` was unset, so nothing re-added it). Recovered with `service dhclient restart vtnet0`. Consequence: never use `service routing restart`. Default routes are changed with `route` commands (`route -n add|change|delete default <gw>`, `route -6 ...`), and rc.conf is updated with `defaultrouter` / `ipv6_defaultrouter` so a reboot agrees. `route add/delete` of an ordinary route works as expected.
* Forwarding is set by `/etc/rc.d/routing` with `sysctl net.inet.ip.forwarding=` and `net.inet6.ip6.forwarding=` (both 0 by default): apply by running those two sysctls directly.
* `rtadvd` takes its interfaces from `rtadvd_interfaces`; `rtsold_flags` default `-a -i`; `ipv6_activate_all_interfaces` is read by `/etc/network.subr`. Defaults are in `/etc/defaults/rc.conf`.

## Guard and session
* A `daemon -f -p <pidfile> sh -c '...'` job survived `kill -9` of the ssh client that started it and finished its work. (A plain `sh -c "( ... ) &"` under sudo also survived, but `daemon` is the documented way and sets up its own session.)
* `SSH_CONNECTION="<client> <cport> <server> <sport>"`: the interface carrying the session is the one that owns the server address (field 3). `route -n get <client>` also names it.

## DHCPv6
* No DHCPv6 client in the base system. Packages exist: `dhcpcd` (dhcpcd-10.5.2) and `dhcp6` (dhcp6-20080615). Neither was installed; the detection paths `/usr/local/sbin/dhcpcd` and `/usr/local/sbin/dhcp6c` are NOT verified.

## Live verification on the scratch VM (2026-11-15)

Everything on an `epair` and a VLAN over it; the VM's management interface was never edited. Both
local (real TUI over `ssh -tt`) and remote (the program on the workstation, ssh to a restricted
account whose key runs the gate script and whose sudo allows only the helper verbs).

Bugs the live run found that the unit tests had missed, all fixed test-first:

1. **Guard ids are ten digits.** The id is the unix time; the helper, the transport and the gate
   accepted nine at most. The confirmation was refused and `guard-run` exited at once, so the change
   stayed applied with no guard running. Tests had used ids like `1000`.
2. **The guard was never proven alive.** `apply --guard` now refuses unless the guard process wrote
   its `armed-<id>` file (polled for up to three seconds); an unarmed guard stops the change.
3. **A restart does not remove what rc.conf no longer lists.** A replaced or removed static IPv6
   address and a removed description stayed on the interface, also after a rollback. They are now
   removed explicitly (`ifconfig <if> inet6 <addr> delete`, `ifconfig <if> -description`).
4. **`service netif restart <if>.<vid>` did not apply a VLAN's own settings** (and mangles epair
   names). A VLAN's settings are applied by restarting its parent; the verify step had caught the
   failure and rolled back correctly.
5. **One pid file for every guard**: a guard still winding down blocked the next change. One pid file
   per guard, and the guard now leaves as soon as a decision exists.
6. **A false lockout warning**: first setup raised it for the session interface although nothing on
   it changed. It now appears only when a surviving change touches that interface.

Facts established (besides the Task 1 spike): `sysrc` writes a value with a double quote or `$`
verbatim and breaks rc.conf (the helper refuses such values); `service routing restart` flushes a
DHCP-learned default route (never used); a detached `daemon -f -p` survives `kill -9` of the ssh
client that started it; OpenSSH takes the home directory from the user database, not `$HOME`, so a
test that needs its own ssh identity must use an ssh-agent; sshd temporarily refuses a source that
fails authentication repeatedly (it came back by itself within minutes).

# Live verification of jails (2026-11-16)

A real **vnet** jail on the scratch VM (base set from the release, an `epair` given to the jail, no host interface touched) and a second jail sharing the host's network stack. `install.sh ACCOUNT --jail NAME` refused the shared-stack jail ("has no network stack of its own"), put the helper into the vnet jail through a process inside it, listed it, and wrote exact sudoers entries; a jail that someone added to the allowlist by hand but that is not in sudoers was still refused (`sudo: a password is required`), and the wrapper itself refused it for having no vnet. With `--jail vj`, vbsd-vpn created `wg0` inside the jail (config 0600, `start_if` and rc.conf lines inside the jail; the host got none of them); an `apply --guard` through the wrapper rolled back after the window, and a confirmed one stayed; all state files were inside the jail. vbsd-net and vbsd-fw read the jail's own interfaces and settings (`--status`). `uninstall.sh --jail` removed only the helper, the allowlist line and the sudoers entries; the tunnel in the jail kept running.

Found only by running it, and fixed: the allowlist is shared, so removing a jail for one tool took it off the list for the others (it now stays while another tool's sudoers file still lists it); and a plain install computed a jail list of one space, so it installed the wrapper and printed a jail hint with no jail named.

Not covered: pf inside a jail (only the read-only status was checked), vbsd-net changes inside a jail, a jail with a read-only `/usr/local`.

# Found live, by the owner, 2026-11-16: a DHCP card came back with no address

Adding a VLAN on the card the session arrives on (`vtnet0`, DHCP) froze the session and the VM stayed
unreachable until it was rebooted. The rollback timer *did* fire (decision file `restored`, `rc.conf` back
to the old text) but the box had no IPv4 address afterwards.

Cause, reproduced on the VM with the exact step the tool runs: on FreeBSD 15.1 `service netif restart
vtnet0` brings a DHCP card back with only an IPv6 link-local address. Nothing starts `dhclient` again (the
system log shows `dhclient: My address was deleted, dhclient exiting` and no new client); that normally
happens on a link-up event, which restarting a virtual card never causes. `service dhclient start vtnet0` gets
the lease back in about a second, and answers with an error (rc 1) if a client is already running.

Fix: after `service netif restart IF`, for every restarted card (and its VLANs) whose configuration is DHCP,
run `service dhclient start IF`, tolerating failure. The rollback uses the same steps, so it recovers too.

Live check of the fix, the same scenario: the session survived the apply, the countdown ran, and when it
expired the old settings were put back with the address intact. A detached recovery net on the VM was armed
beforehand and was not needed.

Lesson: the earlier live tests used an `epair`, never the management interface, so this path (a restart of a
DHCP card) had never run. It still has not run on a physical card.
