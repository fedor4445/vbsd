# When something goes wrong

The tools are built so that a failed change leaves the old settings in place. This chapter lists what you may
see and what to do. Every tool keeps its backups in `/var/db/vbsd-<tool>/backups` (root-only); the reference
chapter on files lists everything else.

## "read-only" or "cannot change anything"

| What the screen says | Why | What to do |
|---|---|---|
| the helper is not installed | the tool found no `vbsd-<tool>-admin` or no sudo rule for you | run the tool's `contrib/freebsd/install.sh ACCOUNT` as root (chapter 2) |
| a file "was edited by hand" / "did not write" | the file the tool owns has a line it does not understand | it is shown read-only so your edit is not lost; fix the file by hand, or remove it and let the tool write a fresh one |
| "the subnets are not set up yet: press S" | `vbsd-dhcp` has not taken over the subnet list | press `S`, check the preview, `y` |
| "this config uses shared networks" (or an option with extra settings, or an include the tool did not make) | Kea features the tool does not manage | the tool changes nothing; edit that part of Kea's config by hand |
| "cannot reach the router" / "the router refused the key" | ssh from your computer | check the host name, the account, the key line in the router's `authorized_keys` and its `from=` address (chapter 3) |

## A change was refused

- **"the file changed since the preview was made"**: something else changed it while you looked. Press `r` and do
  it again. Nothing was written.
- **"Kea's own check refused the new file"** (or Unbound's, or pf's): the message ends with the checker's own reason.
  Fix what it names, for example a reservation that no longer fits the network you moved. Nothing was written.
- **"the system already forwards everything"** (`vbsd-dns`): Unbound ignores a second "everything" upstream. Forward
  particular domains, or change the system's forwarders.
- **"pf is not loaded in the kernel"** (`vbsd-fw`): load it with `kldload pf`, or set `pf_enable="YES"` and reboot.
- **"a rollback guard is already waiting for a confirmation"**: an earlier change is still in its countdown. Confirm
  or let it run out (up to the guard time), then try again.

- **"another change is still running (waited 30 s)"**: two tools tried to change the same file at once (for
  example `vbsd-net` and `vbsd-vpn` both write `rc.conf`, `vbsd-dhcp` and `vbsd-devices` both write the Kea
  config). They take turns through a lock file and wait at most 30 seconds. Wait for the other one to finish and
  try again.
- **`"root" is not a usable account name`**: `--user root` is refused on purpose; the tools never log in to the
  router as root. Use the restricted account the installer set up (chapter 2).

- **"the change did not take effect (igb0 still has rxcsum on)"** (`vbsd-net`, offloads): the card or its driver
  refused to switch that offload off (a virtual card such as an `epair` keeps receive checksums on). Nothing was
  kept: `rc.conf` is back as it was. Leave that flag to the driver.
- **A flag set back to "driver decides" is still off**: that is intended. Nothing switches it on at once; it
  follows the driver's choice the next time the system brings the card up (a reboot does it).
- **"the vbsd-net markers in sysctl.conf are damaged"**: the `# vbsd-net begin arp-log` / `end` lines of the ARP
  switch are not a pair. Nothing was changed. Fix `/etc/sysctl.conf` by hand (keep both lines or remove both),
  then try again.
- **The ARP switch says it could not read the state**: the helper on that router is older than the screen and does
  not know `show-arp-log`; reinstall `vbsd-net` there.
- **"states NOT dropped"** (`vbsd-fw`, `X`): `pfctl -F states` failed, usually because pf is not running.

- **"this router has no address in 192.0.2.0/24, so there is no interface to send on"** (`vbsd-devices`, `w`): the
  router has no address inside that Kea subnet, so a wake-up has nowhere to leave from. Nothing was sent. Give the
  router an address in that network (`vbsd-net`) or fix the subnet in Kea.
- **"a wake-up packet was sent" but the device stays off**: the tool cannot see the device. Check that Wake-on-LAN
  is switched on in its BIOS or UEFI and in its network card's settings, that it is in a sleep state that supports
  it, and that it is on the network of the interface the packet left from (the status line names it).

## The countdown and rollbacks

If you do not confirm a change that could cut you off, the router undoes it by itself when the time is up (60
seconds by default, `guard_seconds`). It also undoes it if your connection is lost. That is the safety net doing
its job, not a failure. If the change was right, make it again and press `y` twice in time.

## Kea

- **"Kea is not running, so nothing was loaded"**: the file was checked and saved; it takes effect when you start Kea
  (`service kea start`, or `keactrl start`).
- **A device gets no address**: check that Kea is running, that its subnet has a **pool**, that Kea **listens** on the
  inside card (`vbsd-dhcp`, Listening), and that `pf` lets DHCP in on that card (`vbsd-fw`, allow `dhcp`).
- **A new VLAN or card is not served**: a reload does not make Kea notice an interface that was created after it
  started. Restart Kea once.
- **A reload that Kea refuses at run time** cannot be seen from outside: Kea logs the reason and keeps running on
  the old settings. If a change "took" but nothing changed, read Kea's log (path in its own `loggers` section).
- **"1 reserved address(es) are inside a pool"**: move the reservation outside the pool, or shrink the pool.

## Unbound

- **Names do not resolve after a port or listening change**: the resolver restarts for those. Keep `127.0.0.1`
  in the listening list if the router uses its own resolver.
- **A local name does not answer**: check the zone is not "static" with the name missing, and that the network
  asking is in **Who may ask**.
- **Not manageable**: the tool supports the base system's `local_unbound`; its main config must include
  `/var/unbound/conf.d/*.conf`.

## pf

- **Locked out after a rule**: use the console. The previous `pf.conf` is in `/var/db/vbsd-fw/backups`; copy it
  back and run `pfctl -f /etc/pf.conf`. A rule you added that locks you out is the case the countdown is for;
  keep the console handy for the first firewall changes.
- **IPv6 stopped working on a card after a block**: the preview warned about ICMPv6; add the `icmpv6` allow rule.

## WireGuard and Tailscale

- **No handshake**: the UDP port must be open in `pf` on the outside card (the tool does not edit pf for you),
  the peer's public key and the endpoint must match, and for a phone behind NAT set a keepalive of 25.
- **Peers connect but cannot reach your inside network**: forwarding is off (`vbsd-net`, the routes screen) or
  the peer's allowed addresses do not include that network.
- **Tailscale settings refused**: they are offered only after login. Log in first (`l`).

## Suricata

- **Enabling a rule takes minutes**: the rules are rebuilt and reloaded live; Suricata keeps watching with the old
  rules until the reload. The rebuild goes on if your terminal closes; look again afterwards.
- **No alerts at all**: Suricata may be watching a different card than you think; the Settings screen lists the
  cards and says which one is watched.

## Taking a tool away

Every tool can be removed without breaking the router (`sudo sh contrib/freebsd/uninstall.sh`, chapter 2).
`vbsd-dhcp` and `vbsd-devices` ask you to press `E` (eject) first when your Kea config still includes a file they
made, so that you are left with a plain Kea config.

## Still stuck

Run the tool's `--status` and look at the file it names in the reference chapter on files; each is plain text. The
backups in `/var/db/vbsd-<tool>/backups` are plain copies of what was there before each change.
