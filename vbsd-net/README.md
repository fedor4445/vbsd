# vbsd-net

A terminal UI to set up networking on a plain FreeBSD box that is meant to be a router: give each
network card a role (WAN, LAN, or a name you choose), set its IPv4 and IPv6 address (static, DHCP,
or router advertisements), add VLANs, set the default gateways and turn on forwarding. IPv6 is
treated like IPv4 everywhere.

It is part of vbsd, a FreeBSD router toolkit: small, independent tools for running a plain FreeBSD router. It edits only
the network lines of `/etc/rc.conf` (with `sysrc`) and nothing else, so nothing on your box depends
on it: uninstall it and the box keeps its network. NAT and firewall rules (vbsd-fw), the DHCP server (vbsd-dhcp, vbsd-devices) and the DNS resolver
(vbsd-dns) are other tools' business; the first-setup wizard ends with a list of what is still missing.

**The toolkit.** vbsd-net (interfaces and addresses), vbsd-fw (NAT and pf), vbsd-vpn (WireGuard and Tailscale), vbsd-dhcp (the DHCP server's subnets), vbsd-dns (the DNS resolver), vbsd-devices (reservations and local names), vbsd-ids (Suricata). Each works alone, runs on the router or from another machine over ssh, and can be removed without breaking the router; `vbsd-install` installs any of them.

**How it was made.** It was written with Claude through Claude Code. The author directed and tested
it but did not write the code by hand.

## Two ways to use it

| | On the router (`--local`) | From another machine (`--host`) |
|---|---|---|
| Where it runs | on the router | any machine that can ssh to the router |
| Reads | the files and commands directly | over ssh, through the same helper |
| Changes | through the root helper (sudo) | through the same helper, over ssh |
| Rollback timer | when you are connected over ssh | always |
| Needs on the router | `vbsd-net-admin` + a sudoers file | the same, plus a restricted ssh key (below) |

## What it will and will not touch

It writes only these `rc.conf` variables: `ifconfig_<if>` (the address, and after it any of `-rxcsum -txcsum -tso -lro`; a line with any other word stays read-only), `ifconfig_<if>_ipv6`, `_descr` (the role
label), aliases (read, never written), `vlans_<if>`, `defaultrouter`, `ipv6_defaultrouter`,
`gateway_enable`, `ipv6_gateway_enable`, `rtadvd_*`. Every other line of `rc.conf` is left as it is,
and a line it cannot model (a lagg, a bridge, odd flags) is shown read-only and never rewritten. The
helper never accepts raw text: it takes a list of `{name, value}` changes, checks every name and
value, and refuses anything outside those families.

Every change: a preview of exactly which lines change, a hash check that `rc.conf` is still the file
the preview was made from, a private backup, `sysrc`, then a restart of only what changed
(`service netif restart <if>`; a VLAN's settings restart its parent; default routes use `route` and
forwarding uses `sysctl`, because restarting the routing service would drop routes learned by DHCP),
then a check that the new address is really on the interface. If any step fails the old file is put
back.

## Finding your network cards

vbsd-net looks at the machine and says what each interface is. A card is told from a tunnel, a VLAN or
a loopback by its driver (`dev.<driver>.<unit>` exists for a real card); the hardware description,
bus, MAC, link and speed come from the driver, `ifconfig` and `netstat -rn`. Reading needs no extra
setup: the helper's read-only `show-hw` verb does it for remote use, a plain `sysctl` does it on the
router.

- **First setup (`f`)** opens with the cards found, the proposal for each and the reason, then walks the
  cards as before. The role field of a card with no role is prefilled with the proposal (WAN for the card
  the default route leaves through, else the only linked DHCP card; LAN for the other linked cards; no
  proposal for a card with no cable, and none at all when two cards are equally likely). A role you
  already set is never replaced. With one card the tool says a router needs a second one.
- **New cards**: the list is read again every 5 seconds on the router and 15 over ssh (`autodetect_seconds`
  in the config, `0` turns it off, `2` to `600` otherwise) while no form is open. A card that appears is
  marked `new card, not set up (f)` and announced in the status line; one that goes away is announced.
  Nothing is changed by this.
- The detail popup (`Enter`) names the card, its bus and its speed.

Proposals are only suggestions. Nothing is written until you confirm the preview, as for every change.

## The rollback timer

When you change the network over ssh (or from another machine), the helper first starts a separate
process, proves that it is running, and only then applies the change. If you do not press `y` to keep
the change within the time (60 seconds by default, `guard_seconds` in the config) or the connection
is lost, that process puts the old `rc.conf` back and restarts the affected interfaces by itself. It
does not depend on your ssh session. A change that could cut your own connection is flagged in the
preview and needs `y` twice. Limit: the timer covers a lost session, not a power cut during the
window.

## Install (on the router)

```
cargo build --release
sudo sh contrib/freebsd/install.sh ACCOUNT
vbsd-net --local
```

`ACCOUNT` is the unix account that runs vbsd-net, or the dedicated account that remote copies log in as.
The script checks first, keeps `*.prev` copies, and puts the old sudoers file back if the combined
sudoers files stop parsing. `contrib/freebsd/README.txt` explains the remote account and its
restricted key (`restrict,from="...",command="/usr/local/libexec/vbsd-net-gate"`); whoever holds that
key can change the router's network settings, so keep it private.

To leave: `sudo sh contrib/freebsd/uninstall.sh`. It removes the programs, the gate and the sudoers
file, never `rc.conf` or its backups, and refuses while a rollback timer is waiting.

## In a jail

`vbsd-net --jail NAME` (or `jail = "NAME"` in the config; add `--host` to reach it from another machine)
manages a vnet jail's own network settings: the root helper runs inside the jail, so the jail's own files are the ones that
change, and the host never reads or writes under the jail's folder. It needs a **vnet** jail (one with
its own network stack) and works with any jail manager, because it only uses `jls` and `jexec`.
Nothing changes for a person who does not use it.

```
sudo sh contrib/freebsd/install.sh ACCOUNT --jail NAME     # the jail must be running
sudo sh contrib/freebsd/uninstall.sh --jail NAME
```

`install.sh --jail` streams the helper into the jail through a process inside it, adds the name to
`/usr/local/etc/vbsd-jails.allow`, and gives sudoers exact entries for that jail only (through
`vbsd-net-jail`, a small root-owned script that checks the name, the allowlist, that the jail has its
own network stack, and the verb). If the jail's `/usr/local` is read-only, the install says so; put
the helper in the jail's template and write `NAME /path/to/helper` in the allowlist. Removing the
helper never changes what is inside the jail. A jail that shares the host's network stack is refused,
because the change would land on the host.

## Keys

`j`/`k` move, `Enter` details, `e` edit the interface (role, IPv4, IPv6), `a` advanced (the card's hardware offloads), `v` add a VLAN, `d` remove
the highlighted VLAN, `g` default gateways and forwarding, `f` first setup (walks every interface,
then routes and forwarding), `r` reload, `?` help, `q` quit. `vbsd-net --status [--json]` prints one
line for scripts and exits 1 when nothing could be read.

## What has been verified

On a FreeBSD 15.1 test VM (an `epair` and a VLAN over it, never the management interface), both on
the VM and from another machine over ssh with a restricted key whose sudo allows only the helper:
list and details, editing with the timer and keeping, an unconfirmed change rolled back by the
router, the ssh client killed with `kill -9` right after a change (rolled back), VLAN add, change and
remove, a file edited between preview and apply (refused), an override in `rc.conf.local` (shown and
warned about), the lockout warning, forwarding on and off, first setup, the gate refusing every other
command, and uninstall. The live run found and fixed real bugs that unit tests had missed (see
`docs/findings.md`).

## What has not been tested

- A real router: the VM has virtual NICs only. Real NIC drivers, a DHCP or PPPoE WAN being edited
  while in use, and a trunk carrying several VLANs have not been tried.
- DHCPv6 and prefix delegation (FreeBSD has no client in the base system; vbsd-net sets up router
  advertisements and says a client package is needed), and `rtadvd` advertising on a LAN (the edit
  exists in the library but no wizard offers it yet).
- Changing the IPv4 default route through the wizard (the `route` commands were checked directly,
  not through the wizard, so as not to cut the test VM off).
- A power cut during the rollback window, and `rc.conf.d`.
- Linux and other BSDs: not goals.

License: BSD-2-Clause.
