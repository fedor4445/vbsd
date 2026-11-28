# vbsd-net: interfaces and addresses

## What it is for

A router needs to know which network card faces the internet (the **WAN**), which ones serve your own
networks (the **LAN**s), what address each one has, and where to send traffic it does not know (the
**default gateway**). On FreeBSD those facts live in `/etc/rc.conf`. `vbsd-net` is a guided way to set
them, and it edits only the network lines of that file, nothing else.

## A few ideas, once

- **Role.** A short label you give a card: `WAN`, `LAN`, `IoT`, `Guests`. It is a note for you (kept in
  `rc.conf` as `ifconfig_<card>_descr`); it does not change how the card behaves.
- **Address, IPv4 and IPv6.** Each card can get an address three ways: a **static** one you type, **DHCP**
  (the card asks the network for one, as your WAN usually does), or, for IPv6, **automatic** (router
  advertisements: the card works its address out from what the network announces). `DHCPv6` is also
  offered, but FreeBSD does not ship a DHCPv6 client, so you must install one.
- **VLAN.** A way to carry several separate networks over one cable. You give each a number (1 to 4094); it
  appears as a virtual card named like its parent and its number, `igb1.20`.
- **Default gateway.** The address traffic is sent to when its destination is not on one of your networks.
  If a card uses DHCP it usually learns the gateway by itself, so you leave this empty.
- **Forwarding.** Whether the router passes traffic *between* its networks. A router needs it on. It is a
  separate switch for IPv4 and IPv6.

## A prepared example router

The screens in this chapter show a router with three network cards, which the small test machine used for
the rest of this book does not have. They are the real `vbsd-net`, reading a made-up router from files (a
WAN card, a LAN card with a VLAN, and a spare card with no cable), so that you can see a realistic list.
Nothing on them is applied. The screen that shows a change being applied and undone is in
[chapter 3](03-how-it-works.md), and was captured on a real machine.

## The list

```text
{{#include ../captures/06-list.txt}}
```

One line per network card or VLAN: the role, the IPv4 and IPv6 address (with what the live system really
has in brackets for DHCP and automatic), the link, and a note. `your connection` marks the card your
current ssh session arrives on, which matters when you change it. `not in rc.conf` is a card that exists
but has no settings yet.

The keys: `j` and `k` move, `Enter` shows details, `e` edits a card, `a` opens its advanced settings (hardware offloads), `A` the settings of the whole box, `v` adds a VLAN on it, `d` removes
the highlighted VLAN, `g` sets gateways and forwarding, `f` is the first-setup walk, `r` reads everything
again, `?` is help, `q` quits.

`Enter` opens the details of a card, including what the driver says it is:

```text
{{#include ../captures/06-detail.txt}}
```

The `Card`, `Speed` and `MAC` lines come from the card itself, and the lines under `In rc.conf` are exactly
what `vbsd-net` would edit.

## Finding your cards

`vbsd-net` tells a real network card from a tunnel, a VLAN or the loopback by whether the card's driver is
registered, and reads its hardware name, bus, link and speed from the system. Nothing is written by looking.
The list is read again every five seconds on the router (every fifteen over ssh) while no form is open: a
card you plug in appears marked `new card, not set up (f)` and the status line says so; a card that
disappears is announced. Set `autodetect_seconds` in the tool's config file to change the interval, or to `0`
to turn it off.

## First setup

On a router with no setup yet, press `f`. It opens with what was found:

```text
{{#include ../captures/06-first-summary.txt}}
```

For each physical card it proposes a role and says nothing it cannot back up:

- **WAN** goes to the card the default route leaves through; with no default route yet, to the only card that
  has a link and asks for an address by DHCP.
- **LAN** goes to the other cards that have a link.
- A card with **no cable** gets no proposal. When two cards are equally likely to be the WAN, none is
  proposed and you choose.
- With a single card, the tool says a router needs a second one (or a VLAN on this one).

These are suggestions. Press `Enter` to walk through the cards one at a time. Each card's role field is
already filled in with the proposal, and the reason is shown under it:

```text
{{#include ../captures/06-first-role.txt}}
```

A role you set earlier is never replaced by a proposal. Then, for each card, the IPv4 and IPv6 choices, and
at the end the default gateways and forwarding. Every card's changes are gathered into one preview and you
confirm once. The walk ends with a short list of what is still missing for a working router (NAT and
firewall rules, a DHCP server), which are the jobs of the other tools in this book.

## Change a card

Press `e`. The questions are the role, IPv4 (`n` none, `d` DHCP, `s` static) and IPv6 (`n` none, `a`
automatic, `h` DHCPv6, `s` static); a static choice asks for the address with its prefix length, like
`10.20.0.1/24`. Then the preview. Giving the spare card a role and an address:

```text
{{#include ../captures/06-edit-static.txt}}
```

Only the lines that change are shown. `y` applies, `Esc` cancels. The tool will not take an address that
overlaps another card's network without telling you.

**What it changed.** `rc.conf` only, through `sysrc`: `ifconfig_<card>`, `ifconfig_<card>_ipv6`,
`ifconfig_<card>_descr`, and, for VLANs, `vlans_<card>`. A line it cannot model (a lagg, a bridge, odd flags)
is shown `read-only (custom line)` and never rewritten.

### Changing the card your connection uses

If the card you edit is the one carrying your own ssh session, the preview says so:

```text
{{#include ../captures/06-edit-lockout.txt}}
```

You have to press `y` twice to go on, and the rollback timer from [chapter 3](03-how-it-works.md) protects
you: if you do not confirm in time, the router puts the old settings back and restarts the card. That path
includes cards that use DHCP, whose lease the tool brings back after the restart.

## VLANs

Press `v` on the parent card. It asks for the VLAN number, a role, and the addresses, then shows the
preview:

```text
{{#include ../captures/06-vlan-preview.txt}}
```

Adding a VLAN restarts its parent card, which is why the warning appears when the parent carries your
connection. `d` on a VLAN removes it (with a preview of the lines that go).

## Gateways and forwarding

Press `g`. First the default gateway for each family, then the forwarding switches:

```text
{{#include ../captures/06-gateways.txt}}
```

```text
{{#include ../captures/06-forwarding.txt}}
```

Gateways are changed with `route`, not by restarting the routing service, so a route learned by DHCP is not
lost. Forwarding is changed with `sysctl` and written to `rc.conf` as `gateway_enable` and
`ipv6_gateway_enable`.

## Advanced: hardware offloads

A network card can do some work itself: add and check checksums, cut a large send into packets (TCP
segmentation, `tso`) and join received packets into large ones (large receive, `lro`). On a box that forwards
traffic between networks, `tso` and `lro` are normally best off, and some cards and virtual machines need the
checksum offloads off too. Highlight a card and press `a`:

```text
{{#include ../captures/06-advanced.txt}}
```

`offered` is what the driver can do and `on now` is what is on right now. Keys `1` to `4` switch one setting
between **driver decides** (nothing is written, the default) and **OFF**; a flag the card does not offer cannot
be switched off, and the screen says so. `Enter` shows the preview:

```text
{{#include ../captures/06-advanced-preview.txt}}
```

The settings are written after the address in the card's own line, for example
`ifconfig_igb0="DHCP -tso -lro"`. The two checksum settings are written with their IPv6 twins (`-rxcsum
-rxcsum6`), because `-rxcsum` alone leaves IPv6 checksums on. The change is applied with `ifconfig` on the card
itself: the card is not restarted, so addresses and your connection stay up, and the rollback timer covers it
like any other change. The tool checks afterwards that the card really has the flag off, and undoes the change
if it does not. A virtual card may refuse (an `epair` keeps receive checksums on), and then nothing is kept.

Two things to know. Setting a flag back to **driver decides** removes it from the line but does not switch it on
at once: there is no `ifconfig` word for "the driver's choice", and switching on by guesswork could turn on what
the driver keeps off on purpose. The card keeps its present state until the system next brings it up (a
reboot does it), and the preview says so. An undo is exact: it switches on again only the flags that were on
before the change. A line with any other word in it (`mtu`, `media`, `up`) is still shown read-only and never
rewritten.

## Advanced: the whole box

`A` opens the settings that belong to the box and not to one card:

```text
{{#include ../captures/06-global.txt}}
```

- **The IPv6 picture.** What this tool knows about IPv6: whether forwarding is on, the IPv6 default route, and
  which cards have IPv6 in `rc.conf`. The firewall's IPv6 rules belong to `vbsd-fw` (the default form has an
  IPv4/IPv6 letter), and the tools do not read each other's files, so a mismatch between the two (forwarding on
  but the firewall blocking IPv6, or the reverse) is something you check yourself in both.
- **Which family comes first.** `1` automatic (the system's own order, the default), `2` IPv4 first, `3` IPv6
  first. It orders the address choices of the **router's own** connections (its own downloads and lookups); it
  does not change what your clients do. It is the `ip6addrctl_policy` line of `rc.conf`, previewed and applied like
  any change (the system is told with `service ip6addrctl restart`), and "automatic" removes the line. A value
  you wrote yourself that is none of these three is shown and left alone.

```text
{{#include ../captures/06-global-preview.txt}}
```

- **ARP messages in the kernel log.** FreeBSD logs a moved MAC address, a changed permanent entry and ARP from
  the wrong interface; on a busy segment that fills the log. `l` switches all three off or on. It takes effect at
  once and survives a reboot: "off" writes three `sysctl` lines between `# vbsd-net begin arp-log` and
  `# vbsd-net end arp-log` at the end of `/etc/sysctl.conf` (nothing else in the file is touched), and "on"
  removes that block, which puts the system's own default back. The lines stay if you remove the tool. There is
  no preview and no rollback timer for this one: it cannot cut a connection, and `l` again undoes it.

## Help

```text
{{#include ../captures/06-help.txt}}
```

## Using it from another machine

```text
$ vbsd-net --host router.example --user netadmin
```

Everything above works the same, with the rollback timer on for **every** change you make this way.
Setup of the restricted account is in [chapter 3](03-how-it-works.md). `vbsd-net --status` prints one line for
scripts and exits with 1 if nothing could be read.

## In a jail

`vbsd-net --jail NAME` manages the network settings of a vnet jail from the host. A jail that shares the
host's network stack is refused (the change would land on the host).

## If something goes wrong

- **A change failed.** The tool puts the old `rc.conf` back and restarts what it had changed; it says so.
- **You lost your connection.** Wait for the timer (60 seconds by default). If you are on the console,
  `vbsd-net-admin restore` puts the newest backup back. If another tool (or you, by hand) changed `rc.conf`
  after that change, `restore` and the timer put back only the lines the change had touched and leave the
  other changes alone; if one of them cannot be put back safely, it says so and leaves `rc.conf` as it is.
  A change that failed and was undone leaves no backup behind, so `restore` never "restores" nothing.
- **`rc.conf` was edited by hand between the preview and your `y`.** The change is refused and nothing is
  written; start again.
- **A line is in `rc.conf.local`.** That file overrides `rc.conf`; the tool shows it and warns.
- **A card is `read-only (custom line)`.** Its setting is not one of the forms this tool writes. Edit it by hand.

## Taking it away

`sh vbsd-install --uninstall --apps net` removes the programs, the gate and the sudoers file. It never changes
`rc.conf` or its backups. The tool's own `uninstall.sh` refuses while a rollback timer is waiting.

## What has not been tried

On a FreeBSD 15.1 test machine with virtual cards only (the hardware offloads were switched off and undone on
its virtio card, with the rollback timer expiring once and a restore by hand once). Not tried: real card drivers
(so no real card has had its offloads changed); a DHCP or PPPoE WAN
changed while in use; a trunk carrying several VLANs; DHCPv6 and prefix delegation; changing the IPv4 default
route through the guided form; a power cut during the rollback window.
