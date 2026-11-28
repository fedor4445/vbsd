# vbsd-dhcp: the DHCP server

## What it is for

Every device on your networks asks the router for an address, and the router's **DHCP server** answers. What it
answers is decided by a few settings per network: which addresses it may hand out, which gateway and name
servers the device should use, how long the address is good for. `vbsd-dhcp` shows those settings and lets you
change them through short guided steps, instead of editing Kea's configuration by hand.

It works with **Kea**, the DHCP server in FreeBSD's package collection. It handles the *networks*. The
*devices* inside them (a printer that must always get the same address) are `vbsd-devices`' business, and the
two never write the same file. This chapter covers DHCP for IPv4; DHCPv6 is not covered by the tool yet.

## A few ideas, once

- **Subnet.** One of your networks, written like `192.0.2.0/24`: all the addresses from `192.0.2.0` to
  `192.0.2.255`. Kea needs one entry per network it serves, with an `id` of its own.
- **Pool.** The range of addresses Kea may hand out on its own, for example `192.0.2.100 - 192.0.2.199`.
  Addresses outside the pool are for things with fixed addresses (the router, the printer).
- **Router (gateway).** The address a device sends traffic to when the destination is not on its own network.
  It is usually the router's own address on that network.
- **DNS servers.** Who a device asks for names. Usually the router again (see `vbsd-dns`).
- **Lease time.** How long a device may keep an address before it asks again. Short leases free addresses
  quickly; long ones survive a router restart better. One to a few hours is common for a home.
- **Listening.** Kea answers only on the network interfaces it is told to listen on. A subnet with no
  listening interface is configured but silent.

## A prepared example router

The screens in this chapter are the real `vbsd-dhcp` reading a made-up router from files: two networks, a few
devices, and some problems on purpose so that you can see what the warnings look like. Nothing on them is
applied; every change is only previewed. (The behaviour with real changes was checked on a test machine; see
"What has been verified" in the reference.)

## The overview

```text
{{#include ../captures/10-overview.txt}}
```

The top says which interfaces Kea listens on and whether `vbsd-dhcp` manages the subnet list. Under it each
subnet with how much of its pool is in use, counted from Kea's lease file. Under **Worth a look** are warnings
in plain words. In this example all three are true of the made-up router:

- a **reserved address is inside a pool** (the projector at `192.0.2.110`): Kea may give that address to another
  device before the projector asks for it, so keep reserved addresses outside the pools;
- the router has an address on the second network but **Kea does not listen there**, so that network gets no
  DHCP;
- the second subnet has **no DNS server** set, so devices there get none from it.

The same screen on a router whose subnets are still written inside Kea's own file offers the setup:

```text
{{#include ../captures/10-overview-new.txt}}
```

The keys: `Tab` and `1` to `3` change screen, `j` and `k` move, `g` and `G` jump, `a` adds, `e` or `Enter`
changes, `d` removes, `S` is the setup, `E` ejects, `u` undoes, `r` reads again, `?` is help, `q` quits.

## The setup, once

Kea's configuration keeps the list of subnets inside the main file, together with everything else. To change
one subnet without rewriting your whole file, `vbsd-dhcp` moves the list into a file of its own, `subnets.json`
next to the main config, and leaves a single line in its place that says "the subnets are in that file".
Press `S` to see exactly what will happen:

```text
{{#include ../captures/10-setup.txt}}
```

Lines starting with `-` leave the file, lines with `+` go in. Three things to know before you press `y`:

- **Comments written inside the moved subnet list are lost**, because after the move the list is data that
  the tool writes. Comments anywhere else in your file stay exactly as they were.
- **Reservations move with their subnet and are not changed.** They stay wherever they were: inline, or in
  the files `vbsd-devices` made.
- A **backup** of your config is kept first, and Kea's own checker looks at the result before anything is
  installed.

If your config uses something the tool does not manage (shared networks, an option with extra settings, a
list that comes from an include file it did not make), it says so and changes nothing. If you use `vbsd-devices`
too, run its setup **first**; the chapter on `vbsd-devices` explains why.

## Subnets

```text
{{#include ../captures/10-subnets.txt}}
```

Each row is a subnet: its number, the network, the pool, the router it hands out, how full the pool is and the
lease time. `Enter` or `e` opens the form for the highlighted subnet:

```text
{{#include ../captures/10-edit-form.txt}}
```

The eight fields are the network, one or more pools (several separated by commas), the router, the DNS servers,
the search domain, time servers (NTP), the lease time (`30m`, `2h`, `1d` or plain seconds) and, rarely, an
interface the subnet must be served on. Empty optional fields mean "not set". `Tab` and `Enter` move on, `Ctrl-U`
clears a field, `Esc` cancels. Every answer is checked as you finish the form and a wrong one is explained
(a pool outside the network, two pools that overlap, a router that is not an address).

After the last field you get a preview. Here the pool was changed to start at `192.0.2.20`:

```text
{{#include ../captures/10-edit-preview.txt}}
```

Only the changed lines are shown. The **warnings** use the new settings: the pool now covers three reserved
addresses, and the tool counts reservations by MAC address, by client identifier and by DUID alike. Changing
only the lease time looks like this:

```text
{{#include ../captures/10-edit-lease.txt}}
```

What `y` does, in order: refuses if the file changed since you looked at it, has Kea's own checker (`kea-dhcp4
-t`) check a scratch copy, keeps a backup, installs the new file, reloads Kea, and confirms Kea is still
running. If a step fails, the old file goes back and you are told why. On this router the example cannot apply,
which is why the capture is only a preview.

### What if Kea refuses?

Kea's checker prints a few warnings and, last, the error. The tool shows you **the error line**, for example:
"specified reservation '192.0.2.201' is not within the IPv4 subnet '192.0.4.0/24'", which is what you would see
if you moved a subnet to another network while its reservations stayed behind. The preview warns about that
case before you save. Nothing is changed when Kea refuses.

### What if Kea is stopped?

You can still save. The helper notices that Kea is not running, checks the file as usual, saves it, and the
screen says "Kea is not running, so nothing was loaded; the change takes effect when you start Kea". Starting
Kea reads the new file.

## Adding and removing a subnet

`a` opens the same form, filled in with a suggestion: the first address of your router that no subnet covers
yet becomes the network, the router and the DNS server, and the middle of the range becomes the pool.

```text
{{#include ../captures/10-add-form.txt}}
```

In this example the suggestion is the router's address on the *internet side* (`203.0.113.0/24`). That is a
suggestion, not advice: your outside network is not one to hand out addresses on. Replace the network with one
of your inside networks, or press `Esc`. The new subnet gets the next free number.

`d` removes the highlighted subnet after a preview:

```text
{{#include ../captures/10-remove-preview.txt}}
```

The subnet's reservations are **not deleted**: they stay in their file, unused, and come back into play if you
add the subnet again.

## Listening

```text
{{#include ../captures/10-listening.txt}}
```

The interfaces Kea answers on, with their addresses. `a` adds one, `d` stops listening on the highlighted one.
The suggestion is an interface that has an address inside one of your subnets and is not listened on yet:

```text
{{#include ../captures/10-listen-preview.txt}}
```

Only that one line of your main Kea config changes; every other byte stays. Two things Kea does that surprise
people: a reload does not make Kea notice an interface that was created *after* it started (a VLAN you made
later), so restart Kea once in that case; and a subnet with no interface to listen on is configured but never
answers.

## Undo

`u` puts back the previous version of what you are looking at: on the Subnets screen the subnet list, on the
other screens the main config. It asks first, and it goes through the same checks as any change:

```text
{{#include ../captures/10-undo.txt}}
```

Undo will not undo the setup or the eject by accident. If the newest backup is from before the setup, it says so
and you use `S` or `E` instead.

## Leaving

Press `E` (**eject**) to see the subnets written back inline in your Kea config and the include line removed:

```text
{{#include ../captures/10-eject.txt}}
```

After that the config is a plain Kea config and nothing refers to `vbsd-dhcp`. Then
`sudo sh contrib/freebsd/uninstall.sh` removes the programs; it refuses while your config still includes the
tool's file. `subnets.json` stays on disk (unused) and a later setup replaces it.

## From another machine, and in a jail

Everything here works from your own computer with `vbsd-dhcp --host router`, through the same restricted
helper over ssh. There is no countdown timer for DHCP changes, because a DHCP change cannot cut your ssh
session; the helper puts the old file back if Kea refuses a change. If Kea runs in a vnet jail, use
`--jail NAME`. `vbsd-dhcp --status` prints one line (subnets, leases, pools nearly full, warnings) for scripts.

## The keys

```text
{{#include ../captures/10-help.txt}}
```
