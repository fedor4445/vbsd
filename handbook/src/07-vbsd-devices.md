# vbsd-devices: DHCP and names

## What it is for

Every phone, TV and printer on your networks gets its address from the router's DHCP server. By default
that address can change from day to day, which is awkward for the things you need to find: a printer, a
file server, a thermostat. A **DHCP reservation** tells the server "this device (identified by its MAC
address) always gets this address". `vbsd-devices` shows everything on your networks in one list and lets
you add, pin, change and remove reservations through short guided steps, instead of editing Kea's
configuration by hand. Optionally it also keeps a local DNS name for each device.

It works with **Kea** (the DHCP server) and, if you want local names, **AdGuard Home**.

## A few ideas, once

- **MAC address.** The hardware address that identifies a device on the network. It is how a reservation
  recognises a device. (A phone with "private address" turned on may use a different MAC per network; give
  it a reservation for the MAC it uses on yours.)
- **Lease.** A temporary address handed out from the dynamic **pool** (a range such as
  `192.0.2.100 - 192.0.2.199`). It can change.
- **Reservation.** A fixed address for one MAC, kept in Kea's configuration. Put reserved addresses
  *outside* the pool so the server never hands them to someone else by mistake. The tool says when one is
  inside.
- **Subnet.** One of your networks, with its own address range and its own Kea settings (`subnet 1`,
  `subnet 20`).
- **Static.** A device that uses a fixed address but is not reserved: you see it on the network (in the
  neighbour table), but Kea knows nothing about it.

## A prepared example router

The screens in this chapter are the real `vbsd-devices` reading a made-up router from files: two subnets,
a few reserved devices, a few leases, and one unreserved device. Nothing on them is applied.

## The list

```text
{{#include ../captures/08-list.txt}}
```

One row per device, found by its MAC address, with its name, its full name, every address it uses, how it got
its address, when it was last seen and a description. In this example the first row is the router itself, which has a fixed address on each network. The tool reads
three things: the Kea configuration (with the files it includes), the lease file, and the router's
neighbour table, which shows everything currently on the wire, including devices with fixed addresses.
The **How** column says:

| | |
|---|---|
| `reserved` | has a reservation in Kea |
| `lease` | got a temporary address from the pool |
| `static` | seen on the network with an address of its own, not reserved |

**FQDN** is the name with your `domain` setting after it (`printer` becomes `printer.lan`); a name that already
has dots, such as a record in another domain, is shown as it is. It is the name the device would have in your
local DNS: with `names = "none"` (the default) no DNS record is made, so the column shows what the name would be,
not a name that already answers. **Description** is a note kept with the reservation, in Kea's own
`user-context` as `"comment"`. You write it in the add, pin and change steps (below); a comment you wrote in Kea
by hand shows up too. Devices without a reservation have none.

The keys: `j` and `k` move, `g` and `G` jump to the first and last, `/` filters (by name, full name, MAC,
address or description),
`Tab` moves to the next subnet and back to all (with one subnet chosen, the top line also shows its address pool, as below; the details popup shows it too), `Enter` shows details, `a` adds, `p` pins, `e` changes, `d`
removes, `w` wakes a device (see below), `t` is the tidy-up, `S` is the setup, `E` ejects, `r` reads everything again, `?` is help, `q` quits.

```text
{{#include ../captures/08-subnet.txt}}
```

The same list after `Tab`, with the first subnet chosen: the top line names it and gives its address pool, the
range Kea hands out from. Devices with a reservation can sit inside it or outside it (the printer and the NAS are outside; the projector is inside).

```text
{{#include ../captures/08-filter.txt}}
```

`Enter` shows what is known about a device:

```text
{{#include ../captures/08-detail.txt}}
```

## Wake a device

A machine that is switched off or asleep can often be switched on from the network with a **Wake-on-LAN**
packet. Move to the device and press `w`:

```text
{{#include ../captures/08-wake.txt}}
```

`y` sends one packet. The packet is a broadcast on the device's own network, so the tool picks the interface from
the device's Kea subnet: it sends from the router's own address in that subnet (and never from another network,
or out of the default route). It refuses a subnet the router has no address in, a subnet that has no broadcast
address (a /31 or /32), and a device that is in none of Kea's subnets. It changes no file, so there is no preview,
no backup and no countdown. The same key works from another machine over ssh.

What to know:

- **The tool cannot tell whether the device wakes.** It only sends. The device must be set up for it (the setting
  is usually called Wake on LAN or Power on by PCI-E/PME, in its BIOS or UEFI and in its network card's settings),
  and some devices wake only from a certain sleep state. Press `r` a little later to see whether it appeared.
- **The device must be in the list.** A reservation is always there. A device with only a lease is listed while its
  lease is in Kea's file, and a device with a fixed address only while the router's neighbour table still has it,
  which a sleeping device soon drops out of. To be able to wake a machine reliably, give it a reservation (`p`).
- **Only on the same network.** A wake-up is not routed. A device on another network is woken by sending from
  that network's interface, which is what the tool does, but a device behind a different router is out of reach.

## The setup, once

The first time, the tool offers a **setup** (`S`). It moves each subnet's reservations out of your main Kea
config into a file of their own, one per subnet, and leaves one include line per file in your config. From
then on the tool can add, change and remove reservations by rewriting only its own file, never your config.

```text
{{#include ../captures/08-setup.txt}}
```

It tells you plainly what is lost (comments inside the moved reservation lists), keeps a backup first,
reloads Kea, and undoes the change if Kea does not accept the result. `d` shows the exact change before you
decide. Everything outside those places stays as it was.

## Pin a device you can see

A device that is on the network with a fixed or leased address but is not reserved can be **pinned**: made
a reservation at the address it has. Move to it and press `p`:

```text
{{#include ../captures/08-pin-name.txt}}
```

Give it a one-word name (or leave empty), and the tool offers the address it already uses. The last question is a
description, a note kept with the reservation (leave it empty for none):

```text
{{#include ../captures/08-pin-description.txt}}
```

Then the preview:

```text
{{#include ../captures/08-pin-preview.txt}}
```

`Kea  +` means a line will be added to Kea's reservations. Pressing `y` writes the tool's file, checks the
result with Kea's own checker (`kea-dhcp4 -t`), reloads Kea, and checks the live configuration.

## Add a device

Press `a` for a device that is not on the network yet. Name, MAC, the address (the next free one outside
the pool is suggested), then a description. `Tab` in the MAC field picks from the devices that are on the network:

```text
{{#include ../captures/08-add-mac.txt}}
```

```text
{{#include ../captures/08-add-preview.txt}}
```

## Change and remove

`e` changes a device's name, address or description (the description starts as the one it has now; emptying it
removes the comment and leaves any other `user-context` keys you wrote alone). The preview says `~` for a changed reservation:

```text
{{#include ../captures/08-change-preview.txt}}
```

`d` removes it:

```text
{{#include ../captures/08-remove-preview.txt}}
```

Removing a reservation does not take the device off the network; it just goes back to leasing.

## Tidy-up

`t` lists problems found in your setup, in plain words. In the example, a reservation sits inside the pool:

```text
{{#include ../captures/08-tidy.txt}}
```

## Names (optional)

`names = "none"` (the default) makes no DNS records: the name you type is kept as the reservation's
`hostname` in Kea. `names = "adguard"` also adds a record `name.lan` for the device in AdGuard Home (only A
records; other records are never listed or touched), set in the tool's config file:

```toml
domain = "lan"            # added to names: printer -> printer.lan
names = "adguard"
adguard_url = "http://127.0.0.1:3000"
adguard_user = "admin"
adguard_password_file = "~/.config/vbsd-devices/adguard.pass"   # one line, mode 0600
```

A change that also touches DNS applies Kea first and, if the DNS step fails, undoes Kea and says which side
failed. Subnet numbers can be given names in a `[labels]` table, for example `10 = "Servers"`.

## Every change, in order

The same steps each time: the helper refuses if the file is not the one the preview was made from; it checks a
scratch copy with `kea-dhcp4 -t`; it keeps an owner-only backup in `/var/db/vbsd-devices/backups`; it installs
the new file atomically and reloads Kea; it checks the live configuration again; and if any step fails, the old
file goes back.

## From another machine, jails

```text
$ vbsd-devices --host router.example --user devadmin
```

It reads and changes everything through the same helper over ssh, through the restricted key and gate described
in [chapter 3](03-how-it-works.md). A remote change has **no rollback timer**: a reservation cannot cut your
session, and the helper puts the old file back when Kea refuses a new one. AdGuard Home, if used, is reached
directly over HTTP at `adguard_url`, so point that at the router.

If Kea and AdGuard Home run in a vnet jail, `vbsd-devices --jail NAME` manages them from the host.

`vbsd-devices --status` prints one line, such as `vbsd-devices: 14 seen, 6 reserved, 2 problems`
(`--json` for scripts), and exits 1 if nothing could be read.

## If something goes wrong

- **Kea did not accept the change.** The old file is back and the message says what Kea objected to.
- **The config changed under you.** The change is refused; start again.
- **A subnet has reservations the tool does not manage** (by client id, or without an IPv4 address). It will not
  touch that subnet.
- **You want out.** Press `E` (**eject**): the reservations move back inline in your Kea config and the include
  lines go away.

## Taking it away

Eject first (`E`), then `sh vbsd-install --uninstall --apps devices` (or the tool's own `uninstall.sh`). The
uninstaller refuses to run while an include line from this tool is still in your Kea config, never deletes the
files the tool made or the backups, and never touches Kea.

## What has not been tried

On a FreeBSD 15.1 test machine with Kea 3.2 and AdGuard Home 0.107. Not tried: a real router; Kea serving DHCP
from inside a jail; a Kea check that fails after a change on a real Kea (covered by unit tests with a fake);
DHCPv6, shared networks and reservations by client id; other Kea or AdGuard Home versions.
