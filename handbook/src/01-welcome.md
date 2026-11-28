# Welcome

## What this is

A router is an ordinary computer that does a few jobs well: it gives each network an address, hands
out addresses to your devices, translates between your home network and the internet, decides what
may come in, and carries your VPN. FreeBSD can do all of this with nothing but its own files and
tools. The trouble is that those files are easy to get wrong, and a mistake in the wrong one can lock
you out of the machine you are fixing.

vbsd is a FreeBSD router toolkit: small programs that make those jobs safer. Each one looks after one area:

| Tool | Looks after |
|---|---|
| `vbsd-net` | network cards: roles, IPv4 and IPv6 addresses, VLANs, default routes, forwarding |
| `vbsd-fw` | the firewall (`pf`): NAT, port forwards, a basic policy |
| `vbsd-vpn` | WireGuard tunnels, and the router's Tailscale connection |
| `vbsd-dhcp` | the DHCP server (Kea): which networks it serves, address pools, what clients are told |
| `vbsd-dns` | the DNS resolver (Unbound): who may ask, where it forwards, local names, blocked domains |
| `vbsd-devices` | the devices on your networks: DHCP reservations and local DNS names |
| `vbsd-ids` | Suricata: reading its alerts and switching rules on and off |

You can use one, a few, or all of them. They do not need each other.

## What they will not do

They are not a web interface, and they do not hide FreeBSD from you. They write the same plain files
and run the same commands you would: `/etc/rc.conf`, `/etc/pf.conf`, WireGuard config files, Kea's
config, Suricata's rule lists. Open those files afterwards and you will see ordinary, readable
settings.

That is deliberate. **Nothing on your router depends on the tools.** Take a tool away and the router
keeps working exactly as it was: the addresses, the firewall rules, the tunnels and the DHCP leases
are all still there, because they live in FreeBSD's own files. Chapter 2 shows how to remove them.

## The promises every tool keeps

1. **You see before it happens.** Every change starts with a preview of exactly which lines will
   change. Nothing is written until you confirm.
2. **It checks that the file is still the one you looked at.** For the tools that rewrite a
   configuration file (`vbsd-net`, `vbsd-fw`, `vbsd-vpn`, `vbsd-dhcp`, `vbsd-dns`, `vbsd-devices`), if something else changed the
   file between the preview and your confirmation, the change is refused and you start again.
3. **It keeps a backup** of what it is about to replace, so there is always something to go back to.
4. **It checks the result.** After a change, the tool asks the system whether the new settings are
   really in place, and if not it puts the old ones back.
5. **It cannot be talked into anything else.** The part that runs with root's rights is a separate
   small program that accepts only a fixed list of requests and checks every value. It never takes
   raw text to write into a file.
6. **Changes that could cut you off are guarded.** When you change the network, the firewall or a
   tunnel over an ssh connection, a separate timer undoes the change by itself unless you confirm in
   time. Chapter 3 explains how it works.
7. **Removing a tool leaves the router as it is.**

## Be honest about the limits

These tools were written for one home router and tested on a virtual machine running FreeBSD 15.1.
Each tool's chapter ends with a list of what has not been tried. Read it before you trust a tool with
a router that matters, and keep a way to reach the console in case something goes wrong.

## How they were made

They were written with Claude, an AI model, through Claude Code. The author directed the work and
tested every tool on a FreeBSD test machine, but did not write the code by hand. The tests, the live
checks and the notes of what was found along the way are in each tool's folder of the repository.

## How to read this book

If you are new to all this, read chapters 1 to 3 first, then the chapter for the area you want to set
up. Chapter 9 walks through building a small router from nothing, using the tools together. If you
already know your way around, jump to Part II for keys, files and options.

Screens in this book are real: they were captured from the programs running on a test machine, using
made-up names and the documentation address ranges (`192.0.2.0/24`, `198.51.100.0/24` and
`2001:db8::/32`).
