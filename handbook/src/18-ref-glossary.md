# Glossary

**Allowed addresses** (WireGuard). The addresses a peer may send from and be sent to through the tunnel.

**Backup.** A private copy of a file made just before a tool replaces it, kept in `/var/db/vbsd-<tool>/backups`.

**Cache** (DNS). The resolver's memory of recent answers; a question answered from it is faster.

**CNAME.** A DNS record that makes one name an alias of another.

**Default gateway.** The router address a device sends traffic to when the destination is not on its own network.
On the router itself, the next hop towards the internet.

**DHCP.** The service that gives a device its address, gateway and name servers when it joins a network.

**DNS.** The service that turns names into addresses.

**eject.** Putting a tool's change back into your own config so that nothing refers to the tool any more (`E` in
`vbsd-dhcp` and `vbsd-devices`).

**Forwarding.** Letting a router pass packets from one of its networks to another. Off by default on FreeBSD.

**Gate.** The script that is the only thing the restricted ssh key may run on the router; it passes on a tool's
helper verbs and refuses everything else.

**Guard** (countdown). The process that undoes a change after a time unless you confirm it.

**Hash guard.** Before a change is written, the helper checks that the file is still exactly the one the preview
was made from, by its SHA-256; otherwise it refuses.

**Helper.** The small root program (`vbsd-<tool>-admin`) that accepts only a fixed list of verbs and does the
actual writing.

**Jail.** A FreeBSD container; a **vnet jail** has its own network stack.

**Kea.** The DHCP server from FreeBSD's packages.

**Lease.** A temporary address handed out by DHCP.

**MAC address.** The hardware address of a network card; DHCP reservations recognise a device by it.

**NAT.** Rewriting the source address of traffic leaving your network so that many devices share the router's outside
address.

**pf.** FreeBSD's packet filter: the firewall and NAT engine, configured in `/etc/pf.conf`.

**Pool.** The range of addresses a DHCP server may hand out on its own.

**Port forward** (rdr). Sending connections that arrive on the router's outside address to a machine inside.

**PTR (reverse name).** A DNS record that answers "which name does this address have?".

**Reservation.** A fixed address for one device (by MAC), kept in the DHCP server's configuration.

**Resolver.** The DNS program on your router that answers or forwards your devices' questions; here, Unbound.

**Role.** A label for what a network card is for: `WAN`, `LAN`, or a name you choose.

**Setup.** The one-time step in which a tool takes over a part of your config (`S`), always shown as a preview first.

**Subnet.** One network, written like `192.0.2.0/24`.

**sudoers.** The file that says who may run which command as root. The tools generate a minimal one.

**Upstream.** Another DNS server the resolver forwards questions to.

**VLAN.** A virtual network sharing a physical cable, marked by a number (`igb1.20` is VLAN 20 on `igb1`).

**WAN / LAN.** The outside network (towards the internet) and an inside network of your own.

**WireGuard.** A simple, fast VPN built into FreeBSD (`if_wg`).
