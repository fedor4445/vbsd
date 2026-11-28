# A router from scratch

This chapter puts the tools together in the order that works best, for a box that has just had FreeBSD
installed and is going to be your router. It uses made-up addresses from the documentation ranges: an
outside card `igb0` that gets its address from your provider, and an inside card `igb1` for the network
`192.0.2.0/24`. Replace the names with yours. Every step names the chapter that explains the screens.

## Before you start

- **Keep a way in that does not depend on the router working**: a keyboard and screen on the box, a serial
  console, or the hypervisor's console. The tools take care not to cut you off, but a router is the one machine
  you cannot fix over the network when the network is what you broke.
- Install FreeBSD, `sudo`, and the packages you will use (Kea for DHCP, Suricata if you want the IDS). The base
  system already has `pf`, `if_wg` and Unbound (`local_unbound`).
- Make an ordinary account for yourself and give it `sudo`. The tools run as that account and use `sudo` only
  for the small helper that changes files.
- Install the tools (chapter 2): `sh vbsd-install --apps net,fw,dhcp,dns,devices --account YOURNAME`. The
  installer builds each as you and runs only each tool's own install script as root.

## 1. The network cards: vbsd-net

Run `vbsd-net --local` and press `f` for the first-setup wizard. It looks at the cards and proposes roles: the card
the default route leaves through (or the only linked DHCP card) becomes **WAN**, the others that have a cable
become **LAN**. You confirm each role and give each card its address:

- `igb0` (WAN): `dhcp`, plus IPv6 `automatic`.
- `igb1` (LAN): static `192.0.2.1/24`, and an IPv6 prefix of your own if your provider gave you one.

The wizard then walks the default gateways and **forwarding** (also on the `g` screen): turn forwarding **on**. A router that
does not forward packets between its cards is just a computer with two cables. Changes to the card you are
connected over come with the 60 second timer (chapter 3); on the console you are not at risk, but keep to the
habit of pressing `y` only when the router is still reachable.

## 2. The firewall: vbsd-fw

Run `vbsd-fw --local`. If `pf` is not loaded in the kernel the tool says so (`kldload pf`, or `pf_enable="YES"` in
`/etc/rc.conf` and a reboot). Then:

1. Press `p` and **place** the three blocks, in the order `nat`, `rdr`, `filter`. The suggested line keeps pf's
   required order.
2. **NAT** (`a`, `n`): outside card `igb0`, source network `192.0.2.0/24`. This is what lets your devices use
   the internet through one outside address.
3. A **policy** (`a`, `b`): block what comes in from the outside, and allow what the router itself needs. On
   `igb0` block `in`; then add **allow rules** (`a`, `s`) for what you want reachable: `icmpv6` and `dhcp` on
   the outside card, and `ssh`, `dns`, `dhcp` and `icmp` on the inside card. The tool warns, in plain words, about the
   lockouts it knows (for instance blocking IPv6 input without allowing ICMPv6, which stops IPv6 working
   there).
4. Each change shows its preview and then the **Keep this change?** countdown. Press `y` again to keep it.

pf is not started by placing blocks. Enable it at boot with `pf_enable="YES"` in `/etc/rc.conf`; the tool tells you
while that is not set.

## 3. Handing out addresses: vbsd-dhcp (and vbsd-devices)

Install Kea (`pkg install kea`) and start from the sample config the package ships; the DHCPv4 server
itself is started with `keactrl start` (see the package's own notes for starting it at boot). Then:

- If you will also use `vbsd-devices` for reservations, open **`vbsd-devices` first and press `S`** (its setup),
  then do `vbsd-dhcp`'s. The order matters (chapter 9 explains why).
- Run `vbsd-dhcp` and press `S` to hand the subnet list to the tool (you see exactly what moves).
- On the Subnets screen press `a`: the tool suggests `192.0.2.0/24` from the address on `igb1`, with the router
  and DNS server `192.0.2.1` and a pool in the middle. Check it and save.
- On **Listening** add `igb1`. Without that, Kea is configured and silent.
- If Kea is not running yet the tool saves the checked file and says so; start Kea (`service kea start` or
  `keactrl start`) afterwards.

Plug in a device, or restart one: it should get an address from the pool, with `192.0.2.1` as gateway and DNS.
Then give the devices you care about fixed addresses in `vbsd-devices` (chapter 7): pin them (`p`) outside the
pool.

## 4. Names: vbsd-dns

Run `vbsd-dns`. In **Who may ask** add a listening address `192.0.2.1` (keep `127.0.0.1` too) and allow
`192.0.2.0/24`. In **Local names** add the things you will want by name: `nas.home.example`, `printer.home.example`.
If you want to send one domain somewhere special (an office network), add it under **Upstreams**. Add domains
you do not want answered under **Blocked**. Test from a device: the name resolves, and a blocked one answers
"no such name".

## 5. A VPN, if you want one: vbsd-vpn

`vbsd-vpn --local` creates the WireGuard interface and a peer for each phone or laptop and shows the config to paste
into the phone's app (the phone makes its own private key; the router never sees it). It does not change the
firewall: open the tunnel's UDP port on the outside card in `/etc/pf.conf` by hand, in a line **outside** the
blocks that `vbsd-fw` manages, and, if the phone should reach your inside network, make sure forwarding is on
(step 1). The tool warns about both.

## 6. Watching: vbsd-ids, if you run Suricata

Install Suricata, point it at your outside card, and run `vbsd-ids` to read the alerts and switch rules on and
off. It reads Suricata's logs and writes only the rule-selection lists (chapter 8).

## 7. Leave it alone and check it

- Reboot the router once, on purpose, with you at the console. Everything above lives in ordinary files, so it
  should come back by itself: addresses from `rc.conf`, rules from `pf.conf`, Kea and Unbound from their configs.
- Use the one-line status commands for a quick look from anywhere: `vbsd-net --local --status`, `vbsd-fw --local --status`, `vbsd-vpn --local --status`,
  `vbsd-dns --status`, `vbsd-dhcp --status`, `vbsd-devices --status`.
- From another computer, run any tool with `--host router` (chapter 3) instead of sitting at the console.

If a tool says "read-only", or a change is refused, chapter 12 lists the usual causes.
