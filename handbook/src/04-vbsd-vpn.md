# vbsd-vpn: WireGuard and Tailscale

## What it is for

A VPN lets a device that is somewhere else (your phone on a cafe's wifi, a laptop on a trip, another
house) talk to your router as if it were at home, through an encrypted tunnel. `vbsd-vpn` sets up the
router's end of that, two ways:

- **WireGuard** tunnels, which the router hosts itself. FreeBSD has WireGuard built in, so nothing
  needs installing. This is the main part of the tool.
- **Tailscale**, if you use it: the screen shows the router's connection, switches the service on and
  off, logs it in, and changes its settings. It needs the `tailscale` package.

It looks after the tunnels only. It does not open the firewall port or turn on routing; it tells you
when those are missing and which tool does them (`vbsd-fw` and `vbsd-net`).

## A few ideas, once

You will meet these words on the screens.

- **Tunnel interface.** A virtual network card, `wg0`, `wg1`, and so on. Each one has a listening
  port (udp 51820 by default), an address inside the tunnel, and its own key pair.
- **Key pair.** A private key that never leaves the router and a public key you give to the devices.
  `vbsd-vpn` makes the private key on the router and never shows it, never sends it anywhere, and keeps
  it in a file only root can read. You only ever see public keys.
- **Peer.** One device allowed to connect: a phone, a laptop, another router. You identify it by its
  *public* key, which its WireGuard app shows. (Its private key stays on the device; the tool never
  asks for it.)
- **Allowed addresses.** The addresses a peer may use inside the tunnel, usually one address for a phone
  (`10.77.0.2/32` and `fd00:77::2/128`, the IPv4 and IPv6 flavours). The router sends anything for those
  addresses down that peer's tunnel, and drops tunnel traffic that claims another address.
- **Endpoint.** Where the router can reach a peer, only needed when the router must start the
  connection (a link to another site). A phone connects *to* you, so it has none.
- **Keepalive.** A small message every few seconds (25 is the usual choice) so a phone behind a home
  router's NAT stays reachable.
- **Tunnel network.** The private range the tunnel's addresses come from, such as `10.77.0.0/24` and
  `fd00:77::/64`. Pick one that none of your real networks uses.

## Before you start

Two things outside this tool decide whether a tunnel is actually usable:

1. **The firewall must let the tunnel's udp port in** (51820 unless you changed it). `vbsd-fw` can add
   that rule.
2. **Forwarding must be on** if peers should reach the networks behind the router and not only the
   router itself. `vbsd-net` can turn it on.

`vbsd-vpn` checks both and warns you in the preview, as you will see below.

## The screen

Start it on the router with `vbsd-vpn --local` (see [How the tools work](03-how-it-works.md) for using
it from another machine). With no tunnel of its own yet, the list looks like this:

```text
{{#include ../captures/04-empty.txt}}
```

This test machine already has two tunnels somebody made by hand, `wg1` and `wg2`. They are listed so
you can see them, but marked **read-only**, with the reason underneath: `vbsd-vpn` edits only files it
wrote itself, and never overwrites a configuration it did not make. That is the rule for every tool in
this book.

The keys on the list: `j` and `k` move, `Enter` opens an interface's peers, `i` shows details, `a` adds an
interface, `e` changes its address, `x` removes it, `w` shows its config (keys hidden), `s` shows its
status, `r` reads everything again, `?` shows help, `q` quits.

## Create a tunnel interface

Press `a`. The tool asks one question at a time and fills in sensible answers:

```text
{{#include ../captures/04-add-iface-name.txt}}
```

The name is the next free `wgN`. Then the port (the next free one starting at 51820), an IPv4 address
for the router inside the tunnel (an unused private network is suggested), an optional IPv6 address
(like `fd00:77::1/64`), and a short label such as `Phones`. Then it shows exactly what will change:

```text
{{#include ../captures/04-add-iface-preview.txt}}
```

Read this before you press `y`. Notice:

- The private key is `(hidden)`: it is made on the router when you apply, and you never see it.
- Three kinds of things change: the tunnel's config file, a three-line `/etc/start_if.wg0` that loads it
  when the machine starts, and a few lines in `rc.conf`.
- Nothing has happened yet. `Esc` or `n` and nothing is written.

Press `y` and the interface exists, is up, and will come back after a reboot:

```text
{{#include ../captures/04-list.txt}}
```

**What it changed**

| Where | What |
|---|---|
| `/usr/local/etc/vbsd-vpn/wg0.conf` | the tunnel's config and its private key (root only, mode 0600) |
| `/etc/start_if.wg0` | loads that config at boot (marked as the tool's) |
| `/etc/rc.conf` | `cloned_interfaces`, `ifconfig_wg0`, `ifconfig_wg0_ipv6`, `ifconfig_wg0_descr` |

Press `i` for the details of an interface, including its public key:

```text
{{#include ../captures/04-iface-info.txt}}
```

## Add a peer (a phone)

On the phone, install the WireGuard app and create an empty tunnel; the app makes the phone's key pair
and shows its **public key**. Open the interface (`Enter`) and press `a`:

```text
{{#include ../captures/04-add-peer-key.txt}}
```

Paste the public key. (A public key is 44 characters ending in `=`; the tool refuses anything else.) The
other questions are a name for the device, the addresses it gets (the next free ones are filled in), an
endpoint (leave empty for a phone), a keepalive (25 is good for a phone), and whether to make an extra
preshared key on the router. Then the preview:

```text
{{#include ../captures/04-add-peer-preview.txt}}
```

The two warnings at the bottom matter. Forwarding is off, so this phone could reach the router but not the
networks behind it. If that is what you want, carry on. If not, use `vbsd-net` to turn forwarding on. The
line `other peers keep their sessions` tells you adding a peer does not disturb the ones already connected.

Press `y`:

```text
{{#include ../captures/04-peers.txt}}
```

## Give the phone its configuration

Press `c` on the peer. The tool shows the phone's side, ready to copy into the WireGuard app:

```text
{{#include ../captures/04-client-config.txt}}
```

Three things to know:

- `PrivateKey = <paste the private key the device made>` is a placeholder. The phone made its own key;
  paste that one. It is never sent to the router and never shown here.
- `Endpoint = YOUR-ROUTER-ADDRESS:51820` is where the phone finds the router *from outside*. Replace the
  host with your public address or name. (From another machine the tool fills in the router's name.)
- `AllowedIPs` lists the tunnel network only. Add your home networks (such as `192.0.2.0/24`) if the phone
  should reach them through the tunnel.

## Check on it

`Enter` on a peer shows its details, including the last handshake (the time the phone last connected):

```text
{{#include ../captures/04-peer-detail.txt}}
```

`s` shows the live status of every peer, and `w` shows the config file with the keys hidden:

```text
{{#include ../captures/04-status.txt}}
```

```text
{{#include ../captures/04-config.txt}}
```

A peer that has never connected says `never`. If a phone does not connect, the usual causes are, in
order: the firewall does not let the udp port in; the phone's endpoint is wrong; the public key was
pasted with a mistake.

## Change things

On a peer's list: `e` edits a peer's name, addresses, endpoint and keepalive, `d` disables or enables it
without losing it (a disabled peer stays in the config, not loaded), `x` removes it. On the interface
list: `e` changes the tunnel's own address, `x` removes the interface (the preview lists everything that
goes with it). Every one of these shows a preview and asks for `y`, like everything above.

## Using it from another machine

```text
$ vbsd-vpn --host router.example --user admin
```

```text
{{#include ../captures/04-remote.txt}}
```

This is the same screen, reading the router over ssh through the restricted key and the gate described in
the last chapter. The title names the router instead of `local`.

`vbsd-vpn` uses the rollback timer only for a change that could cut your own connection: a change to the
interface your ssh session arrives on, or one that puts a default route inside a tunnel. Adding a peer
cannot, so it does not need the timer; changing the address of the tunnel you are connected through can,
and then you will see the same "Keep this change?" question as in chapter 3.

## Tailscale

Press `t` for the Tailscale screen (and `t` or `Esc` to come back). You need the package: `pkg install
tailscale`. Without it the screen says so and changes nothing. With it installed but the service not
running, you see this:

```text
{{#include ../captures/05-ts-notrunning.txt}}
```

Press `e` to turn the service on:

```text
{{#include ../captures/05-ts-enable.txt}}
```

The only line it writes in `rc.conf` is `tailscaled_enable`. After `y`, the service runs and the router
waits for a login:

```text
{{#include ../captures/05-ts-needs-login.txt}}
```

Press `l` to log in. There are two ways:

```text
{{#include ../captures/05-ts-login-menu.txt}}
```

- **A web page** (`u`): the router starts a login and shows an address. Open it in any browser and sign
  in.
- **An auth key** (`k`): a one-time key from the Tailscale admin console. You type it into a hidden field:

```text
{{#include ../captures/05-ts-key-masked.txt}}
```

  The key goes to the router once, on standard input, never in a command line; it is used and then
  gone. It is not shown, not logged, not kept.

Once logged in, the screen lists your other devices (online or not, and which can be exit nodes) and the
settings in plain words. The settings (`p`) are: subnet routes to offer, offering to be an exit node,
accepting routes from other devices, the host name, and shields up. Each shows the exact `tailscale set`
line and plain-words warnings before it runs (forwarding off, no firewall rule for udp 41641, a route that
overlaps one of the router's own networks, routes and exit nodes still needing approval in the admin
console). `u` connects and `d` disconnects; your login stays.

Try `p` before logging in and the tool tells you why it will not:

```text
{{#include ../captures/05-ts-settings-refused.txt}}
```

A login resets the settings, so they are offered only afterwards. The help screen lists every key:

```text
{{#include ../captures/05-ts-help.txt}}
```

Changes that could cut your own session (disconnecting, accepting routes, anything while your ssh session
arrives through the Tailscale interface) run under the same rollback timer as everything else. If you
do not confirm in time, the router puts the old settings back and reconnects by itself.

The screen after a login (the list of devices and the settings line) is described here and is not shown;
it was verified on the test machine, but showing it would mean putting a real tailnet's device names in
this book.

## In a jail

`vbsd-vpn --jail NAME` manages WireGuard inside a vnet jail, from the host, through the jail wrapper
described in chapter 3. A jail that shares the host's network stack is refused.

## If something goes wrong

- **A change did not apply.** The tool puts the old files back and says so. Nothing is half-done.
- **You want the old settings back.** Every change keeps a backup in `/var/db/vbsd-vpn/backups`. The helper's
  `restore` verb puts the newest back; the tool does it for you after an undone change.
- **An interface is read-only.** Someone edited its config by hand, or it was made by another tool. The
  reason is shown under the list. The tool will not rewrite what it did not write.
- **A rollback timer is left over** (for example the machine restarted during a change). The tool says a
  previous guard did not finish and refuses to start another; check the tunnel and its config, then clear
  it with `sudo vbsd-vpn-admin guard-clear`.

## Taking it away

`sh vbsd-install --uninstall --apps vpn` (or the tool's own `contrib/freebsd/uninstall.sh`) removes the
programs, the gate and the sudoers file. **Your tunnels keep working**: the keys, the configs, `/etc/start_if.wg0` and the
`rc.conf` lines stay, and the interface keeps running after a reboot. The tool's own `uninstall.sh --purge` also deletes
the backups and state (they hold old keys). Tailscale is not touched: its service, login and settings stay as they are.

## What has not been tried

On a FreeBSD 15.1 test machine only (virtual NICs, never the management interface), through the real
screens. Not tried: a real router with real clients; a power cut during the rollback window; routing of
client traffic through a tunnel; Tailscale inside a jail; exit nodes and subnet routes actually carrying
traffic (they need approval in the Tailscale admin console).
