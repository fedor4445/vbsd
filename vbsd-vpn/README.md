# vbsd-vpn

A terminal UI to set up WireGuard tunnels on a plain FreeBSD box that is meant to be a router, so
phones and laptops can reach it and the networks behind it, or so it can link to another site. It
uses only what FreeBSD ships (the `if_wg` driver and `wg(8)`) and keeps every setting in plain
FreeBSD places. IPv4 and IPv6 are treated alike everywhere. A second screen (press `t`) looks after
the router's Tailscale connection if you use it.

It is part of vbsd, a FreeBSD router toolkit: small, independent tools for running a plain FreeBSD router. Nothing on your
box depends on it: the tunnels live in ordinary config files, `/etc/start_if.wgN` and `rc.conf`
lines, so uninstall it and the tunnels keep working, even after a reboot.

**The toolkit.** vbsd-net (interfaces and addresses), vbsd-fw (NAT and pf), vbsd-vpn (WireGuard and Tailscale), vbsd-dhcp (the DHCP server's subnets), vbsd-dns (the DNS resolver), vbsd-devices (reservations and local names), vbsd-ids (Suricata). Each works alone, runs on the router or from another machine over ssh, and can be removed without breaking the router; `vbsd-install` installs any of them.

**How it was made.** It was written with Claude through Claude Code. The author directed and tested
it but did not write the code by hand.

## Two ways to use it

| | On the router (`--local`) | From another machine (`--host`) |
|---|---|---|
| Where it runs | on the router | any machine that can ssh to the router |
| Reads | through the root helper (sudo) | over ssh, through the same helper |
| Changes | through the root helper | through the same helper, over ssh |
| Rollback timer | when the change could cut your session | the same |
| Needs on the router | `vbsd-vpn-admin` + a sudoers file | the same, plus a restricted ssh key |

## What it does

- **Interfaces** (`wg0` to `wg99`): create one with a listen port, an IPv4 and/or IPv6 tunnel
  address and a short label; change its address; remove it, with a preview of everything that goes.
- **Peers**: add one by pasting its public key (the next free tunnel addresses are filled in), edit
  its addresses, endpoint and keepalive, disable it without losing it, remove it.
- **Client config**: a ready-to-paste config for a phone or laptop, with a placeholder where the
  device pastes its own private key. The router never knows a device's private key.
- **Status**: per interface and peer, the last handshake and the traffic, read-only.

## Tailscale

Press `t` for the Tailscale screen (`t` or `Esc` comes back to the tunnels). It needs the
`tailscale` package on the router (`pkg install tailscale`); without it the screen says so and
changes nothing.

- **See**: the state (connected, needs a login, stopped), the tailnet, this router's name and
  addresses, the other devices (online or not, exit nodes), and the settings in plain words.
- **Service**: `e` turns the service on now and at boot (`tailscaled_enable` in `rc.conf`, the only
  line it writes there) and `x` turns it off.
- **Log in**: `l`, then `u` for a web page to open in any browser, or `k` to type an auth key. The
  key is typed hidden, goes to the router on standard input, is used once and is never stored,
  shown, logged or put in a command line.
- **Settings** (`p`): subnet routes to offer, offering to be an exit node, accepting routes from
  other devices, the host name, shields up. Each change shows the exact `tailscale set` line and
  plain-words warnings first (forwarding off, no firewall rule for udp 41641, routes that overlap a
  network the router has, routes and exit nodes still needing approval in the admin console). The
  old values are backed up, checked after the change and put back if it fails.
- **Connect / disconnect** (`u`, `d`): `tailscale up` and `tailscale down`; the login stays.

Settings are only offered once the router is logged in: a login resets them. The tool never runs a
raw `tailscale` command line and never asks Tailscale for anything that can contain a key.
Everything else about it (local or over ssh, a jail, the exact sudoers shapes) works as for the
tunnels. Changes that could cut your own session run under the same rollback timer as the tunnels:
disconnecting, accepting routes, and any change while your session arrives through `tailscale0`.
If you do not confirm in time, the router puts the old settings back and reconnects by itself.

## Where the settings live

Per interface `wgN`:

| What | Where |
|---|---|
| Tunnel config and keys | `/usr/local/etc/vbsd-vpn/wgN.conf` (mode 0600, plain `wg(8)` format) |
| Loads the config at boot | `/etc/start_if.wgN` (three lines, marked as the tool's) |
| Creates the interface at boot | `cloned_interfaces` in `rc.conf` (only its own word) |
| Address and label | `ifconfig_wgN`, `ifconfig_wgN_ipv6`, `ifconfig_wgN_descr` in `rc.conf` |

A config or `start_if` file it did not write is never overwritten: that interface is shown read-only
with the reason. So is a config with settings the tool does not manage (a `PostUp`, an `Address`, a
`FwMark`, a comment of your own).

## In a jail

`vbsd-vpn --jail NAME` (or `jail = "NAME"` in the config; add `--host` to reach it from another machine)
manages WireGuard interface that lives in a vnet jail: the root helper runs inside the jail, so the jail's own files are the ones that
change, and the host never reads or writes under the jail's folder. It needs a **vnet** jail (one with
its own network stack) and works with any jail manager, because it only uses `jls` and `jexec`.
Nothing changes for a person who does not use it.

```
sudo sh contrib/freebsd/install.sh ACCOUNT --jail NAME     # the jail must be running
sudo sh contrib/freebsd/uninstall.sh --jail NAME
```

`install.sh --jail` streams the helper into the jail through a process inside it, adds the name to
`/usr/local/etc/vbsd-jails.allow`, and gives sudoers exact entries for that jail only (through
`vbsd-vpn-jail`, a small root-owned script that checks the name, the allowlist, that the jail has its
own network stack, and the verb). If the jail's `/usr/local` is read-only, the install says so; put
the helper in the jail's template and write `NAME /path/to/helper` in the allowlist. Removing the
helper never changes what is inside the jail. A jail that shares the host's network stack is refused,
because the change would land on the host.

## Keys

Private and preshared keys are made on the router by `wg genkey` and `wg genpsk`, stored in the
root-only config and nowhere else. They are never printed, never put on a command line (the key
goes to `wg pubkey` on standard input), never sent over ssh and never shown on screen: the helper
sends the config with every value hidden except the public settings, and as a last layer drops any
output line that holds a key. Only public keys appear.

A preshared key made on the router is shared with the device, so it cannot stay secret from the
device: the client config says where it lives (the root-only config) instead of printing it.

## Every change

A preview of exactly which lines change, a hash check that the config is still the file the preview
was made from, a private backup, an atomic write, `wg syncconf` (the other peers keep their
sessions), `sysrc` and `ifconfig` for interface changes, and a check that the interface lists the
expected peers and addresses. If any step fails everything is put back, including the interface
itself. The helper never accepts raw config text: it takes structured requests and checks every
interface name, key, address, endpoint, keepalive and name.

Warnings, in plain words: allowed addresses that overlap another peer's, a peer given the router's
own tunnel address, a tunnel network that overlaps a real subnet, a peer allowed all addresses (an
exit node), a listen port the firewall may not let in, forwarding off for a routed tunnel, and
editing the interface your session arrives through (needs `y` twice and starts the rollback timer).
A peer endpoint must be an IP address and port: `wg setconf` looks a host name up while it loads the
config, and when that lookup fails (at boot, before DNS is up) the whole tunnel, with all its peers,
fails to load. vbsd-vpn refuses a name for that reason.

## The rollback timer

When a change could cut your own connection, the helper first starts a separate process, proves
that it is running, and only then applies the change. If you do not press `y` to keep it within the
time (60 seconds by default, `guard_seconds` in the config) or the connection is lost, that process
puts the old settings back by itself. It does not depend on your ssh session. Limit: the timer
covers a lost session, not a power cut during the window. A default route that goes through a
tunnel is not detected.

## Install (on the router)

```
cargo build --release
sudo sh contrib/freebsd/install.sh ACCOUNT
vbsd-vpn --local
```

`ACCOUNT` is the unix account that runs vbsd-vpn, or the dedicated account that remote copies log in
as. `contrib/freebsd/README.txt` explains the remote account and its restricted key
(`restrict,from="...",command="/usr/local/libexec/vbsd-vpn-gate"`); whoever holds that key can change
the router's tunnel settings (only through this tool's forms), so keep it private.

To leave: `sudo sh contrib/freebsd/uninstall.sh [--purge]`. It removes the programs, the gate and the
sudoers file. The tunnels keep working. `--purge` also deletes the backups (they hold old keys). It
refuses while a rollback timer is waiting.

The firewall is not touched. Open the tunnel's udp port in `pf` yourself, and enable forwarding if
peers should reach the networks behind the router.

## Keys on the keyboard

`j`/`k` move, `Enter` opens an interface's peers (or a peer's details), `i` interface details, `a`
add an interface (or a peer inside the peers), `e` change an address (or edit a peer), `d` disable or
enable a peer, `x` remove, `c` client config, `w` show the config (keys hidden), `s` status, `r`
reload, `t` Tailscale, `?` help, `Esc` back, `q` quit. `vbsd-vpn --status [--json]` prints one line for scripts and
exits 1 when nothing could be read.

## What has been verified

On a FreeBSD 15.1 test VM (an `if_wg` interface with a second instance on the same host, never the
management interface), through the real TUI over `ssh -tt`: creating an interface, adding a peer and
a real handshake with the second instance, the client config, disabling, enabling and removing a
peer, an unconfirmed change rolled back by the timer, undoing with `n`, the ssh client killed with
`kill -9` right after a change (rolled back), keeping a change, a config edited between preview and
apply (refused), a hand-edited config shown read-only, a `start_if` file of someone else's refused,
the boot path (`service netif start wg9` brought the tunnel back from the files), removing an
interface, uninstall (the tunnel stayed up with its files and rc.conf lines), a limited account with
the exact sudoers shapes (extra words, short ids and `guard-run` refused), and the whole thing from
another machine through the restricted ssh key and the gate (which refused every other command). No
key was ever on screen. Details in `docs/findings.md`.

Tailscale, on the same VM against a real tailnet with a one-time auth key: the service on and off,
a web login page, a login with the key (nothing of the key left on disk, in the output or on the
screen), every setting changed and put back, a stale preview refused, hostile values refused,
disconnect and reconnect with the settings kept, and the TUI through `ssh -tt` (preview, warnings,
apply, the masked key field). The test device was logged out afterwards.

## What has not been tested

- Tailscale in a jail (only the wrapper's argument checks are tested), exit nodes and subnet routes
  actually carrying traffic (they need approval in the admin console), and the rollback timer for
  Tailscale changes on a real tailnet (it is tested with a fake `tailscale`; the same timer was
  verified live for tunnels).

- A real router with real clients: only a test VM has been used.
- A power cut during the rollback window.
- NAT or routing of client traffic through the tunnel.
- Linux and other BSDs: not goals.

License: BSD-2-Clause.
