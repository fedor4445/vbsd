# vbsd-fw

A terminal UI to set up NAT, port forwards and a basic firewall policy on a plain FreeBSD box that
is meant to be a router. It edits `/etc/pf.conf` itself, but only three blocks that it marks with
comments; everything else in the file is left byte for byte as you wrote it. IPv4 and IPv6 are
treated alike everywhere.

It is part of vbsd, a FreeBSD router toolkit: small, independent tools for running a plain FreeBSD router. Nothing on
your box depends on it: the markers are plain comments and the rules between them are ordinary pf
rules, so uninstall it and pf keeps working exactly as before.

**The toolkit.** vbsd-net (interfaces and addresses), vbsd-fw (NAT and pf), vbsd-vpn (WireGuard and Tailscale), vbsd-dhcp (the DHCP server's subnets), vbsd-dns (the DNS resolver), vbsd-devices (reservations and local names), vbsd-ids (Suricata). Each works alone, runs on the router or from another machine over ssh, and can be removed without breaking the router; `vbsd-install` installs any of them.

**How it was made.** It was written with Claude through Claude Code. The author directed and tested
it but did not write the code by hand.

## Two ways to use it

| | On the router (`--local`) | From another machine (`--host`) |
|---|---|---|
| Where it runs | on the router | any machine that can ssh to the router |
| Reads | through the root helper (sudo) | over ssh, through the same helper |
| Changes | through the root helper | through the same helper, over ssh |
| Rollback timer | when you are connected over ssh | always |
| Needs on the router | `vbsd-fw-admin` + a sudoers file | the same, plus a restricted ssh key |

## The three blocks

```
# vbsd-fw begin nat
match out on em0 inet from 192.0.2.0/24 to any nat-to (em0) # LAN
# vbsd-fw end nat
# vbsd-fw begin rdr
match in on em0 inet proto tcp from any to (em0) port 8080 rdr-to 192.0.2.10 port 80
# vbsd-fw end rdr
# vbsd-fw begin filter
pass in quick on em0 inet proto tcp from any to 192.0.2.10 port 80
block in on em1 inet all
pass in quick on em1 inet proto tcp from any to (em1) port 22
# vbsd-fw end filter
```

- Only the lines between the markers are ever written. A block whose lines are not exactly what the
  tool would write (you edited it by hand) is shown read-only and left alone. Broken, duplicated or
  nested markers make the whole file read-only until you fix them.
- The first time, press `p`: the tool shows your file with line numbers and you pick where each empty
  block goes. Order matters in pf, so that choice is yours. Nothing is added to `pf.conf` before that.
- The rules use the `match ... nat-to` and `rdr-to` forms, which work anywhere in the file. Your own
  older-style `nat` and `rdr` lines must stay above these blocks; pf itself refuses the file otherwise,
  and the tool checks the whole new file with `pfctl -nf` before installing anything.
- v1 handles: NAT for a network going out through an interface, port forwards (with the pass rule
  they need, added and removed together), a default block or pass per interface, direction and
  family, and allow rules for the router itself (ssh, DNS, DHCP, DHCPv6, ICMP, ICMPv6). Tables,
  anchors, queues and rate limits are not touched; if you have them, they stay as they are.

## Every change

A preview of exactly which lines change, a hash check that `pf.conf` is still the file the preview
was made from, `pfctl -nf` on the whole candidate file (a file pf refuses is never installed), a
private backup, an atomic install keeping the file's mode and owner, `pfctl -f`, and a check that
the rules loaded. If any step fails the old file is put back and loaded again. The helper never
accepts raw pf text: it takes structured requests, checks every interface name, address, port and
note, and writes only lines in the tool's own forms.

Warnings, in plain words: blocking input on the interface your ssh session arrives on without
allowing ssh (needs `y` twice), blocking IPv6 input without ICMPv6, a port forward without its pass
rule, NAT on an interface with no address, pf not enabled at boot.

## Finding the outside card

vbsd-fw uses the same detection as vbsd-net (the card the default route leaves through, with a link) to
fill in the NAT and port-forward forms: the outside interface is proposed as the WAN card, and for NAT the
source network as the network of the first LAN card. Every proposal is shown as such under the question and
you confirm or retype it; when detection is not sure which card is the outside one, the fields stay empty.
It uses two new read-only helper verbs, `show-routes` and `show-hw` (exact shapes in the sudoers file, the
gate and the jail wrapper); an older helper without them costs nothing, only the proposals.

## The rollback timer

When you change the rules over ssh (or from another machine), the helper first starts a separate
process, proves that it is running, and only then applies the change. If you do not press `y` to
keep the change within the time (60 seconds by default, `guard_seconds` in the config) or the
connection is lost, that process puts the old `pf.conf` back and loads it by itself. It does not
depend on your ssh session. Limit: the timer covers a lost session, not a power cut during the
window.

## Install (on the router)

```
cargo build --release
sudo sh contrib/freebsd/install.sh ACCOUNT
vbsd-fw --local
```

`ACCOUNT` is the unix account that runs vbsd-fw, or the dedicated account that remote copies log in
as. `contrib/freebsd/README.txt` explains the remote account and its restricted key
(`restrict,from="...",command="/usr/local/libexec/vbsd-fw-gate"`); whoever holds that key can change
the router's firewall rules (only through this tool's forms, always with the timer), so keep it
private.

To leave: `sudo sh contrib/freebsd/uninstall.sh [--strip-markers] [--purge]`. It removes the programs,
the gate and the sudoers file. It never changes a rule in `pf.conf`; `--strip-markers` also deletes
the marker comment lines (a copy of the file is kept), `--purge` also deletes the backups. It refuses
while a rollback timer is waiting.

## In a jail

`vbsd-fw --jail NAME` (or `jail = "NAME"` in the config; add `--host` to reach it from another machine)
manages the pf rules of a vnet jail that runs pf: the root helper runs inside the jail, so the jail's own files are the ones that
change, and the host never reads or writes under the jail's folder. It needs a **vnet** jail (one with
its own network stack) and works with any jail manager, because it only uses `jls` and `jexec`.
Nothing changes for a person who does not use it.

```
sudo sh contrib/freebsd/install.sh ACCOUNT --jail NAME     # the jail must be running
sudo sh contrib/freebsd/uninstall.sh --jail NAME
```

`install.sh --jail` streams the helper into the jail through a process inside it, adds the name to
`/usr/local/etc/vbsd-jails.allow`, and gives sudoers exact entries for that jail only (through
`vbsd-fw-jail`, a small root-owned script that checks the name, the allowlist, that the jail has its
own network stack, and the verb). If the jail's `/usr/local` is read-only, the install says so; put
the helper in the jail's template and write `NAME /path/to/helper` in the allowlist. Removing the
helper never changes what is inside the jail. A jail that shares the host's network stack is refused,
because the change would land on the host.

## Keys

`j`/`k` move, `Enter` details, `a` add (NAT, forward, default, allow, rule between networks), `Tab` show one card's rules, `x` remove, `K`/`J` move a
rule inside its block, `p` place a block, `T` test a packet (which line of `pf.conf` decides, nothing is sent or changed), `X` drop every pf state (asks first; twice over ssh; changes no rule), `w` show `pf.conf` with line numbers, `s` show the rules
that are loaded now and pf's status, `r` reload, `?` help, `q` quit. `vbsd-fw --status [--json]`
prints one line for scripts and exits 1 when nothing could be read.

## A rule between networks (`a`, `r`)

Pass or block traffic arriving on a card, for one protocol, from one place to another (this network, anywhere, the
router itself, a network or up to eight hosts you type), with optional ports. Written as one `quick` line such as
`block in quick on em1.20 inet from (em1.20:network) to 10.0.0.0/8`, so the first match wins and the list shows the
order they act in. It goes after the allow rules and forwards' pass rules and before the defaults; allow rules and
forwards added later go above it. The preview warns about a block with no DHCP/DNS allow on that card, a block that
may catch your ssh session, a rule that is never reached, and a family the card has no address of. A rule that would
be written exactly like an allow rule is refused with the reason. At most 200 rules per file. `Tab` shows one card's
rules with its defaults. Use `T` to test what a packet meets.

## Keep a network apart (`a`, `k`)

One step for a guest or IoT network: adds the allow rules it needs from the router that are not there yet (DHCP, DNS to the router, and ping to
the router only, with the neighbour-discovery multicast for IPv6), then `block in quick on CARD from (CARD:network) to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
100.64.0.0/10 }` (for IPv6 `fc00::/7` plus the networks of the other cards), and nothing else; the preview lists every line, the usual rollback timer
applies, and doing it again says it is already done. It blocks the whole private ranges, not only the networks the
router has an address in, so a later network is covered; a private address behind a VPN needs a pass rule above it.
It does not open or close the router's own ssh from that network.

## Test a packet (`T`)

"What would pf do with this packet?" without sending one. Give the card it arrives on, tcp/udp/ping, the
source, the destination and the port; the answer follows every key. It walks `pf.conf` in pf's order (the last
matching line decides unless a line says `quick`; no match means pass), names the deciding line with its number,
applies a port forward the tool wrote before the filter, checks a forwarded packet on the way in and on the way
out, and mentions NAT. A line it cannot fully read (macros, tables, negation, port names, anchors) is never
guessed: the answer lists the lines that could change the result. It works without the helper and changes
nothing. Not yet compared with real traffic through pf.

## What has been verified

On a FreeBSD 15.1 test VM (pf enabled, an `epair`, never the management interface), through the real
TUI over ssh: placing the blocks, NAT, a port forward with its pass rule, a policy for both families
with the warnings, keeping a change, an unconfirmed change rolled back by the timer, undoing with
`n`, the ssh client killed with `kill -9` right after a change (rolled back), a file edited between
preview and apply (refused), a hand-edited block shown read-only, and uninstall with
`--strip-markers`. Details in `docs/findings.md`.

## What has not been tested

- A real router with a production ruleset: only a test VM with virtual interfaces has been used.
- A power cut during the rollback window.
- Rules written by hand around the blocks that interact with them in ways pf allows but this tool
  cannot see (it checks that the file parses, not what your own rules mean).
- Linux and other BSDs: not goals.

License: BSD-2-Clause.
