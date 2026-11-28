# vbsd-fw: NAT and the firewall

## What it is for

The firewall decides what may come in and go out of the router, and **NAT** lets all your private devices
share one public address. On FreeBSD both are done by `pf`, configured in `/etc/pf.conf`. `vbsd-fw` writes
the three most common kinds of rule into that file for you, with a preview, and checks the whole file with
`pf` itself before anything is installed.

It never rewrites your file. It edits **three blocks that it marks with comments**; everything else in
`pf.conf` stays byte for byte as you wrote it.

## A few ideas, once

- **NAT.** Traffic from your private network leaves with the router's public address, and replies are
  matched back. One rule per network going out through one card.
- **Port forward.** Lets a connection from the internet (say, to port 443) reach a machine inside. The
  rule that redirects it and the rule that lets it through are two separate lines in `pf`; `vbsd-fw` adds
  and removes them together so you cannot forget the second one.
- **Default policy.** What happens to traffic no rule mentions: *block* or *pass*, for traffic coming in
  or going out of one card, for IPv4, IPv6 or both. A common choice is to block everything coming in on
  the outside card and allow what you need.
- **Allow rule for the router itself.** Lets a service on the router be reached (ssh, DNS, DHCP, ICMP).
  Blocking a card's input without allowing ssh can lock you out; the tool warns you.
- **Order matters.** In `pf` the rules are read in order. That is why you place each block in the file
  yourself, once.

## The three blocks

```text
# vbsd-fw begin nat
match out on igb0 inet from 192.0.2.0/24 to any nat-to (igb0) # LAN
# vbsd-fw end nat
# vbsd-fw begin rdr
match in on igb0 inet proto tcp from any to (igb0) port 8080 rdr-to 192.0.2.10 port 80 # web
# vbsd-fw end rdr
# vbsd-fw begin filter
pass in quick on igb0 inet proto tcp from any to 192.0.2.10 port 80 # web
block in on igb2 inet all
# vbsd-fw end filter
```

Only lines between the markers are ever written. If you edit a block by hand, the tool shows it read-only
and leaves it alone. Broken, duplicated or nested markers make the whole file read-only until you fix them.
The rules are written in the `match ... nat-to` and `rdr-to` forms, which work anywhere in the file; your
own older-style `nat` and `rdr` lines must stay *above* these blocks (the tool checks this with `pfctl -nf`
and a file `pf` refuses is never installed).

It does not touch tables, anchors, queues or rate limits. If you have them, they stay as they are.

## A prepared example router

The screens in this chapter are the real `vbsd-fw`, reading a made-up router from files (the same
three-card router as in [chapter 5](05-vbsd-net.md): a WAN card, a LAN card, a spare card), so that you
can see a realistic rule set. Nothing on them is applied.

## The list

```text
{{#include ../captures/07-list.txt}}
```

The top shows `pf` is running and is enabled at boot, and the session note. Each block shows how many
rules it has; below, one line per rule in plain words with its note. The keys: `j` and `k` move, `Enter`
shows a rule's details, `a` adds, `x` removes, `K` and `J` move a rule up or down inside its block, `p`
places a block, `w` shows `pf.conf` with line numbers, `s` shows the rules that are loaded now and pf's
status, `r` reloads, `?` is help, `q` quits.

```text
{{#include ../captures/07-detail.txt}}
```

`Enter` shows the line as it is in `pf.conf`, so you can see exactly what the plain-words line stands for.

`w` shows the whole file with line numbers, and `s` what `pf` really has loaded:

```text
{{#include ../captures/07-pfconf.txt}}
```

```text
{{#include ../captures/07-loaded.txt}}
```

## Place the blocks (the first time)

On a router whose `pf.conf` was not written by this tool, nothing is placed yet and the list says so:

```text
{{#include ../captures/07-new.txt}}
```

Press `p`, choose the block (`n` nat, `r` rdr, `f` filter), and the tool shows your file and asks before
which line to put it:

```text
{{#include ../captures/07-place-where.txt}}
```

Pick the line that suits your own rules (the filter block normally goes after your `block in all`
default; a nat block can go before the rules). The preview shows the two marker lines and nothing else:

```text
{{#include ../captures/07-place-preview.txt}}
```

Nothing is added to `pf.conf` until you do this. Once placed, a block stays where it is.

## Add NAT

Press `a`, then `n`:

```text
{{#include ../captures/07-nat-iface.txt}}
```

The tool looks at the machine, and where it is sure which card faces the internet (the default route leaves
through it) it proposes that card as the outside one; the reason is under the question. You confirm or retype.
Next the network to translate, again with a proposal (the network of the first LAN card):

```text
{{#include ../captures/07-nat-source.txt}}
```

Then an optional note and the preview. Adding NAT for a second network:

```text
{{#include ../captures/07-nat-preview.txt}}
```

The `[nat]` heading names the block the line goes into.

## Add a port forward

`a`, then `f`: the outside card (proposed the same way), tcp or udp, the port or range, the inside address
and its port, and a note. The preview shows both lines it will write:

```text
{{#include ../captures/07-forward-preview.txt}}
```

One in the `rdr` block that redirects the connection, one in the `filter` block that lets it through. Remove
the forward later with `x` and both go together.

## Set a default policy

`a`, then `b`: the card, the direction (`i` in, `o` out), block or pass, and IPv4, IPv6 or both.

```text
{{#include ../captures/07-policy-preview.txt}}
```

If you would block a card's input on the card your own ssh session arrives on without allowing ssh, the tool
warns you and needs `y` twice:

```text
{{#include ../captures/07-policy-lockout.txt}}
```

Other warnings in plain words: blocking IPv6 input without ICMPv6 (IPv6 stops working), a port forward without
its pass rule, NAT on a card that has no address, and `pf` not enabled at boot.

## Allow a service to the router

`a`, then `s`: the card, the service (`s` ssh, `d` DNS, `4` DHCP, `6` DHCPv6, `i` ICMP, `m` ICMPv6), IPv4, IPv6
or both:

```text
{{#include ../captures/07-allow-preview.txt}}
```

## Test a packet

Press `T` to ask "what would pf do with this packet?" without sending anything. Say where the packet arrives, whether
it is tcp, udp or a ping, where it comes from and where it goes (and the port), and the answer follows every key. It
walks `pf.conf` the way pf does, top to bottom: the last matching line decides, unless a matching line says `quick`,
which decides at once, and with no match at all pf lets the packet through. It names the line, with its number as
`w` shows it.

```text
{{#include ../captures/07-packet-blocked.txt}}
```

A packet that is forwarded is checked twice, as pf does it: on the way in, on the card it arrives on, and on the way
out, on the card it leaves by (worked out from the addresses, or chosen in "Leaves through"). A port forward the tool
wrote changes the destination first, and the answer says so; a NAT line is mentioned when it changes the source.

```text
{{#include ../captures/07-packet-forward.txt}}
```

What it does not do: it reads only lines it fully understands (`pass` and `block`, `in` and `out`, `quick`, `on`,
`inet`, `proto`, `from` and `to` with addresses, `(card)`, `(card:network)` and ports). A line with a macro, a table,
a negation, a port name, an anchor or anything else it cannot read is never guessed: the answer then says which
lines could change the result. It does not know your routes beyond the card networks and the default route, and a
source port you leave empty can make a line "depend on a port you did not give". It works without the helper (read-only)
and changes nothing.

## A rule between networks

An allow rule opens the router itself. A **rule between networks** says what traffic arriving on one card may do:
pass or block, for one protocol, from one place to another, with optional ports. Press `a`, then `r`. The questions
come one at a time: the card the traffic arrives on, pass or block, the protocol (any, tcp, udp or ping), where it
comes from (this network, anywhere, a network you type, hosts you type), where it goes (the router itself,
anywhere, this network, a network or hosts you type), the ports (tcp and udp only), the address family, and a note.
A question that does not apply is skipped, and the family is taken from the addresses you type.

```text
{{#include ../captures/07-net-form.txt}}
```

"This network" is the network of the card the rule is on, as pf reads it, so it follows the card if its address
changes. A rule is written as one line, always with `quick`, so the first matching rule wins and the list shows them
in the order they act:

```text
{{#include ../captures/07-net-preview.txt}}
```

The preview warns, before anything is applied, about the things that go wrong in practice: a block on a card with no
allow rule for DHCP and DNS (the devices there lose their addresses and names), a block that may catch your own ssh
session (the usual two-step confirm and the rollback timer apply), a rule an earlier rule already decides for every
packet, and a rule for an address family the card does not have yet.

```text
{{#include ../captures/07-net-hosts-preview.txt}}
```

Where the line goes: a new rule between networks is placed after the allow rules and the forwards' pass rules and
before the plain defaults, and an allow rule or forward added later is put above the network rules, so a block never
swallows the router's own DHCP or DNS. `K` and `J` still move a rule up or down inside its block. The most the tool
keeps in one file is 200 rules, and a list of hosts holds up to eight addresses or networks. Whatever you build, `T`
tests it: give a packet and see which line decides.

## Keep a network apart

The common case, for a guest or IoT network: it may reach the internet but not your other networks. Press `a`, then
`k`, name the card of that network and the address family. One step adds everything, and the preview lists every
line:

```text
{{#include ../captures/07-apart-preview.txt}}
```

First come the allow rules the network needs from the router itself, only the ones that are not there yet, so the
block cannot take them away: DHCP (for its addresses), DNS to the router, and ping **to the router only** (for IPv6
also the multicast that neighbour discovery uses). Then the block: traffic arriving on that card from its own network
to 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and 100.64.0.0/10 is dropped. For IPv6 the block lists `fc00::/7` and
the networks the router has on its other cards today (a global prefix is not private, so a network added later is not
covered; the step says so if there are too many to list). The IPv4 block covers the whole private ranges, not only the
networks the router has an address in, so a network added later is covered too; the cost is that a private address on
the far side of a VPN or a branch office is blocked too, and you add a pass rule for it (a rule between networks, `a`
then `r`): it is placed above the block automatically. One thing is wider than "the router only": the DHCP allow rule
is for UDP port 67 to anywhere, because a client asking for an address has no router address to aim at. If you already
have an allow rule for ICMP that is not limited to the router, the preview warns that pings still get past the block.

Nothing else is touched: the internet keeps working through the existing NAT and defaults, and the router's own ssh
from that network is neither opened nor closed by this step. It is the ordinary undo: the change gets the rollback
timer, and each line can be removed on its own. Doing it again for the same card says it is already kept apart.

## Show one card

`Tab` shows only the rules about one card (the next card, then all again), with a line saying what that card's
defaults are.

```text
{{#include ../captures/07-card-filter.txt}}
```

## Drop every state

pf keeps a state for each open connection through the router. Press `X` to drop them all (`pfctl -F states`):
every connection through the router ends and the clients connect again by themselves. It is for the moment after
a rule change that open connections do not follow, or when states have got stuck.

```text
{{#include ../captures/07-reset-states.txt}}
```

It changes no rule and no file, so there is no preview, no backup and nothing to undo, and no rollback timer. It
asks first, and over ssh it asks twice, because your own session usually goes through the same states and will
probably end too. It waits for a change in progress instead of running in the middle of it.

## Every change, in order

A preview of exactly which lines change; a check that `pf.conf` is still the file the preview was made from;
`pfctl -nf` on the whole new file (a file `pf` refuses is never installed); a private backup; an atomic install
that keeps the file's mode and owner; `pfctl -f`; and a check that the rules loaded. If any step fails the old
file is put back and loaded again.

## From another machine, the timer, jails

The same screens work from another machine (`vbsd-fw --host router.example --user fwadmin`), with the rollback
timer on for every change you make that way, as described in [chapter 3](03-how-it-works.md). Over ssh to the
router itself, the timer is armed when a change could cut your session. `vbsd-fw --jail NAME` manages a vnet jail
that runs its own `pf`; a jail that shares the host's network stack is refused.

## Help

```text
{{#include ../captures/07-help.txt}}
```

## If something goes wrong

- **`pf` refused the new file.** Nothing was installed; the message says what `pf` objected to.
- **A block is read-only.** It was edited by hand, or its markers are damaged. Fix the file by hand.
- **You blocked yourself out.** Wait for the timer. On the console, `sudo vbsd-fw-admin restore` puts the
  newest backup back and loads it.
- **A rule you wrote around the blocks does something unexpected.** The tool checks that the file parses, not
  what your own rules mean.

## Taking it away

`sh vbsd-install --uninstall --apps fw` removes the programs, the gate and the sudoers file. It never changes a
rule in `pf.conf`. The tool's own `uninstall.sh --strip-markers` also deletes the marker comment lines (keeping a
copy of the file) and `--purge` deletes the backups. It refuses while a rollback timer is waiting.

## What has not been tried

On a FreeBSD 15.1 test machine with virtual interfaces. Not tried: dropping the states while pf is running with
real connections open (on the test machine pf was off, so only the command and the screens were exercised); a real router with a production rule set; a
power cut during the rollback window; hand-written rules around the blocks that interact in ways `pf` allows
but this tool cannot see.
