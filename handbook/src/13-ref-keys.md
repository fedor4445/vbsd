# Keys

Every tool shows its keys in the bar at the bottom and in the help screen (`?`). The movement keys are the same
everywhere: `j` and `k` (or the arrow keys) move, `g` and `G` jump to the first and last row, `Esc` goes back or
cancels, `q` quits. In a form: `Tab` or `Enter` for the next field, `Shift-Tab` for the previous one, `Ctrl-U`
clears a field, `Space` changes a choice, `Esc` cancels. In a preview: `y` applies, `n` or `Esc` cancels, `j`/`k`
scroll. Where a change comes with a countdown, `y` keeps it and `n` undoes it.

## vbsd-net

`Enter` details, `e` edit the highlighted card, `a` advanced (hardware offloads), `A` whole-box settings, `v` add a VLAN, `d` remove a VLAN, `g` default gateways and
forwarding, `f` first setup, `r` read again, `?` help, `q` quit.

```text
{{#include ../captures/06-help.txt}}
```

## vbsd-fw

`Enter` details, `Tab` show one card's rules, `a` add (NAT, port forward, default, allow rule for the router, rule between networks, keep a network apart), `x` remove, `K`/`J` move a rule
up or down, `p` place a block in `pf.conf`, `T` test a packet (changes nothing), `X` drop every pf state, `w` show `pf.conf`, `s` the rules pf has loaded now and its status, `r`
read again, `?` help, `q` quit.

```text
{{#include ../captures/07-help.txt}}
```

## vbsd-vpn

`Enter` opens an interface's peers (or a peer's details), `i` interface details, `a` add an interface (or, inside
the peers, a peer), `e` change an address (or edit a peer), `d` disable or enable a peer, `x` remove, `c` client
config, `w` show the config (keys hidden), `s` status, `r` reload, `t` Tailscale, `?` help, `Esc` back, `q` quit.

On the Tailscale screen: `e` service on, `x` service off, `l` log in (`u` for a web page to open, `k` to type an
auth key), `p` settings, `u` connect, `d` disconnect, `r` reload, `t` back to the tunnels.

## vbsd-dhcp

`Tab` or `1` to `3` change screen, `a` add (a subnet, or a listening interface), `e` or `Enter` change a subnet,
`d` remove, `S` set up (the first time), `E` eject, `u` undo, `r` read again, `?` help, `q` quit.

```text
{{#include ../captures/10-help.txt}}
```

## vbsd-dns

`Tab` or `1` to `5` change screen, `a` add (the kind depends on the screen), `c` an alias and `z` a zone on Local
names, `l` a listening address and `p` the port on Who may ask, `e` or `Enter` change, `d` remove, `f` empty the
cache (Overview), `u` undo, `r` read again, `?` help, `q` quit.

```text
{{#include ../captures/11-help.txt}}
```

## vbsd-devices

`/` filter (Enter keeps it, Esc cancels), `Tab` next subnet and back to all, `Enter` details, `a` add, `p` pin a
seen device, `e` change, `d` remove, `t` tidy-up, `w` wake a device, `S` setup, `E` eject, `r` read again, `?` help, `q` quit.

```text
{{#include ../captures/08-help.txt}}
```

## vbsd-ids

`Esc` goes back to the screen you came from, one step at a time, up to the alert list; `1` jumps straight to the
alert list. Screens by number (`1` alerts, `2` rules, `3` sources, `4` updates, `5` suppress, `6` settings, `7` logs, `8` cards Suricata captures on, `9` networks that count as home, `0` extra Suricata instances); the
footer of each screen lists its keys: search, `d` and `e` to disable and enable a rule, `s` to silence an alert's
rule for one host (source) and `S` for the destination, `n` and `N` for the whole network of the source or destination, `U` to update the rules now, `R` to reload Suricata. On the cards screen (`8`): `Space` switches a card, `a` applies, `u` undoes, `r` restarts Suricata, `x` stops it. On the networks screen (`9`): `Space` ticks a network, `a` applies, `u` undoes, `r` restarts Suricata. On the instances screen (`0`): Enter works on that instance, `a` adds a profile, `d` removes it, `r` starts or restarts it, `x` stops it.

```text
{{#include ../captures/09-help.txt}}
```
