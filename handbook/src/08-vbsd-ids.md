# vbsd-ids: Suricata alerts and rules

## What it is for

**Suricata** watches the traffic that passes your router, compares it with thousands of **rules** (each
describes something suspicious: a known bad address, a malware lookup, a scan), and writes an **alert**
whenever one matches. `vbsd-ids` is a terminal viewer for those alerts and, on the router itself, a safe way
to manage the rules: switch a noisy rule off, silence one host, update the rule set.

It is built for a **passive** setup, where Suricata watches a copy of the traffic and only reports. It does
not manage drop or reject rules and has not been tried with an inline IPS.

## A few ideas, once

- **Alert.** One match of one rule on one packet flow: when, which card, source and destination, which rule.
- **Rule and SID.** A rule is one line of text; its **SID** is its number (`2500000`). Rules come from a feed,
  here the free **ET Open** set.
- **Category.** A rule's family, such as `DROP` (addresses on block lists), `CINS`, `DNS`, `COINMINER`.
- **Severity.** How serious the rule's authors think it is: *Critical* and *Major* alerts stand out, *Informational*
  ones are dim.
- **Disable a rule.** Tell Suricata to stop using it. The right answer to a rule that alerts on something that
  is normal on your network.
- **Silence a host.** Keep the rule but stop it alerting for one address (a `suppress` entry). Better than
  disabling when only one device trips it.

## Two ways to use it

| | From another machine (remote) | On the router (`--local`) |
|---|---|---|
| Alerts | read over ssh through a restricted account | read through the root helper |
| Changes | **none**: read-only | disable or enable a rule, silence a host, update the rules, switch sources |
| Needs on the router | one small forced-command script | `vbsd-ids-admin` and a sudoers file |

Remote mode keeps a strict promise: it never writes anything on the router. It sends only two commands,
`live` and `day K` (K from 0 to 13), and the ssh options never prompt and never accept an unknown host key.
The router-side script is in the tool's own README. This chapter shows local mode, which has everything.

## About the screens in this chapter

The alert screens are the real `vbsd-ids` reading **made-up alerts** (documentation address ranges and
invented hosts) through a stand-in for `sudo` that changes nothing. The rules browser and the Settings screen
read the test machine's own Suricata files, so they show the test machine as it really is. The change screen
is opened and then cancelled.

## The alert list

```text
{{#include ../captures/09-list.txt}}
```

The left side lists **categories** with the number of alerts today (`All` first, then by count; decoder events
and everything else last). The right side is the list, newest first: time, card (with its label from the config),
source, destination, signature. The signature has one colour per rule, so a repeating rule is easy to spot.
Critical and Major alerts are bold yellow, informational ones dim, and a blocked alert (when the action is not
`allowed`) shows in red. The line at the bottom says what is shown and what is hidden.

The keys: `Tab` and `Shift-Tab` change category, `j` and `k` move, `g` and `G` jump to the top and bottom, `PgUp`
and `PgDn` move 20 rows, `Enter` opens an alert, `i` hides or shows informational alerts, `[` and `]` go to an
older or newer day (up to 14 days back), `R` reads the day again, `?` is help, `q` quits.

```text
{{#include ../captures/09-hide-info.txt}}
```

## One alert in detail

```text
{{#include ../captures/09-detail.txt}}
```

Everything Suricata and the rule's authors say about the alert, with `-` for what is missing. The keys on the
bottom line are what you can do next: `r` shows the rule, `w` the raw event, `d` disables the rule, `s` and `S`
silence the source or the destination.

```text
{{#include ../captures/09-rule.txt}}
```

The rule text is the one on this router, so you see exactly what is matching. It also says whether the rule is
currently enabled on this router. The raw event (`w`) is the alert as Suricata wrote it, pretty-printed. The same
screens keep scrolling with `j`, `k`, `PgUp`, `PgDn`, `g` and `G` when the text is long.

## Disable a rule

Press `d` on the rule or the alert. Nothing happens until you confirm:

```text
{{#include ../captures/09-disable.txt}}
```

This is the heart of the tool's safety. The rule's SID is added to Suricata's `disable.conf`; the rules are
rebuilt in a scratch folder first and compared with the live ones (a change is refused unless the only differences
are the rule you asked for and a few rules that depend on it, so that more than 25 other rules flipping means
something is wrong); a backup is made; the new files are installed; Suricata is **reloaded live**, with no restart,
and the tool waits until the reload has really finished. If anything fails, every file goes back and Suricata
reloads again. `y` confirms, `Esc` cancels.

`e` in the rules browser does the opposite (the SID goes into `enable.conf`). Silencing a host (`s` or `S` on an
alert; `n` or `N` for its whole network) writes a `suppress` line to `threshold.config`, marked as written by this tool.

## The rules browser

Press `2`:

```text
{{#include ../captures/09-rules.txt}}
```

Every rule on the router, with its SID, whether it is `on` or `OFF`, and its signature. The categories on the left
filter it. `/` searches (live; `Enter` keeps the search), `s` filters by state, `c` clears the filter, `d` disables
and `e` enables the highlighted rule (with the same confirmation as above), `Enter` shows the rule.

```text
{{#include ../captures/09-rules-search.txt}}
```

## The other screens

- **Sources** (`3`): the list of rule sources (feeds). Switch one on or off. A source that needs an access code
  asks for it in a hidden field: it travels on standard input, is stored in a file only root can read, and is
  never printed or logged. Changing a source is done like a rule change: a failed download, check or reload puts the
  whole sources folder back. (The helper refuses source changes unless `/var/lib/suricata` and
  `/var/lib/suricata/update` belong to root, because otherwise Suricata's own account could swap them.)
- **Updates and status** (`4`): whether Suricata runs, how many rules it has loaded, when the rules were last
  downloaded, how many of your changes there are. `U` updates the rules now.

```text
{{#include ../captures/09-updates.txt}}
```

- **Thresholds** (`5`): the hosts you have silenced; `x` removes an entry.

```text
{{#include ../captures/09-thresholds.txt}}
```

- **Settings** (`6`): the facts of Suricata's configuration, read-only (edit `suricata.yaml` by hand). Where the
  machine has network cards, the screen also lists them and says which ones Suricata is set up to capture on, and
  names a capture interface that does not exist on the machine:

```text
{{#include ../captures/09-settings.txt}}
```

  (The three capture sections in this file still name placeholder interfaces. They do not decide anything here: on this
  machine the start script takes the cards from `suricata_interface` in `rc.conf`, which is why the card list says
  `vtnet0` is watched.)
- **Logs** (`7`): the tail of Suricata's, the updater's and the helper's logs.
- **Cards** (`8`): choose the network cards Suricata captures on, and start, stop or restart Suricata. See the next
  section.

## Choose the cards Suricata watches

Suricata only sees the traffic of the cards it captures on. The Cards screen (`8`) lists the network cards and VLANs of the
machine, marks the ones in the list with `[x]`, and lets you change the list.

```text
{{#include ../captures/09-cards.txt}}
```

(This capture is from the test machine with a temporary VLAN and a virtual pair added, to show a trunk and a
virtual interface; the router's own cards would be listed the same way.)

Where the list is kept depends on how Suricata is started. With the stock FreeBSD start script the cards are the
words of `suricata_interface` in `/etc/rc.conf`, and each one becomes `--pcap=CARD`; the screen says so in its second
line. Without that variable, the cards are the `interface:` entries of one capture section of `suricata.yaml`. If that
file has cards in more than one section and `rc.conf` does not say which one is used, the screen says that it cannot
tell, and changes nothing: edit the file by hand or set `suricata_interface`.

The keys: `j` and `k` move, `Space` switches the highlighted card, `a` writes the new list, `u` puts the previous
list back, `r` starts or restarts Suricata and `x` stops it. Writing the list, undoing it and starting, stopping or
restarting are each asked first.

- **A trunk is not offered.** A card that carries VLANs (cards named like `igb2.40` exist on it) is shown but cannot
  be switched on: its traffic is every VLAN's traffic, which costs routed throughput, and every packet would be seen
  twice if its VLAN cards are watched as well. Switch on the VLAN cards instead. A trunk that is already in the list
  can be switched off. At least one card must stay in the list.
- **Writing the list does not restart Suricata.** The tool makes a backup first. For `rc.conf` it uses `sysrc`; for
  the yaml it changes only the interface entries, keeps every other byte, and has Suricata check the new file before
  it is installed. Suricata keeps capturing on the old cards until you press `r`, and the screen says so.
- **A restart waits for Suricata to say it is ready.** Loading the rules takes from seconds to a minute or more. The
  helper waits for Suricata's own log line "Engine started."; if Suricata stops instead, the message shows the last
  lines of its log (for a card that does not exist: that the device is not found) and `u` puts the previous list back,
  after which `r` starts Suricata again.
- A card that is in the list but does not exist on the machine is shown as "not on this machine" and can only be
  removed.

Capturing is a trade-off, not a requirement: a busy card costs CPU, and a VLAN card shows only its own network's
traffic. Which cards are worth watching is your decision; the screen only refuses the one choice that is wrong
for a routed box.

## Silence a rule for a whole network

`s` and `S` on an alert silence its rule for that one source or destination address. `n` and `N` do the same for the
whole network the address is in (for example `198.51.100.0/24`): the tool reads the router's own networks from the
cards' addresses and picks the one that holds the address. An address outside every network of the router is not
silenced this way; the screen says so, and `s` / `S` still silence that one address. A silence for everything
(`0.0.0.0/0`, or anything wider than /8 for IPv4 or /32 for IPv6) is refused: to silence a rule everywhere, disable it.
The list of silences (`5`) shows the entry like any other, and `x` removes it again.

## Choose which networks are "home"

Most rules are written in terms of two address groups: `HOME_NET`, the addresses that are yours, and `EXTERNAL_NET`,
everything else. The stock file calls the three private ranges home, so a guest or IoT network on a router counts as
home too, and rules about attacks *from outside* never fire for traffic from it. The Networks screen (`9`) lists the
networks the router has an address in, marks the ones in `HOME_NET` with `[x]`, and lets you change that.

The keys are those of the cards screen: `j` and `k` move, `Space` ticks or unticks, `a` writes (after a confirm that
says in plain words what each change means), `u` puts the previous file back, `r` restarts Suricata.

- **Only one line is changed.** The tool replaces the active `HOME_NET:` line, keeps every other byte of
  `suricata.yaml`, makes a backup, and has Suricata check the new file before it is installed. It does not touch
  `EXTERNAL_NET`. If the file has no active `HOME_NET` line the screen says so and changes nothing.
- **Entries the tool has no network for** (a range from the stock file, `any`, a `$VARIABLE`) stay as written and can
  be unticked; the tool never introduces such a word. At least one entry must stay.
- **Which choice is right is yours.** A network you do not control (guests, IoT) is normally *not* home, so that
  traffic from it is treated as coming from outside; a network that is home stops raising "from outside" alerts.
  The screen only warns.
- **A restart is needed.** The address groups are read when Suricata starts; the screen says "press r" after a change.

(This screen was tried only with the program's own tests so far; no capture of it is included yet.)

## Separate instances for separate networks

Suricata has one `HOME_NET` and one rule set per process. To treat the WAN, an IoT network and a guest network
differently, the Instances screen (`0`) makes extra Suricata processes, called **profiles**, each watching its own
group of cards with its own `HOME_NET` (the networks of those cards), log directory and control socket. The first
row is always the instance the machine already runs, the stock one, which stays on the Cards screen (`8`).

Keys: `a` adds (type a name such as `iot`, then choose the cards with `Space`), `d` removes a profile (it is stopped
first), `r` starts or restarts it and `x` stops it. Each is asked first, and a start waits for Suricata's own
"engine started" line before it says it is running.

- **Plain files.** A profile is a small `profile.yaml` that includes the stock `suricata.yaml` and changes only what
  differs, a standard start script `/usr/local/etc/rc.d/suricata_NAME`, and two lines in `rc.conf` (enable, and the
  cards). The stock `suricata.yaml` and the stock start script are not touched. Without this tool a profile keeps
  working; the uninstall script prints how to remove each one by hand.
- **A card belongs to one instance.** The trunk is never offered, and a card the stock instance or another profile
  already watches cannot be chosen: every packet would alert twice.
- **Memory.** Every instance loads its own copy of the rules; on the test machine one instance with the free rule set
  held about 600 MB. Before a profile is added or started, the screen compares what it is likely to need (the size of
  the biggest running Suricata, or 600 MB when none runs) with what can still be given without swapping, and warns in
  plain words with both figures. The warning does not block: it needs a second `y`, because the estimate can be wrong
  either way. The header of the screen always shows the memory that can still be given.
- **Rules of its own.** A new profile gets a copy of the stock rules and of the stock `disable.conf`, `enable.conf`
  and `threshold.config`. Its yaml points at those copies, so what you switch off for the IoT profile stays off only
  there. Writing the profile again (for example with other cards) keeps its own files, and removing a profile saves
  its three lists in the backup directory first.
- **Rule sources of its own.** A profile also gets its own copy of the enabled sources and of the download cache, so
  the Sources screen (`3`) switches a source on or off for that profile only. A profile with fewer sources loads fewer
  rules and needs less memory.
- **Working on one instance.** Press Enter on a row to make the alerts (`1`), rules (`2`), sources (`3`), suppress
  list (`5`) and every change to a rule work on that instance. A `*` marks it and the bottom line shows its name in
  brackets. A change reloads only that profile, through its own control socket, and is checked and put back on failure
  just like the stock one. Enter on the first row goes back. The Updates and Settings screens still describe the
  stock instance, and the memory figure does not yet take a smaller rule set into account.

(This screen has been tried on a test machine with the program's own tests and a real Suricata; no capture of it is included yet.)

## Updating the rules the viewer keeps

The rule text that `r` shows comes from the router. The viewer can also keep its own copy of the ET Open rules to
look rules up when it is not on the router; `vbsd-ids update-rules` downloads it (HTTPS only) and replaces the old
copy, and can run from cron.

## Help

```text
{{#include ../captures/09-help.txt}}
```

## If something goes wrong

- **A rule change failed.** The previous files are put back and Suricata reloaded; the screen says what failed.
- **Another change is running.** A lock stops two at once; try again shortly. A rebuild can take a couple of minutes.
- **A rule is not found when you press `r`.** It is a local rule or was removed upstream; the screen says so.
- **Nothing in the list.** Check the day (`[`), the category, and `i`; the status line shows what is hidden.

## Taking it away

`sh vbsd-install --uninstall --apps ids` removes the programs and the sudoers file. Suricata, its rules and its
configuration are not touched, and the rules you switched off stay off: `disable.conf`, `enable.conf` and
`threshold.config` are ordinary Suricata files. Your `~/.config/vbsd-ids` is left for you to delete.

## What has not been tried

On one home router running Suricata 8 as a passive IDS under an unprivileged account, and on a test machine.
Not tried: an inline IPS or drop rules; other Suricata versions; other feeds than ET Open. No human but the author
has read the code, and it has not had a security audit.
