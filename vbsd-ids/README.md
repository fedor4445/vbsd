# vbsd-ids

A terminal UI for Suricata on a FreeBSD router: look at the alerts, and, if
you want, manage the rules from the same screen. Vi-style keys, a handful of
screens, a confirmation before every change.

It was written for one home router running Suricata 8 as a passive IDS
(`--pcap`) under the unprivileged `suricata` user, and it has only run there
and on one test VM. Read "What it has not been tested on" before you trust it
with a router that matters to you.

**The toolkit.** vbsd-ids is part of vbsd, a FreeBSD router toolkit: vbsd-net (interfaces and addresses), vbsd-fw (NAT and pf), vbsd-vpn (WireGuard and Tailscale), vbsd-dhcp (the DHCP server's subnets), vbsd-dns (the DNS resolver), vbsd-devices (reservations and local names), vbsd-ids (Suricata). Each works alone, runs on the router or from another machine over ssh, and can be removed without breaking the router; `vbsd-install` installs any of them.

**How it was made.** It was written with Claude through Claude Code. The
author directed and tested it but did not write the code by hand.

**Formerly called suritui.** It was renamed when it joined vbsd, a FreeBSD router toolkit.
Nothing you set up is lost: `install.sh` replaces an old suritui install (its programs and sudoers
entry), `~/.config/suritui/config.toml` and `~/.local/share/suritui/rules` are still used until the
new `vbsd-ids` folders exist, and entries suritui wrote in `threshold.config` can still be removed.
`uninstall.sh` removes either name. Backups and logs go to `vbsd-ids` names from now on; the old
ones (`/var/backups/suritui`, `/var/log/suritui-admin.log`) stay for you to delete.

## Two ways to use it

| | Remote (read-only) | Local (on the router) |
|---|---|---|
| Where it runs | any machine that can ssh to the router | on the router |
| Alerts | yes, over a restricted ssh account | yes, through the helper |
| Rule text | a local copy of ET Open | the rules Suricata really loads |
| Change anything on the router | **never** | yes: disable or enable a rule, silence a source, update rules, switch rule sources, store a source key |
| Needs on the router | one forced-command script (below) | `vbsd-ids-admin` plus a sudoers file (below) |

Remote mode keeps the original guarantee: vbsd-ids never writes to the router
and never changes Suricata. Local mode can change things, so it is built
differently (next section).

## Local mode: what can change, and how it is kept safe

Local mode is for running `vbsd-ids --local` on the router itself. The TUI never
runs as root. Everything that needs root is one small program,
`vbsd-ids-admin`, that the TUI starts through `sudo -n`. The sudoers file lists
exactly the helper commands the TUI uses and nothing else
(`vbsd-ids print-sudoers ACCOUNT` prints it). The helper accepts a fixed set of
verbs, takes no paths or free text, and checks its own arguments again.

What it can change, and nothing more:

- `disable.conf` / `enable.conf` (disable or enable one rule by SID)
- `threshold.config` (silence a rule for one source or destination)
- the rule set: it runs `suricata-update` and reloads Suricata live (no restart)
- the list of rule sources and, for a source that needs one, its access code
- the list of network cards Suricata captures on (`suricata_interface` in `rc.conf`, or the `interface:` entries of one capture section in `suricata.yaml`), and starting, stopping and restarting Suricata (key `8`, below)

How a change is made:

1. It takes a lock, so two changes never run at once.
2. It builds the new rules in a scratch directory first.
3. It compares them with the live rules. A change is refused unless the only
   differences are the rule you asked for and a few rules that depend on it
   (more than 25 other rules flipping means something is wrong).
4. It keeps a backup, installs the new files, reloads Suricata and waits until
   the reload has really finished.
5. If anything fails, every file goes back and Suricata reloads again.
   Changing a source works the same way: a failed download, check or reload
   puts the whole sources folder back.

Source access codes are read from stdin (never from the command line), kept in
a file only root can read, scrubbed from every output and log line, and never
shown on a confirmation screen. The helper refuses to change sources or store
a code unless `/var/lib/suricata` and `/var/lib/suricata/update` belong to root
(otherwise Suricata's account could swap them); see Install.

It is meant for a **passive IDS** (`suricata --pcap`). It does not manage
drop/reject rules or an inline IPS, and it has not been tried with one.

### Choosing the cards Suricata captures on (key `8`)

The Cards screen lists the network cards and VLANs the machine has, which of them Suricata captures on, and
the list you are putting together. `Space` switches the highlighted card in or out, `a` shows what will be
written and asks, `u` puts the previous list back, `r` starts or restarts Suricata (`x` stops it), each after
a confirm.

* **Where the list is kept.** With the stock FreeBSD start script the cards are the words of
  `suricata_interface` in `rc.conf` (each becomes `--pcap=CARD`); the tool then changes that variable with
  `sysrc`. Without it, the cards are the `interface:` entries of one capture section (`pcap`, `af-packet` or
  `netmap`) of `suricata.yaml`; the tool then edits only those entries, keeps every other byte, and has
  Suricata itself check the new file (`suricata -T`) before it is installed. If the file has cards in several
  sections and `rc.conf` has no `suricata_interface`, the tool says it cannot tell which one the start command
  uses, and changes nothing. Either way it is a plain native file: with the tool gone Suricata runs from the same
  file.
* **A trunk is never offered.** A card that carries VLANs (cards named `igb2.40` exist) is not offered for
  capture: its traffic is every VLAN's traffic, which costs routed throughput and shows each packet twice when
  its VLAN cards are watched too. Capture the VLAN cards instead. A trunk that is already in the list can be
  switched off. At least one card must stay.
* **Nothing is restarted by a change.** The list is written after a backup, and Suricata keeps capturing on
  the old cards until it is restarted (`r`, after its own confirm). The restart waits for Suricata's own log
  to say "engine started" (loading a large rule set takes up to a minute or more); if Suricata does not come
  up, the message carries the last lines of its log and `u` puts the previous list back.
* **Helper verbs:** `capture set rc|pcap|af-packet|netmap` (the card names on standard input, one per line,
  never in the arguments), `capture undo` and `suricata start|stop|restart`. Each is one exact line in the
  sudoers file.
* **Not done yet:** a card's per-card options (threads, a BPF filter), the offload warning, and per-card rule
  sets (the next steps of the per-network design).

### Choosing the home networks (key `9`)

Suricata's rules are written in terms of `HOME_NET` (the addresses that are "ours") and `EXTERNAL_NET`
(normally `!$HOME_NET`, everything else). On a router with several networks the default (the three private
ranges) calls the guest and IoT networks "home", so rules about attacks *from outside* never fire for them. The
Networks screen lists the networks the router has an address in (read from the cards), ticks the ones in
`HOME_NET`, and lets you tick or untick them. `Space` switches, `a` shows what will be written and asks, `u`
puts the previous file back, `r` restarts Suricata.

* **Only the `HOME_NET:` line changes.** The active line under `vars:` / `address-groups:` is replaced; every
  other byte of `suricata.yaml` stays, `EXTERNAL_NET` is not touched. The file is backed up first and checked by
  Suricata itself (`suricata -T`) before it is installed. A file with no active `HOME_NET` line is refused.
* **Entries the router does not have a network for** (the stock ranges, `any`, `$VARIABLE`) stay in the list as
  "only in the file, kept as written" and can be unticked; the tool never introduces such a word itself, it only
  keeps ones already in the file. At least one entry must stay.
* **Words about the choice** are shown before the confirm: a network that will count as home stops raising
  "from outside" alerts; one that will count as outside makes outside-attacker rules apply to it; `any` makes
  every address ours.
* **Nothing is restarted by a change.** The address groups are read when Suricata starts: press `r` afterwards.
* **Helper verbs:** `home set` (the networks on standard input, one per line) and `home undo`, one exact line
  each in the sudoers file.
* **Not done yet:** a separate `HOME_NET` for each card (that needs one Suricata process per group of cards:
  Step 3 of the per-network design).

### Instances: different rules or networks per group of cards (key `0`)

One Suricata process can have only one `HOME_NET` and one rule set. To treat a card group differently (WAN alone,
IoT alone, guests alone), the Instances screen makes extra instances, called **profiles**: one process per group of
cards, each with its own `HOME_NET` (the networks of its cards), log directory, pid file and control socket.

* **What a profile is.** Plain files: `/usr/local/etc/suricata/profiles/NAME/profile.yaml` (an `include:` of the
  stock `suricata.yaml`, only what differs, and a copy of the stock `vars:` section with `HOME_NET` changed: Suricata replaces a whole section of an included file, so the port variables must be carried too), `/usr/local/etc/rc.d/suricata_NAME` (a standard rc.subr script) and
  two `rc.conf` lines (`suricata_NAME_enable`, `suricata_NAME_interface`, the cards, like the stock script's
  `suricata_interface`). The stock `suricata.yaml` and the stock instance's start script are not touched. With this
  tool gone, a profile keeps working; `uninstall.sh` lists how to remove each by hand.
* **Keys.** `a` adds (type a name, then choose cards with `Space`), `d` removes (stops it first), `r` starts or
  restarts, `x` stops. Each asks first; a start waits for Suricata's own "engine started" line.
* **A trunk is never offered**, and a card watched by the stock instance or by another profile cannot be chosen
  (every packet would alert twice). The stock instance is shown as the first row; it is managed on the Cards screen.
* **Memory warning.** Before a profile is added or started, the screen compares what it is likely to need (the
  resident size of the largest running Suricata, or a typical 600 MB when none runs) with what can still be given
  without swapping (free, inactive and cache pages, plus what the ZFS cache would release, minus 10% of RAM or
  256 MB, minus swap already in use). If it does not fit, the confirm shows the figures and needs a second `y`. It is
  a warning, not a block: the estimate can be wrong either way. The header shows the memory that can still be given.
* **Helper verbs:** `profile write NAME` (lines `card X` and `home NET` on standard input), `profile remove NAME`,
  `profile start|stop|restart NAME`; exact lines in the sudoers file (the name is checked by the helper: a letter,
  then lowercase letters and digits, at most 16; never `default`). At most 8 profiles.
* **Rules of its own.** A new profile gets a copy of the stock rules and of the stock `disable.conf`,
  `enable.conf` and `threshold.config` (an empty list when the stock one is missing), in
  `/var/db/vbsd-ids/profiles/NAME/rules/` and `/usr/local/etc/suricata/profiles/NAME/`; its yaml points at them
  (`default-rule-path`, `rule-files`, `threshold-file`). From then on the profile's rules change only when you change
  them for that profile. Writing the profile again (new cards) keeps its own files. Removing a profile first saves
  its three lists in the backup directory.
* **Rule sources of its own.** A new profile also gets its own `suricata-update` data directory
  (`/var/db/vbsd-ids/profiles/NAME/data/update/`): a copy of the stock enabled sources (keys keep their private
  mode) and of the download cache. The profile's update and every rebuild run `suricata-update --data-dir` on it, so
  switching a source on or off for one profile changes only that profile (checked on a test machine: a source
  switched on for a profile added 135 rules there and none to the stock instance). A profile with a smaller set of
  sources costs less memory.
* **Working on one instance.** Enter on a row of the Instances screen makes the other screens work on that instance
  (`*` marks it, and the status line shows `[NAME]`): alerts (`1`, from the profile's own `eve.json`), rules (`2`),
  disable and enable, sources (`3`), the suppress list (`5`), network silence, and `U` (update the rules). A change
  reloads only that profile, through its own control socket, and is checked and undone like the stock one. The
  first row switches back. The Updates screen (`4`) still describes the stock instance.
* **Helper verbs for a profile:** `instance NAME rules | disable SID | enable SID | update | suppress/unsuppress SID
  by_src|by_dst IP | alerts live | alerts day K | log suricata|update|admin | sources [refresh] | source
  enable|disable NAME | source key NAME`, each an exact sudoers line.
* **Not done yet:** the Updates screen (`4`) and settings still describe the stock instance, and the memory figure
  does not yet account for a smaller rule set. Checked on a test machine with the program's own screens and the
  helper; not yet with an unprivileged Suricata user, two different cards, or a reboot.

### Network cards in Settings

On the router, the Settings screen (`6`) lists the network cards the machine has (found with the same
detection as the other tools in the toolkit: driver, link, speed, and a WAN or LAN guess from the default route) and
says which of them Suricata is set up to capture on, and names any capture interface that does not exist on
the machine. It only states facts and one sentence; whether the choice is right is up to you. It reads with
plain unprivileged commands, so there is no new helper verb, and over ssh (remote mode) the section is not
shown.

## Install (local mode, FreeBSD)

You need Rust, `sudo`, Suricata with `suricata-update`, and an ordinary account
that will run vbsd-ids. Build, then run the installer from the top of the source
tree:

```
cargo build --release
sudo sh contrib/freebsd/install.sh ACCOUNT
```

The installer checks everything first, keeps the old programs as `*.prev`,
installs `vbsd-ids` and `vbsd-ids-admin`, generates the sudoers file from the
program you just built, and puts the old sudoers file back if the combined
sudoers files stop parsing. It does not touch Suricata or its files. Read it
before you run it; it is short.

To remove vbsd-ids again, nothing else on the router depends on it:

```
sudo sh contrib/freebsd/uninstall.sh            # add --and-prev to drop the *.prev copies too
```

It removes only the two programs and the sudoers file (and checks that the sudoers
files still parse). Suricata is not touched, stopped or reloaded, and the files
vbsd-ids edited (`disable.conf`, `enable.conf`, `threshold.config`) stay as they
are: they are ordinary Suricata files, so rules you switched off stay off.
Your `~/.config/vbsd-ids` is left for you to delete.

Optional, once, to switch rule sources and store keys from screen 3:

```
chown root:wheel /var/lib/suricata /var/lib/suricata/update
```

Without it everything else works, and the Sources screen explains why it
refuses. Then run `vbsd-ids --local` as `ACCOUNT` (or set `local = true` in the
config file).

The helper expects the FreeBSD package layout: `/usr/local/etc/suricata/`
(`disable.conf`, `enable.conf`, `threshold.config`, `suricata.yaml`),
`/var/lib/suricata`, `/var/log/suricata` (`eve.json`, rotated as
`eve.json.N.gz`), `suricata-update` and `suricatasc` in `/usr/local/bin`.
Backups go to `/var/backups/vbsd-ids`, the helper's own log to
`/var/log/vbsd-ids-admin.log`.

The daily rule update is yours to schedule (for example a root cron job that
runs `suricata-update` and a reload). If that job writes the update output to a
log, make it blank access codes (`oinkcode=`, `secret-code`) first, or a failed
download of a keyed source could put the code in that log.

### Screens in local mode

| Key | Screen |
|-----|--------|
| `1` | alerts (the main screen, below) |
| `2` | rules: `/` search, `s` state filter, `c` clear, `d` / `e` disable / enable the highlighted rule |
| `3` | rule sources: `j` `k` move, `e` switch on (asks for a code if needed), `d` switch off, `R` fetch the current source list |
| `4` | updates: `U` update the rules now |
| `5` | suppress list: `x` removes the highlighted entry |
| `6` | settings (read-only) |
| `7` | logs (`Tab` for the next one) |
| `8` | cards: which network cards Suricata captures on. `Space` switches the highlighted card, `a` applies, `u` undoes the last change, `r` starts or restarts Suricata, `x` stops it |
| `9` | networks: which of the router's networks count as `HOME_NET`. `Space` switches the highlighted network, `a` applies, `u` undoes the last change, `r` restarts Suricata |
| `0` | instances: extra Suricata instances (profiles), one per group of cards. Enter works on it (its own alerts and rules), `a` adds, `d` removes, `r` starts or restarts, `x` stops |
| `y` / `Esc` | confirm / cancel a change |

On an alert: `d` disables its rule, `s` / `S` silences the rule for that source
or destination address, `n` / `N` for the whole router network the source or
destination is in (for example `198.51.100.0/24`, read from the cards' addresses;
an address outside every router network is refused with a message). A silence for
everything (`0.0.0.0/0`, or anything wider than /8, IPv6 wider than /32) is refused:
disable the rule instead. Every change asks first, then shows progress, then "Done" or
"Failed" with the reason.

## Remote mode: how it works

vbsd-ids runs `ssh` (with a fixed argument list, never through a shell) and
asks the router for one of exactly two things:

- `live`: today's alerts
- `day K`: the alerts of a rotated log, K = 0 to 13 (0 is yesterday)

A small forced-command script on the router must answer those two commands.
The contract: print the `alert`-type events of today's `eve.json` (for `live`)
or of the rotated `eve.json.K.gz` (for `day K`) as raw JSON lines, and nothing
else; exit 2 for any other command and 3 when the requested day does not exist.

Create a dedicated account on the router for this, with a locked password, no
sudo, and read access to the Suricata log only (for example through a dedicated
group). Then restrict
its key to the script in `authorized_keys`:

```
restrict,from="<hub>",command="/path/to/alerts-script" ssh-ed25519 AAAA... vbsd-ids
```

`<hub>` is the machine that runs vbsd-ids. A minimal script (POSIX sh) that
satisfies the contract:

```sh
#!/bin/sh
# Forced command: prints alert events as raw JSON lines, nothing else.
LOG=/var/log/suricata/eve.json
set -f
set -- $SSH_ORIGINAL_COMMAND

alerts() { grep -F '"event_type":"alert"'; }

case "$#" in
1)
    [ "$1" = live ] || exit 2
    [ -r "$LOG" ] || exit 3
    alerts < "$LOG"
    ;;
2)
    [ "$1" = day ] || exit 2
    case "$2" in
        [0-9] | 1[0-3]) ;;
        *) exit 2 ;;
    esac
    [ -r "$LOG.$2.gz" ] || exit 3
    gzip -dc "$LOG.$2.gz" | alerts
    ;;
*)
    exit 2
    ;;
esac
exit 0
```

It matches the compact JSON that Suricata writes by default
(`"event_type":"alert"` without spaces). Adjust the log path and the rotation
naming to your system.

## Build

```
cargo build --release
```

This builds `target/release/vbsd-ids` (the TUI) and `target/release/vbsd-ids-admin`
(the root helper, local mode only). It needs a Rust toolchain; remote mode also
needs the `ssh` command at run time.

For remote mode only, `cargo install --locked --path vbsd-ids` from a clone of
this repository also works. Do not use it for local mode: the root helper must be
installed root-owned by `contrib/freebsd/install.sh` from the source tree, as
described below.

## Configuration

vbsd-ids reads `~/.config/vbsd-ids/config.toml`:

```toml
# required (or pass --router)
router = "<router-address>"

# optional
local = false                       # true: run on the router itself (local mode)
user = "alertview"                  # ssh user on the router (default: alertview)
rules_dir = "/path/to/rules"        # local copy of the ET rules
                                    # (default: ~/.local/share/vbsd-ids/rules)
et_version = "8.0.0"                # ET Open path used by update-rules (default: 8.0.0)

# optional: show a label instead of the raw interface name
[labels]
eth0 = "WAN"
```

Flags override the file:

| Flag | Meaning |
|------|---------|
| `--config <PATH>` | use this config file |
| `--router <HOST>` | router to read alerts from |
| `--user <NAME>` | ssh user on the router |
| `--rules-dir <DIR>` | directory with the local copy of the rules |
| `--local` | run on the router itself (local mode; no router address needed) |

The flags also work after `update-rules`. Without a router address the viewer
exits with a message; `update-rules` does not need one.

`vbsd-ids --local --status` prints one line (is Suricata running, how many alerts today) and exits; add
`--json` for scripts. It changes nothing, and the exit status is non-zero when Suricata is not running or
the alerts cannot be read. Read over ssh it reports the alerts only and says it cannot tell whether
Suricata runs.

## Updating the rules

```
vbsd-ids update-rules
```

Downloads `https://rules.emergingthreats.net/open/suricata-<et_version>/emerging.rules.tar.gz`,
unpacks the `.rules` files into the rules directory
(`~/.local/share/vbsd-ids/rules` by default) and replaces the previous copy. It
is the only command that uses the network besides the ssh reads, and it
downloads over HTTPS only. The viewer never downloads anything itself. To keep
the copy fresh, run it from cron:

```
17 4 * * * /path/to/vbsd-ids update-rules >/dev/null
```

The `>/dev/null` drops the normal output; errors still go to stderr, so cron
only sends mail when the update fails.

## Screens and keys

Start `vbsd-ids`. Today's alerts load first; other days load when you move to
them.

**List** (the main screen). The sidebar lists categories with the alert count
of the current day. First `All`, then the ET categories by count (highest
first, ties alphabetical), then `SURICATA (decoder)` and `Other` last. The ET
category is the word after `ET ` in the signature (`ET DNS Query ...` goes to
`DNS`); signatures starting with `SURICATA ` go to `SURICATA (decoder)`; the
rest go to `Other`. Only categories that have alerts are listed. The list shows
newest first: time, interface, source, destination, signature. The `action` is
shown (in red) only when it is not `allowed`, so alerts a Suricata IPS blocked
stand out. Critical and Major alerts are bold yellow; informational ones are
dim. A status line at the bottom always shows what is shown and what is hidden; the
last error, if any, is appended after a `|`. The error clears on the next
action that changes the view or moves the selection, or on a successful reload.

| Key | Action |
|-----|--------|
| `Tab` / `Shift-Tab` | next / previous category |
| `j` `k`, Down Up | move in the list |
| `g` / Home, `G` / End | first / last row |
| PageUp / PageDown | move 20 rows up / down |
| `Enter` | open the alert detail |
| `i` | hide / show informational alerts |
| `[` `]` | older / newer day (Today, Yesterday, back to 14 days ago) |
| `R` | re-read the current day from the router |
| `?` | help |
| `q`, `Ctrl-C` | quit (works on every screen) |

"Informational" means ET `signature_severity` is `Informational`, or, when an
alert has none (decoder events), Suricata severity 3. By default everything is
shown.

**Detail** (`Enter`): signature, time, interface, source, destination,
protocol, action (bold red when it is not `allowed`), SID and rev, severities,
confidence, MITRE technique and tactic, DNS/TLS/HTTP context, Suricata
category (classtype), attack target, affected product, app protocol, and the
rule's created and updated dates; missing fields show `-`.

| Key | Action |
|-----|--------|
| `r` | rule text |
| `w` | raw JSON |
| `Esc` | back to the previous screen |
| `j` `k`, Down Up | scroll one line |
| PageUp / PageDown | scroll about one page |
| `g` / Home, `G` / End | jump to the top / bottom |

The detail and raw JSON screens scroll with the keys above (long lines are
wrapped). When the text does not fit, the bottom line shows the visible range,
for example `lines 5-22 of 41`. A screen you open starts at the top; `Esc` goes
back to the screen you came from, where you left it, one step at a time up to
the alert list (`1` jumps straight there).

**Rule** (`r` from the detail): the full rule looked up by SID in the local
copy of ET Open. Limits you should know: it is the copy on the machine running
vbsd-ids, not the router's own rules file; if its `rev` differs from the alert's
a warning says so; and whether the rule is enabled or disabled on the router is
not known (the screen says this). If the SID is not found (a local rule or one
removed upstream) or the rules are not installed, the screen says that. `Esc`
goes back to the detail.

**Raw JSON** (`w` from the detail): the alert event, pretty-printed. `Esc` goes
back to the detail.

Keys that change what the list shows (categories, days, `i`, `R`, selection)
work only on the list screen. Toggling `i`, changing category or day, or
refreshing returns you to the list.

## Security notes

- ssh runs with `BatchMode=yes` (never prompts) and `StrictHostKeyChecking=yes`
  (an unknown or changed host key is an error, never accepted automatically;
  a changed key is reported as such in the status line).
  The router's host key must already be in `known_hosts`.
- Only the commands `live` and `day K` with K from 0 to 13 are ever sent; a
  larger day is rejected before ssh starts.
- Alert contents are untrusted. Control characters and bidirectional-text
  overrides in alert text, rule text and raw JSON are replaced with `?` before
  they reach the terminal.
- `update-rules` refuses to replace a directory that holds anything other than
  regular `.rules` files, so a wrong `rules_dir` cannot wipe other data. It
  limits the download and the unpacked size, and extracts only `.rules` files
  by name (never by archive path).
- The real download uses HTTPS only.

## What it has not been tested on

- One router (FreeBSD, Suricata 8.0.7, passive `--pcap`, ET Open) and one
  FreeBSD test VM. Other FreeBSD versions, Suricata versions, router
  layouts that differ from a plain FreeBSD install and Linux are untested; Linux is not a goal.
- Inline IPS setups: untested, not supported.
- Rule sources other than ET Open and a free source (`oisf/trafficid`): the
  paid ET Pro style key flow was rehearsed against the real servers with a
  made-up key only (it failed cleanly and everything was put back). A
  successful run with a real key is covered by unit tests, not by a live test.
- Snort's registered rules do **not** load in Suricata 8 (Suricata refuses
  some of their syntax). vbsd-ids does not offer them; a failed load is rolled
  back, but there is no point in trying.
- Silencing an alert from the alert screen (`s` / `S`) has unit tests and one
  live run on the router (one rule silenced for one source address, then
  logged and loaded without a restart). Only that one case was tried.
- The 120-second limit on refreshing the source list (the message
  "fetching the source list timed out") and the cap of 20,000 alerts per read
  (the status line then says how many older alerts were not loaded) have unit
  tests but were never triggered on a real router or VM.
- The installer's "put the old sudoers file back" path has not been triggered
  on a real machine.
- No human other than the author has read the code. The whole code base went
  through AI-assisted code reviews (Claude's cloud code review, run on the
  root helper, the core, the model and the screens separately); their findings
  were fixed. That is not a security audit. The helper runs as root: read
  `src/bin/vbsd-ids-admin.rs`, `src/admin.rs`, `src/update.rs` and
  `src/sources.rs` before you install it.

## Known limitations

- Text width is counted in characters, not display cells, so wide (CJK, emoji)
  characters can misalign columns.
- ssh (remote mode) runs with `ConnectTimeout=10`, `ServerAliveInterval=10` and
  `ServerAliveCountMax=3`, so an unreachable or hung router fails after about
  10 to 40 seconds, but the screen is still blocked until then.
- Alert data is limited to today plus the 14 rotated logs; there is no combined
  multi-day view.
- On narrow terminals the signature column shrinks first. The sidebar does not
  scroll: with more categories than rows, the extra ones are cut off.
- A rule change or source change takes about two minutes (the full rule set is
  rebuilt and checked first); the screen shows progress and cannot be left
  meanwhile.
