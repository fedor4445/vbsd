# Helper verbs, sudoers and the gate

Every tool is two programs. The one you run (`vbsd-<tool>`) never writes a system file itself. All changes go
through a small **helper** (`vbsd-<tool>-admin`) that runs as root through `sudo` and accepts only a fixed list
of **verbs**. This is what keeps the tools from being talked into anything else.

## What the helper promises

- It accepts only the verbs below, with the argument shapes below. Anything else exits with an error and runs
  nothing.
- It never takes file text or a command from its caller. A change arrives as a few structured values; the helper
  checks each of them again, builds the file text itself, and refuses anything outside what the tool manages.
- Every change is checked before it is installed, backed up, and put back if it does not take.
- Private keys, where there are any (`vbsd-vpn`), are made on the router, kept in a root-only file, and never
  appear in any answer the helper gives.

## The verbs

A SHA-256 argument is the hash of the file the preview was made from: the helper refuses if the file changed.

| Tool | Verbs that read | Verbs that change |
|---|---|---|
| `vbsd-net` | `show-rcconf`, `show-rcconf-local`, `show-ifconfig`, `show-routes`, `show-hw`, `show-guard`, `show-arp-log` | `apply SHA` (changes on standard input), `confirm ID`, `restore`, `guard-clear`, `arp-log on`, `arp-log off` |
| `vbsd-fw` | `show-pfconf`, `show-pf-rules`, `show-pf-info`, `show-pf-enable`, `show-ifconfig`, `show-routes`, `show-hw`, `show-guard` | `apply SHA`, `confirm ID`, `restore`, `guard-clear`, `reset-states` |
| `vbsd-vpn` | `show-vpn-conf`, `show-wg`, `show-rcconf`, `show-ifconfig`, `show-guard`, `show-ts`, `show-ts-prefs` | `apply SHA`, `confirm ID`, `restore`, `guard-clear`, `ts-apply SHA`, `ts-enable`, `ts-disable`, `ts-login-url`, `ts-login-key` |
| `vbsd-dhcp` | `show-kea-conf`, `leases`, `show-ifconfig` | `subnets-apply SHA`, `subnets-restore`, `interfaces-apply SHA`, `setup-apply SHA`, `setup-revert SHA`, `setup-restore` |
| `vbsd-dns` | `show-conf`, `show-system`, `status`, `show-ifconfig` | `apply SHA`, `restore`, `flush` |
| `vbsd-devices` | `show-kea-conf`, `leases`, `show-arp` | `reservations-apply ID SHA`, `reservations-restore ID`, `wake SUBNET_ID MAC`, `setup-apply SHA`, `setup-revert SHA`, `setup-restore` |
| `vbsd-ids` | `info`, `rules`, `sources`, `log ...`, `alerts ...` | `update`, `enable SID`, `disable SID`, `source enable/disable/key ...`, `sources refresh`, `suppress` and `unsuppress` entries, `capture set rc/pcap/af-packet/netmap` (the card names on standard input), `capture undo`, `home set` (the networks on standard input), `home undo`, `profile write NAME` (cards and networks on standard input), `profile remove NAME`, `profile start|stop|restart NAME`, `instance NAME rules`, `instance NAME disable SID`, `instance NAME enable SID`, `instance NAME update`, `instance NAME suppress` and `unsuppress`, `instance NAME alerts ...`, `instance NAME log ...`, `instance NAME sources [refresh]`, `instance NAME source enable|disable|key NAME` (the same work on one profile's own files), `suricata start`, `suricata stop`, `suricata restart` |

Each tool also has `print-sudoers USER [JAIL...]`, which prints the sudoers file for that account (see below).

`confirm`, `restore` and `guard-clear` belong to the countdown (chapter 3): the helper starts a guard process
that restores the previous settings after the time unless the change is confirmed. `apply` answers with the
seconds of the time that are really left (the apply itself takes part of it), and `restore` stands the
waiting guard down only after the restore has worked: if it fails, the guard is still waiting.

`vbsd-fw-admin reset-states` (no arguments) runs `pfctl -F states`. It changes no file and starts no guard; it takes the
same lock as an apply, so it waits for one instead of running in the middle of it.

## The sudoers file

`vbsd-<tool>-admin print-sudoers ACCOUNT` prints a file for `/usr/local/etc/sudoers.d/vbsd-<tool>` that lets
ACCOUNT run exactly the verbs above, as root, without a password, and nothing else. It contains no `*` for the
tools that take hashes and numbers: a hash is written as 64 `[0-9a-f]` classes and a number as digits, because sudoers
treats `*` as "anything, spaces included". The installer generates the file from the program you just built, so
the two always match, and puts the old file back if the combined sudoers files stop parsing. `vbsd-ids` is the one exception: a few of its lines use `*` patterns for rule-source names and hosts, and its helper checks those values again.

## The ssh gate

For use from another machine you make an ordinary account on the router for the tool, with **no password**, and
one line in its `~/.ssh/authorized_keys`:

```text
restrict,from="<your workstation>",command="/usr/local/libexec/vbsd-<tool>-gate" ssh-ed25519 AAAA... vbsd-<tool>
```

`restrict` turns off everything ssh offers except the forced command, `from=` limits the key to your computer,
and the **gate** script is the forced command. It passes on only `sudo -n /usr/local/sbin/vbsd-<tool>-admin VERB
...` with the helper's own verbs and argument shapes (or the same verbs through the jail wrapper for a named jail),
and refuses everything else with exit status 2. No shell, no other command, no file transfer. Whoever holds that key
can do what the tool's forms can do and nothing more, so keep the key private.

## Jails

`--jail NAME` runs the helper inside a running jail through a root-owned wrapper (`vbsd-<tool>-jail`) that checks
the jail's name, that the jail is on `/usr/local/etc/vbsd-jails.allow`, and the verb, then runs `jexec NAME
HELPER VERB ...` with standard input passed through. The host never reads or writes under the jail's folder.
