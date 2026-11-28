# Findings from the scratch FreeBSD 15.1 VM (parse and live probes)

All checks ran on a scratch VM, never on a router. Interface names below are invented.

## Rule forms that `pfctl -nf` accepts (IPv4 and IPv6)

* NAT: `match out on em0 inet from 192.0.2.0/24 to any nat-to (em0)` and the `inet6` twin.
  The legacy `nat on em0 ... -> (em0)` also parses.
* Port forward: `match in on em0 inet proto tcp from any to (em0) port 8080 rdr-to 192.0.2.10 port 80`,
  the `inet6` twin, and port ranges (`port 8000:8010`).
* Pass/block: `pass in quick on em1 proto tcp from any to (em1) port 22`, `block in on em1 all`,
  `pass out on em1 all keep state`, per family with `inet` or `inet6`.
* ICMPv6: `pass quick inet6 proto icmp6 all icmp6-type { echoreq, unreach, toobig, timex, paramprob, routersol, routeradv, neighbrsol, neighbradv }`.
* DHCP: `pass in quick on em1 inet proto udp from any port 68 to any port 67`;
  DHCPv6: `pass in quick on em1 inet6 proto udp from fe80::/10 port 546 to fe80::/10 port 547`.
* A trailing `# note` comment on a rule line is accepted; macros and `\` continuations are accepted.

## Ordering

* Legacy `nat`/`rdr` lines must come before any filter rule ("Rules must be in order"). A legacy
  line after a `match` rule is refused too.
* `match ... nat-to` / `rdr-to` lines may appear anywhere. The tool therefore writes the `match`
  forms, and a block placed before someone's own legacy translation lines is caught by `pfctl -nf`
  on the whole candidate file and refused.

## Live behaviour

* A bad file: `pfctl -nf` and `pfctl -f` exit 1 ("pf rules not loaded"); the running ruleset is
  unchanged (the load is atomic).
* `pfctl -sr` shows nat/rdr `match` rules (a NAT rule shows `round-robin` appended); `pfctl -sn`
  prints nothing for them, so the effective-ruleset screen uses `-sr` (and `-si` for status).
* `pfctl -e` enables, `pfctl -d` disables. `service pf reload` refuses unless `pf_enable` is YES,
  so the helper loads with `pfctl -f FILE` directly.
* pf was loaded but disabled on the VM (`pf_enable: NO`, no `/etc/pf.conf`). The tool reports
  "pf is not enabled at boot" and never enables it by itself.

## Live run of the finished tool (scratch FreeBSD 15.1 VM, ssh session on the management interface)

Setup: a throwaway pf.conf starting with `pass quick` for the management interface, an `epair`, pf
enabled with a dead-man switch that would disable it. All checked through the real TUI over `ssh -tt`.

* First run: `p` placed the three blocks one by one (suggested line, preview, countdown, keep).
* NAT, a port forward (its pass rule added together) and a block-in policy for both families were
  applied, loaded (`pfctl -sr` showed them) and the ssh session stayed up. The preview warned about
  ICMPv6 and pf not enabled at boot.
* Unconfirmed change: after the timer the file was byte-identical to the original, the loaded rules
  were back, no guard record left.
* `n` (undo) at the countdown: byte-identical file.
* The ssh client killed with `kill -9` right after a change: rolled back by the guard, file
  byte-identical.
* A file edited between preview and apply: refused ("pf.conf changed since the preview was made").
* A hand-edited line inside a block: that block shown read-only with its line number; the other
  blocks stayed editable.
* `uninstall.sh --strip-markers`: programs, gate and sudoers file removed, only the marker comment
  lines deleted, all rules kept, `pfctl -nf` still accepts the file, a copy kept.
* The tool test suite also passed on FreeBSD (142 unit, 21 CLI, 4 gate tests).

Not verified: real NIC drivers, a production ruleset, a power cut in the guard window, `pfctl -f`
behaviour with many existing states.

Test-driver note: with pexpect, a `WAIT` returns at once when the client has died, so a check after
`kill -9` needs a real sleep.

# Live verification of jails (2026-11-16)

A real **vnet** jail on the scratch VM (base set from the release, an `epair` given to the jail, no host interface touched) and a second jail sharing the host's network stack. `install.sh ACCOUNT --jail NAME` refused the shared-stack jail ("has no network stack of its own"), put the helper into the vnet jail through a process inside it, listed it, and wrote exact sudoers entries; a jail that someone added to the allowlist by hand but that is not in sudoers was still refused (`sudo: a password is required`), and the wrapper itself refused it for having no vnet. With `--jail vj`, vbsd-vpn created `wg0` inside the jail (config 0600, `start_if` and rc.conf lines inside the jail; the host got none of them); an `apply --guard` through the wrapper rolled back after the window, and a confirmed one stayed; all state files were inside the jail. vbsd-net and vbsd-fw read the jail's own interfaces and settings (`--status`). `uninstall.sh --jail` removed only the helper, the allowlist line and the sudoers entries; the tunnel in the jail kept running.

Found only by running it, and fixed: the allowlist is shared, so removing a jail for one tool took it off the list for the others (it now stays while another tool's sudoers file still lists it); and a plain install computed a jail list of one space, so it installed the wrapper and printed a jail hint with no jail named.

Not covered: pf inside a jail (only the read-only status was checked), vbsd-net changes inside a jail, a jail with a read-only `/usr/local`.
