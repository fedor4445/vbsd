# vbsd-dhcp

A terminal UI for the DHCP server on a vanilla FreeBSD router: which networks it serves, the address
pools, and what clients are told (gateway, DNS servers, domain, time servers, lease time). It configures
Kea (DHCPv4) through short guided steps, with a preview of exactly what will change and an automatic
undo, instead of editing config files by hand. Vi-style keys.

It is part of vbsd, a FreeBSD router toolkit: small, independent tools for running a plain FreeBSD router without a
web-GUI layer on top. Each tool edits only its own files and nothing on your router depends on it:
you can uninstall it and the router keeps working. vbsd-devices (devices, reservations, leases) is
its neighbour: vbsd-dhcp does the networks, vbsd-devices does the machines in them, and the two never
write the same file.

**The toolkit.** vbsd-net (interfaces and addresses), vbsd-fw (NAT and pf), vbsd-vpn (WireGuard and Tailscale), vbsd-dhcp (the DHCP server's subnets), vbsd-dns (the DNS resolver), vbsd-devices (reservations and local names), vbsd-ids (Suricata). Each works alone, runs on the router or from another machine over ssh, and can be removed without breaking the router; `vbsd-install` installs any of them.

**How it was made.** It was written with Claude through Claude Code. The author directed and tested
it but did not write the code by hand.

**Status.** Early. It was written for one home router and tested on a FreeBSD 15.1 virtual machine
with Kea 3.2.1. See "What it has not been tested on" before you trust it with a router that matters
to you. DHCPv4 only for now; DHCPv6 and router advertisements are the next round.

## What it does

| Screen | What you do there |
|---|---|
| Overview | which interfaces Kea listens on, each subnet's pool use, warnings in plain words |
| Subnets | add, change or remove a subnet: network, pools, router, DNS servers, domain, time servers, lease time, interface |
| Listening | the interfaces Kea listens on |

A new subnet is suggested from an address of the router that no subnet covers yet (network, router,
DNS server and a pool in the middle of the range). Warnings: a subnet no interface is in, an interface
in a subnet that Kea does not listen on, no router, no DNS server, no pool, a router inside the pool,
a pool nearly full. `vbsd-dhcp --status [--json]` prints one line for scripts.

Kea configs it will not take over are refused with the reason, never guessed at: shared networks,
subnets whose options carry extra settings, an include it did not make.

## What changes, and how it is kept safe

vbsd-dhcp changes exactly three kinds of thing, all through the root helper `vbsd-dhcp-admin`:

* a file it owns next to your Kea config, `subnets.json` (the subnet list);
* one include line in your own Kea config, added once by the **setup** (`S`) and removed by the
  **eject** (`E`); and
* when you ask, the list of interfaces in your Kea config (that one value, every other byte stays).

Your reservations are never touched: each subnet keeps its `"reservations"` (an include line that
vbsd-devices owns, or reservations written inline), and any key of the subnet the tool does not
manage passes through. The helper takes a fixed list of verbs and never takes file text or an include
path from its caller (the TUI sends the few fields it manages and the helper writes the file).

Every change goes through the same steps:

1. it waits for any other change in progress (one change at a time), then refuses if the file is not
   the one the preview was made from (a hash guard);
2. it checks a scratch copy with Kea's own checker (`kea-dhcp4 -t`) and, if the checker refuses, shows
   Kea's own reason (the error line, not the warnings before it);
3. it keeps a private backup;
4. it installs the new file atomically and reloads Kea;
5. it checks the live config again and that Kea is still running; if any step fails, the old file goes
   back.

If Kea is **stopped**, nothing is reloaded: the checked file is saved, and the screen says the change
takes effect when you start Kea. A reload that Kea rejects at run time, while it keeps running on the old
config, cannot be seen from outside (Kea only logs it), and a reload does not make Kea notice an
interface that was created after it started: restart Kea then. Undo restores the newest backup through
the same checks, and will not undo the setup or the eject by accident.

The setup shows the change first (and says that comments inside the moved subnet list are lost; they
are not data), and keeps a backup. To leave, press `E`: the subnets go back inline and the include
line goes away. Then `sudo sh contrib/freebsd/uninstall.sh` removes the programs and the sudoers
file; it refuses while your Kea config still includes the tool's file, and never deletes the files
vbsd-dhcp made or the backups.

### Together with vbsd-devices

If you use both, run vbsd-devices' setup first. Reservations that are already in their own files
(`reservations-N.json`) keep working after vbsd-dhcp's setup: the include line simply moves with its
subnet into `subnets.json`. The other order works for reading, but vbsd-devices' setup does not edit a
subnet list that lives in another file (it says so and changes nothing); press `E` here first.

## Install

You need Rust, `sudo`, and Kea. From the top of the source tree:

```
cargo build --release
sudo sh contrib/freebsd/install.sh ACCOUNT
```

The installer checks everything first, keeps old programs as `*.prev`, and puts the old sudoers file
back if the combined files stop parsing. Read it before you run it; it is short. The sudoers file lists
exact command shapes (no `*`) and is generated by the program you built
(`vbsd-dhcp-admin print-sudoers ACCOUNT`).

## From another machine, and in a jail

`vbsd-dhcp --host ROUTER [--user ACCOUNT]` does everything the local mode does, through the same helper,
over ssh; the remote account is restricted to a gate script that passes on only the helper's own
commands with their exact argument shapes. A remote change has no rollback timer, because a DHCP change
cannot cut your ssh session; the helper puts the old file back when Kea refuses a change.
`contrib/freebsd/README.txt` has the steps. If Kea runs in a jail, `vbsd-dhcp --jail NAME` manages it
through the jail wrapper and the shared allowlist `/usr/local/etc/vbsd-jails.allow`.

## Config

`~/.config/vbsd-dhcp/config.toml` (a missing file means the defaults). The root helper does not read
it: it works on the FreeBSD package locations (`/usr/local/etc/kea/kea-dhcp4.conf`, backups in
`/var/db/vbsd-dhcp/backups`, reload with `keactrl reload -s dhcp4`).

```toml
host = "router.example"   # reach the router over ssh (default: this machine)
user = "dhcpadmin"         # the account there
jail = "kea1"              # a jail that runs Kea
```

## What has been verified

On a FreeBSD 15.1 virtual machine with Kea 3.2.1, through the real screens over `ssh -tt` and with a real
DHCP client in a vnet jail on an isolated test interface: setup, eject and a second setup, a subnet edit of
every field (two pools, DNS servers, domain, time servers, a 2 hour lease, an interface) that the client's
lease then showed, adding and removing a subnet and a listening interface, undo in both places, a stopped
Kea (saved, nothing reloaded), a refused change showing Kea's own reason, reservations outside a changed
network (warned about, then refused by Kea with the reservation named), the setup and eject order with
vbsd-devices, and `--status` over ssh. A code review's ten findings are fixed, each with a test. The
details, and what each check turned up, are in `docs/findings.md`.

## What it has not been tested on

- A real router. All live checks ran on one scratch virtual machine, with Kea listening on an
  isolated test interface and a client in a vnet jail.
- DHCPv6 and router advertisements (not built yet).
- The restricted ssh account and the jail wrapper with the real scripts (they are tested with stand-ins).
- Kea in a jail, and a Kea built without `keactrl`.
- Configs with shared networks, a database lease store, or host reservations by anything but a MAC
  address (these are refused or left alone as described above).
- Several pools with their own client classes in live traffic (they are preserved by the tool, and
  covered by tests, but only a plain pool was served to a real client).

See `docs/findings.md` for what the live checks turned up.

## License

BSD-2-Clause, see `LICENSE`.
