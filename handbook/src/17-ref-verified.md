# What has been verified

Everything in this book describes what the tools do. This chapter says how much of it has been **seen to work**,
and where, so you can judge how far to trust it with a router that matters to you.

## How the tools were tested

- **Automated tests** for every parser, every rule that decides whether a change is allowed, every verb of every
  helper, the screens' behaviour, and the install, uninstall, gate and jail scripts. Safety rules were checked by
  breaking the code on purpose and confirming a test notices.
- **A test machine**: a FreeBSD 15.1 virtual machine, driven through the real screens over `ssh -tt`, with real
  daemons (Kea 3.2.1, Unbound 1.25.1, `if_wg`, `pf`, Suricata 8) and, for DHCP, a real client in a jail on an
  isolated test interface. Nothing was tried on a router in use.
- **Hostile input**: the files and requests that reach the root helpers of `vbsd-dns`, `vbsd-dhcp`, `vbsd-net`,
  `vbsd-fw` and `vbsd-vpn` were fed tens of thousands of random and mutated values. The readers never crashed, no
  value could add a line or key of its own to a file the tool writes, and a refused request never changed a file.
  This found one real problem (a `vbsd-vpn` peer name with a line break could have added a setting), now fixed.
  The helpers also no longer write through a link left at their temporary file name. `vbsd-ids` was checked by
  reading only.
- **Reviews**: a code review of vbsd-dns and vbsd-dhcp found ten problems, all fixed, each with a test; the
  full test of every screen and key found five more, fixed the same way. A later review of every tool found
  more, which were fixed or ruled out the same way: a failed restore no longer cancels the waiting timer; a
  failed change no longer leaves a backup that hides an older one; the helpers no longer follow a link or wait
  on a pipe when they read a config file; the countdown counts what the router says is left; the shared locks
  wait at most 30 seconds; a big Kea lease file shows its newest rows. Each fix has a test, and the ones that
  touch a router were repeated on the test machine (a timer that ran out unconfirmed, a restore after a change
  by another tool, a refused link, a refused `root`). One finding was checked and found wrong (the sudoers
  rules do not allow extra words after a command).
- **Hardware offloads and dropping states** (the `a` screen of `vbsd-net`, the `X` key of `vbsd-fw`) were tried on the
  test machine's virtio card and with the real screens. The test turned up two faults that were fixed before this
  was written: `-rxcsum` alone leaves IPv6 checksums on, and an undo must not switch on a flag the driver keeps
  off. Not seen: a real card driver, and states being dropped with real connections open.
- **Waking a device** (`w` in `vbsd-devices`): on the test machine, with a temporary Kea subnet over the machine's
  own network, a capture on its card showed the packet leaving as one broadcast frame (destination ff:ff:ff:ff:ff:ff,
  from the machine's own address to the subnet's broadcast address, UDP port 9, 102 bytes: six 0xFF and the MAC
  sixteen times); a subnet the machine has no address in, an unknown subnet and a bad MAC were refused; and with a
  restricted account and the generated sudoers file, only the exact `wake` shapes got through sudo. Not seen: a
  real machine waking up, and the remote (ssh) path end to end (its pieces are covered by tests).
- **The whole-box screen** (`A` of `vbsd-net`): the address preference was applied, undone with `restore`, and the
  system's table read back (`ip6addrctl` showed the IPv4-mapped prefix with precedence 100 for "IPv4 first"); the ARP switch was set
  off and on again on the test machine and `/etc/sysctl.conf` came back byte for byte. The warning and suggestion
  about an IPv6 listening address in `vbsd-dns` are covered by tests only: the test machine has no global IPv6
  address.

## By tool

| Tool | Seen to work on the test machine |
|---|---|
| `vbsd-net` | editing a card (static IPv4 and IPv6), VLANs added and removed, forwarding on and off, the first-setup screen, the countdown (kept, undone, and rolled back by itself after the connection was lost), over ssh through the gate |
| `vbsd-fw` | placing the three blocks in order, NAT, port forwards with their pass rules, defaults and allow rules, reordering and removing, the lockout warnings, pf not loaded explained |
| `vbsd-vpn` | an interface with IPv4 and IPv6, peers (preshared key, endpoint, keepalive), the client config with no key on screen, a real handshake between two instances, enable and disable, removal, the boot path, the Tailscale service on and off, a login with a one-time key and settings |
| `vbsd-dhcp` | setup, eject and setup again, every field of a subnet (seen in a real client's lease), adding and removing subnets and listening interfaces, undo, a stopped Kea, Kea's own error shown, the order with `vbsd-devices` |
| `vbsd-dns` | names with reverse names, aliases, zones, blocking, per-domain forwarding, a TLS upstream accepted by the checker, listening addresses and the port, allow, refuse and deny answered from another machine, undo |
| `vbsd-devices` | setup, add, pin, change, remove, filter, tidy-up, a failing DNS step undone, over ssh through the gate, with the subnet list inside `vbsd-dhcp`'s file |
| `vbsd-ids` | every screen, enabling and disabling a rule with the live rebuild and reload |

## Not seen to work

- **A real router.** All live checks ran on virtual machines.
- **Jail mode** end to end for every tool (the helper's reads and changes and the wrapper's refusals were checked
  with stand-ins, not Kea or Unbound serving from inside a jail).
- **DNS over TLS to a real server**, the package version of Unbound, DHCPv6 and router advertisements (not built),
  and a Kea or Unbound that is not the one in the test machine's version.
- **Tailscale** beyond login, settings and the service switch (exit nodes and subnet routes carrying traffic).
- **`vbsd-ids`** "update now" and rule-source switches (they download from the internet), and live alerts.
- **Reloads Kea rejects at run time** while it keeps running (invisible from outside; Kea only logs them), and
  interfaces created after Kea started (a restart of Kea is needed).

Each tool's README and `docs/findings.md` keep the detail: what each check turned up, and what is still open.
