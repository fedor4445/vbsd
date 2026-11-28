# Files each tool touches

Everything a tool writes is a plain file you can open and read. The tools never write anywhere else.

## Programs and permissions, the same for every tool

| File | What it is |
|---|---|
| `/usr/local/bin/vbsd-<tool>` | the program you run |
| `/usr/local/sbin/vbsd-<tool>-admin` | the root helper: the only part that changes files |
| `/usr/local/libexec/vbsd-<tool>-gate` | the ssh gate for the restricted remote account |
| `/usr/local/libexec/vbsd-<tool>-jail` | the jail wrapper (present when a jail was set up) |
| `/usr/local/etc/sudoers.d/vbsd-<tool>` | lets your account run the helper's verbs, nothing else |
| `/usr/local/etc/vbsd-jails.allow` | the jails any vbsd tool may manage (shared) |
| `/var/db/vbsd-rcconf.lock` | an empty lock file shared by `vbsd-net` and `vbsd-vpn`: they never change `rc.conf` at the same time. Safe to delete when neither is installed. |
| `/var/db/vbsd-kea.lock` | an empty lock file shared by `vbsd-dhcp` and `vbsd-devices`: they never change the Kea config at the same time. Safe to delete when neither is installed. |
| `/var/db/vbsd-<tool>/backups` | private backups of what was replaced (root only) |
| `~/.config/vbsd-<tool>/config.toml` | your settings for the tool (optional) |

## What each tool changes

| Tool | Writes | Notes |
|---|---|---|
| `vbsd-net` | the network lines of `/etc/rc.conf` (via `sysrc`) | only `ifconfig_<if>` (the address, then any of `-rxcsum -rxcsum6 -txcsum -txcsum6 -tso -lro`), `ifconfig_<if>_ipv6`, `ifconfig_<if>_descr`, `vlans_<if>`, `defaultrouter`, `ipv6_defaultrouter`, `gateway_enable`, `ipv6_gateway_enable`, `ip6addrctl_policy` and `rtadvd_*`; every other line is left as it is. One marked block of three lines in `/etc/sysctl.conf` while ARP logging is switched off. Guard state in `/var/db/vbsd-net`. |
| `vbsd-fw` | three marked blocks in `/etc/pf.conf` | `# vbsd-fw begin nat` ... `# vbsd-fw end nat`, and the same for `rdr` and `filter`. Everything outside the markers stays byte for byte. |
| `vbsd-vpn` | `/usr/local/etc/vbsd-vpn/wgN.conf` (0600), `/etc/start_if.wgN`, rc.conf lines | the rc.conf words are `cloned_interfaces` (only its own word), `ifconfig_wgN`, `ifconfig_wgN_ipv6`, `ifconfig_wgN_descr`; Tailscale: `tailscaled_enable` and the `tailscale` settings. |
| `vbsd-dhcp` | `subnets.json` next to the Kea config, one include line in `kea-dhcp4.conf`, the interface list in it | the include line is added by the setup and removed by the eject; only the interface list is edited otherwise. |
| `vbsd-dns` | `/var/unbound/conf.d/vbsd-dns.conf` | one file; nothing else is edited. |
| `vbsd-devices` | `reservations-<id>.json` next to the Kea config, one include line per subnet | optionally AdGuard Home rewrites through its web interface. Remembers when devices were last seen in `~/.local/state/vbsd-devices`. |
| `vbsd-ids` | Suricata's `disable.conf`, `enable.conf` and `threshold.config` | backups in `/var/backups/vbsd-ids`, rule builds in `/var/db/vbsd-ids-build`. |

## What each tool only reads

`vbsd-net` and `vbsd-fw` read `ifconfig`, `netstat -rn`, `pfctl -s...` and device descriptions (`sysctl`);
`vbsd-vpn` reads `wg show` (with keys filtered out) and `tailscale status`; `vbsd-dhcp` and `vbsd-devices` read the
Kea config with the files it includes, the lease file and the neighbour table; `vbsd-dns` reads the resolver's
status and counters; `vbsd-ids` reads Suricata's `eve.json`, logs and rule files.

## When a tool is removed

The uninstall script removes the programs, the gate, the jail wrapper (if no jail needs it) and the sudoers file.
It never touches the files in the second table above, and never deletes the backups. The remote account and its
`authorized_keys` line, if you made them, are yours to remove.
