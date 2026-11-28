# Findings from the spike (FreeBSD 15.1-RELEASE, scratch VM)

All commands were run as root on a scratch VM with documentation addresses only. The VM was
restored afterwards (no wg interface, no `start_if` file, no rc.conf lines, no jail).

## Boot and loading

- `ifconfig wg9 create` loads `if_wg.ko` by itself (the module was not loaded before). No
  `kld_list` or `if_wg_load` is needed.
- `netif` sources `/etc/start_if.<if>` (network.subr, around line 1248) before it configures the
  interface. With `cloned_interfaces="wg9"`, `ifconfig_wg9="inet 10.77.0.1/24"` and
  `ifconfig_wg9_ipv6="inet6 fd00:77::1/64"`, `service netif start wg9` printed
  `Created clone interfaces: wg9.`, loaded the config from `start_if.wg9` (listen port and peer
  present) and set both addresses. This is the reboot path.
- `sysrc cloned_interfaces+="wg7"` and `-=` keep the other words (`lo1 wg9` -> `lo1`).
  `sysrc -x` removes a variable.

## wg(8) commands that work

- `wg setconf IF FILE` and `wg syncconf IF FILE` take a plain wg(8) file. Keys from other
  config formats are rejected: `Line unrecognized: 'Address=10.0.0.1/24'` then `Configuration parsing error`. The
  error text does not echo key material (checked with a file that held a private key plus an
  unknown key).
- Relative file names fail inside `jexec`; always pass absolute paths.
- `wg syncconf` keeps an established session: the latest-handshake time of the existing peer was
  identical before and after adding a peer. `wg setconf` resets the interface (new handshake).
- Peers are stored with addresses in the order the kernel prefers (`fd00:77::2/128, 10.77.0.2/32`),
  not the file order.
- A handshake is real only between two separate endpoints. Two `wg` interfaces in the default
  vnet, listening on 51909 and 51908 with `Endpoint = 127.0.0.1:PORT`, and **no shared address
  between them**, handshook: `latest handshake: 3 seconds ago`, `124 B received, 392 B sent`.
  The first initiation is lost if the other side is not configured yet; the retry comes about 5
  seconds later, so a test must wait ten seconds or configure the listener first.
- Pinging an address that is local to the host never uses the tunnel. A vnet jail plus epair did
  not carry the UDP packets in this VM, so the two-instance loopback form above is the test
  method.
- `wg genkey` prints 44 characters plus newline. `wg pubkey` of a bad key: `wg: Key is not the
  correct length or format`.

## Which read forms print secrets (searched with fixed strings)

| command | private key | preshared key |
|---|---|---|
| `wg show IF` (default) | hidden | hidden |
| `wg show IF interfaces / public-key / peers / endpoints / allowed-ips / latest-handshakes / transfer / persistent-keepalive / fwmark / listen-port` | no | no |
| `wg show IF private-key` | **yes** | no |
| `wg show IF preshared-keys` | no | **yes** |
| `wg show IF dump` | **yes** (first line) | **yes** |
| `wg showconf IF` | **yes** | **yes** |
| `wg show all` | no | no |

So the helper only ever runs the safe forms: `wg show IF` (parsed text), `latest-handshakes`,
`transfer`, `endpoints`, `peers`, `listen-port`, `public-key`. `dump`, `showconf`, `private-key`
and `preshared-keys` are never run. Default `wg show` prints `private key: (hidden)` and
`preshared key: (hidden)`; the output is still filtered line by line as a second layer.

## Output shapes used later

- `wg show IF` text: `interface: wg9`, `  public key: K`, `  private key: (hidden)`,
  `  listening port: N`, blank line, `peer: K`, `  preshared key: (hidden)`,
  `  endpoint: A:P`, `  allowed ips: a, b`, `  latest handshake: 3 seconds ago`,
  `  transfer: 124 B received, 392 B sent`, `  persistent keepalive: every 25 seconds`.
- `latest-handshakes`: `PUBKEY<TAB>UNIXTIME` (0 = never). `transfer`: `PUBKEY<TAB>RX<TAB>TX`.
  `endpoints`: `PUBKEY<TAB>ADDR:PORT` or `(none)`. `persistent-keepalive`: `PUBKEY<TAB>SECONDS` or `off`.
- Local mode reads: `wg show IF latest-handshakes|transfer|endpoints|peers|listen-port|public-key`
  plus `ifconfig IF`; the helper wraps them.

## Not verified here

A vnet-jail pair through an epair (packets did not arrive; not needed). Real clients. A real
reboot (the `netif start` path was run instead).

## Live results with the tool (same VM, `if_wg` unloaded and files removed afterwards)

- Create, peer with a real handshake against a second instance (`latest handshake` seconds after
  the sync), client config, disable, enable, remove peer, remove interface: all as previewed; the
  config stayed 0600 and no key was ever on screen (checked against the keys on the router).
- Rollback with the session pretended to arrive on `wg9` (`SSH_CONNECTION` set): countdown, no
  confirmation, the peer was gone when the window ended (`guard_seconds = 10` for the test), `n`
  undid it at once, `kill -9` of the client was rolled back by the router, `y` kept it.
- A config edited between preview and apply: `not applied: the config changed since the preview was
  made; nothing was changed`.
- A foreign `/etc/start_if.wg5`: the new interface of that name is refused and the file is intact.
- A hand-edited config (`Table = off`) is listed read-only with the line number and setting name.
- Boot path: `ifconfig wg9 destroy` then `service netif start wg9` printed `Created clone
  interfaces: wg9.` and the interface came back with its address, description, port and peer.
- Uninstall left the interface up and every file and rc.conf line in place.
- Limited account: `show-vpn-conf extra`, `confirm 1`, `guard-run ...`, `apply abc` and
  `apply SHA --guard 5` all got `sudo: a password is required`.
- From another machine, through a key restricted to `vbsd-vpn-gate`: `--status`, adding and
  removing a peer; `id` and `guard-run` over that key exited 2.

## Found only by running it

- `wg setconf` fails for the whole config when a peer endpoint is a host name that does not
  resolve, so endpoints must be IP addresses (a name that cannot be looked up at boot would stop the
  whole tunnel from loading).
- After a countdown ran out the first re-read could still show the peer: the router's own rollback
  was running at that moment. The screen now reads again three seconds later.
- A `start_if.wgN` file with no config next to it was invisible to the screens, so the new-interface
  preview did not mention it (the helper refused it at apply). It is now reported as its own
  read-only entry.

## Not verified

Real clients (a phone or laptop), NAT or routing of client traffic through the tunnel, a real
reboot, a power cut during the guard window, a default route inside a tunnel (not detected).

# Live verification of jails (2026-11-16)

A real **vnet** jail on the scratch VM (base set from the release, an `epair` given to the jail, no host interface touched) and a second jail sharing the host's network stack. `install.sh ACCOUNT --jail NAME` refused the shared-stack jail ("has no network stack of its own"), put the helper into the vnet jail through a process inside it, listed it, and wrote exact sudoers entries; a jail that someone added to the allowlist by hand but that is not in sudoers was still refused (`sudo: a password is required`), and the wrapper itself refused it for having no vnet. With `--jail vj`, vbsd-vpn created `wg0` inside the jail (config 0600, `start_if` and rc.conf lines inside the jail; the host got none of them); an `apply --guard` through the wrapper rolled back after the window, and a confirmed one stayed; all state files were inside the jail. vbsd-net and vbsd-fw read the jail's own interfaces and settings (`--status`). `uninstall.sh --jail` removed only the helper, the allowlist line and the sudoers entries; the tunnel in the jail kept running.

Found only by running it, and fixed: the allowlist is shared, so removing a jail for one tool took it off the list for the others (it now stays while another tool's sudoers file still lists it); and a plain install computed a jail list of one space, so it installed the wrapper and printed a jail hint with no jail named.

Not covered: pf inside a jail (only the read-only status was checked), vbsd-net changes inside a jail, a jail with a read-only `/usr/local`.

# Tailscale, live (2026-11-16)

On the scratch VM (the `tailscale` package, a real tailnet, one single-use auth key typed by the owner into
a 0600 file that was only ever redirected into the helper's standard input).

- Before the service runs, `show-ts` says `NotRunning`; `show-ts-prefs` fails with the daemon's own words
  (the TUI shows no settings then). After `ts-enable` it says `NeedsLogin`.
- A login with the key worked; the key was in no output, no argument, no file left in the state folder.
- Found live: **a login resets the settings** made before it (routes, shields, host name went back to the
  defaults). The tool now offers settings only when the router is logged in.
- Found live: `service tailscaled stop` can print "Waiting for PIDS" and exit with an error although the
  daemon is gone; the old order (stop, then `tailscaled_enable=NO`) left the boot setting on. Now the
  boot setting is written first, `onestop` is used, and a failing stop is accepted when the daemon is no
  longer running (and reported when it still is).
- Not an issue of the tool: FreeBSD's `timeout(1)` adopts the daemons a command starts and waits for
  them, so wrapping a script that starts `tailscaled` in `timeout` never returns.
- Settings: routes (v4 and v6), exit node, accept routes, shields up, host name all set and read back; a
  stale hash and a hostile host name refused; the same value twice refused; down and up kept the settings;
  everything put back. Backups are 0700 folders with 0600 `ts.json`.
- TUI through `ssh -tt`: the Tailscale screen, the preview with warnings, apply, the masked key field.

Decision (2026-11-16, owner): Tailscale changes get the rollback timer. `ts-apply SHA --guard N` arms the
guard first; the guard restores the newest backup, which for Tailscale puts back the old settings and
reconnects if the change disconnected. The TUI uses it for disconnecting, accepting routes and anything
while the session arrives through `tailscale0`. Tested with a fake `tailscale` only (the login key was
single-use and is spent); the guard itself was verified live for tunnels.

Not covered: Tailscale inside a jail on a real jail (needs the package and /dev/tun there), and exit
nodes or subnet routes carrying traffic (they need approval in the admin console).
