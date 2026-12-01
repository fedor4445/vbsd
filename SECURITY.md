# Security

vbsd runs on a router, with root rights, and edits the files that decide what reaches your networks.
A security problem in it can matter, so please report one privately.

## Reporting a problem

Use **Report a vulnerability** on the [Security tab](https://github.com/fedor4445/vbsd/security) of
this repository. Only the maintainer sees the report. Please do not open a public issue, pull request
or discussion for a security problem.

Useful things to include:

- which tool and version (`vbsd-fw 0.1.0`, for example), and the FreeBSD version
- whether the tool ran on the router (`--local`) or reached it over ssh
- what you did, what happened, and what you expected
- a way to reproduce it, if you have one

This is a one-person project. You should hear back within a week. Once a problem is confirmed, a fix
is published as a new version on crates.io and in this repository, and you are credited in the
advisory unless you would rather not be.

## Supported versions

Only the newest published version of each tool gets security fixes. If you are on an older version,
update first and check that the problem is still there.

## What counts

Examples of what to report:

- a way for a user without root to make a root helper (`vbsd-*-admin`) do something other than its
  own exact commands, or to widen the `sudo` rules a tool generates
- a tool writing a file it should not, following a link it should not, or leaving a secret (a
  WireGuard private key, a Tailscale auth key) readable by other users, in a backup or in a log
- a firewall, DNS or DHCP setting that ends up more open than what the tool showed before you
  confirmed it
- the rollback timer failing to put the old files back, leaving the router reachable in a way you
  did not choose

Not a problem in vbsd itself, though still worth a normal issue if the tool's advice was wrong:
weaknesses in FreeBSD, pf, Kea, Unbound, WireGuard, Tailscale or Suricata, or a setting you chose on
purpose.
