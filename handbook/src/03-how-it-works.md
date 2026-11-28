# How the tools work

Every tool is built the same way, so once you know one you know the shape of all of them. This
chapter explains the parts, once, so the tool chapters can get straight to the jobs.

## Three pieces

Each tool has three pieces on the router:

- **The program** (`vbsd-net`, `vbsd-fw`, and so on): the screen you use. It runs as your ordinary
  user. It can read a lot, and it shows you previews, but it cannot write to system files.
- **The helper** (`vbsd-net-admin`, `vbsd-fw-admin`, and so on): a small program owned by root. It is
  the only part that changes anything. It accepts a short, fixed list of requests, checks every value
  in them, and refuses anything else. It never accepts raw text to write into a file.
- **A sudoers file**, which says exactly which helper commands your account may run as root, and
  nothing more.

You can see what the sudoers file allows before you install it. Every helper can print it:

```text
{{#include ../captures/03-sudoers.txt}}
```

Each line is one exact command shape: the verb, and for the ones that take an argument, the exact
number and kind of characters (a hash of 64 hexadecimal digits, a timer id of digits). There is no
`*` in it, so the account cannot pass extra words. That is the whole of the privilege the tool has.

## What happens on every change

The same steps, whatever the tool:

1. You fill in a short guided form. The tool turns your answers into a structured request.
2. It shows a **preview** of exactly which lines or settings will change. Nothing has happened yet.
3. You confirm. The helper checks that the file is still the one the preview was made from, and
   refuses if it has changed.
4. It makes a **backup**, applies the change, and **checks** the result with the system itself
   (for example: is the new address really on the interface, did `pfctl` accept the rules).
5. If any step fails, it puts the old file back.

If you change your mind, press `Esc` at any point before the final confirmation: nothing is written.

## The rollback timer

Some changes can cut off the very connection you are using to make them: a wrong address on the card
your ssh session arrives on, a firewall rule that blocks ssh, a tunnel that takes over your route.
For these, **vbsd-net, vbsd-fw and vbsd-vpn** use a rollback timer. `vbsd-net` and `vbsd-fw` arm it for
every change you make from another machine, and for every change you make inside an ssh session to the router
itself, even when the session comes in on an address that belongs to no card they can list (a link-local or
tunnel address). `vbsd-vpn` arms it only for a change that could cut
your session (the interface it arrives on, or a default route inside a tunnel).

Before applying the change, the helper starts a separate process and checks that it is running. Only
then does it apply the change. Then the tool asks you:

```text
{{#include ../captures/03-countdown-1.txt}}
```

(This is a real screen: `vbsd-net` reaching a router over ssh and changing the label of a spare network
card. The count down is seconds left before the router undoes the change by itself.)

- Press **`y`** within the time (60 seconds by default) and the change stays. The time is counted by the
  router, from the moment the timer started: applying a change can take several seconds, and the screen
  counts down from what the router says is left, not from the full time. If the apply took longer than the
  time, the screen says at once that the router has already put the old settings back.
- Press **`n`**, or do nothing, or lose the connection, and the separate process puts the old
  settings back by itself. Pressing `n` undoes it at once:

```text
{{#include ../captures/03-countdown.txt}}
```

  Letting the time run out does the same thing a little later. It does not depend on your ssh session, so a dropped connection does not
  matter: the router recovers on its own.

If a change looks as if it could cut you off, the preview says so, and you must press `y` twice to go
on. The time can be changed with `guard_seconds` in the tool's config file (10 to 600 seconds).

One limit to know: the timer covers a lost connection, not a power cut during the waiting time.

**vbsd-dhcp, vbsd-dns, vbsd-devices and vbsd-ids** do not use the timer, because their changes cannot cut your
connection (a DHCP or DNS setting is not how you are connected over ssh). They rely on the checks: a change is
accepted only if the service it concerns (Kea, Unbound, AdGuard Home, Suricata) takes the new settings, and is
undone if not. If Kea is stopped, `vbsd-dhcp` and `vbsd-devices` save the checked file and say that nothing was
loaded until Kea starts.

## Read-only mode

If the helper is not installed, or your account is not allowed to use it, the tool still starts and
shows everything it can read. The footer says `read-only:` and gives the reason, and the keys that
would change something tell you why they do nothing. A setting the tool cannot safely model (a
hand-written line it does not understand) is shown too, marked read-only, and is never rewritten.

## Using a tool from another machine

Each tool can run on your own computer and manage the router over ssh:

```text
$ vbsd-net --host router.example --user netadmin
```

Everything goes through the same helper and the same checks and timer. On the router you give the
tool a **dedicated account** and a **restricted ssh key**. In that account's `authorized_keys`, the key
is tied to a small script, the **gate**, instead of a shell:

```text
restrict,from="192.0.2.50",command="/usr/local/libexec/vbsd-net-gate" ssh-ed25519 AAAA... vbsd-net
```

The gate passes on only the helper's own commands, in the exact shapes the sudoers file allows, and
refuses everything else. Whoever holds the key can change the router's settings, but only through the
tool's own forms, and always with the timer. Keep the key private. Each tool's
`contrib/freebsd/README.txt` has the full steps.

## Who can do what: one account locally, one key per tool remotely

**Locally**, the account you install for may run every installed tool's helper through `sudo`. The
tools do not guard against each other: whoever is logged in as that account can use any of them.
That is a fair trade on a router with one administrator, where the account is you. Giving each tool
its own local account would not help much, because every one of those accounts would be yours, and
anything that takes over your login takes them all.

What keeps each helper small is the sudoers file: exact commands, no `*`, and the helper builds the
file text itself from a structured request, so a caller cannot hand it text to write. If you want a
tool left off a router altogether, do not install it (`--apps net,fw` installs only those).

**Remotely**, give each tool its own account and restricted key, as above. Someone with only the
`vbsd-dhcp` key can reach `vbsd-dhcp`'s forms and nothing else. This is the place to separate
tools, for instance if another person may edit reservations but nothing more.

## Tools inside jails

`vbsd-net`, `vbsd-fw`, `vbsd-vpn`, `vbsd-dhcp`, `vbsd-dns` and `vbsd-devices` can also manage a **vnet jail** (a jail with its
own network stack) from the host:

```text
$ vbsd-net --jail web
```

The helper runs inside the jail, so the jail's own files are the ones that change; the host never
reads or writes under the jail's folder. It works with any jail manager, because it only uses `jls`
and `jexec`. Nothing changes for you if you do not use jails. To set a tool up for a jail, give the
installer the jail's name while it is running:

```text
$ sh vbsd-install --apps net --jail web
```

A jail that shares the host's network stack is refused for `vbsd-net`, `vbsd-fw` and `vbsd-vpn`,
because the change would land on the host. `vbsd-ids` has no jail mode.

## Where each tool keeps things

| | Writes to | Keeps its own state in |
|---|---|---|
| `vbsd-net` | `/etc/rc.conf` (only the network lines) | `/var/db/vbsd-net` |
| `vbsd-fw` | three marked blocks in `/etc/pf.conf` | `/var/db/vbsd-fw` |
| `vbsd-vpn` | WireGuard configs, `/etc/start_if.wgN`, rc.conf lines | `/var/db/vbsd-vpn` |
| `vbsd-dhcp` | `subnets.json` next to the Kea config, one include line in it, the interface list | `/var/db/vbsd-dhcp` |
| `vbsd-dns` | one file, `/var/unbound/conf.d/vbsd-dns.conf` | `/var/db/vbsd-dns` |
| `vbsd-devices` | `reservations-<id>.json` next to the Kea config, AdGuard rewrites | `/var/db/vbsd-devices` |
| `vbsd-ids` | Suricata's `disable.conf`, `enable.conf` and `threshold.config` | backups in `/var/backups/vbsd-ids`, rule builds in `/var/db/vbsd-ids-build` |

The reference at the end of the book lists every file in full.
