# Configuration and options

Every tool works with no configuration file. A file is only needed to reach the router over ssh by default, or to
change one of the settings below. It lives at `~/.config/vbsd-<tool>/config.toml` (or under `$XDG_CONFIG_HOME`),
is plain TOML, and a key the tool does not know is an error that names it, so a typo is never silently ignored.
A command-line option overrides the file.

## Options the six tools besides `vbsd-ids` have

`vbsd-ids` has its own, listed under it below.

| Option | Config key | Meaning |
|---|---|---|
| `--config FILE` | | use this config file |
| `--host ROUTER` | `host` | reach the router over ssh instead of running on it |
| `--user NAME` | `user` | the account on the router (see the table below for the default); `root` is refused |
| `--local` | `local = true` | run on the router itself (cannot be combined with `host`). `vbsd-net`, `vbsd-fw` and `vbsd-vpn` need either `--local` or a host; `vbsd-dhcp`, `vbsd-dns` and `vbsd-devices` run on the router unless a host is given |
| `--jail NAME` | `jail` | manage the tool's service inside this jail |
| `--status` | | print one line about the tool and exit; exit status 1 when nothing could be read |
| `--json` | | with `--status`: print JSON instead of the line |
| `--version` | | the version |

The default account for `--host`:

| Tool | Default `user` |
|---|---|
| `vbsd-net` | `netadmin` |
| `vbsd-fw` | `fwadmin` |
| `vbsd-vpn` | `vpnadmin` |
| `vbsd-dhcp` | `dhcpadmin` |
| `vbsd-dns` | `dnsadmin` |
| `vbsd-devices` | `devadmin` |
| `vbsd-ids` | `alertview` |

The tools that change files need the helper installed and the sudo rule for your account; without it they run
read-only and say so.

## The countdown: `vbsd-net`, `vbsd-fw`, `vbsd-vpn`

| Key | Default | Range | Meaning |
|---|---|---|---|
| `guard_seconds` | 60 | 10 to 600 | how long you have to confirm a change that could cut you off |

`vbsd-net` also has `autodetect_seconds` (0 turns it off, or 2 to 600; by default 5 on the router and 15 over
ssh): how often the list of cards is read again while no form is open, so a card you plug in shows up.

## vbsd-devices

```toml
kea_conf = "/usr/local/etc/kea/kea-dhcp4.conf"   # only if you read a copy from elsewhere
helper = "/usr/local/sbin/vbsd-devices-admin"
domain = "lan"                 # added to names: printer -> printer.lan
names = "none"                 # "none" keeps the name as the reservation's hostname; "adguard" adds a DNS rewrite
adguard_url = "http://127.0.0.1:3000"
adguard_user = "admin"
adguard_password_file = "~/.config/vbsd-devices/adguard.pass"   # one line, mode 0600
not_seen_days = 45             # switches on "reserved device not seen for N days" in the tidy-up
[labels]
10 = "Servers"                 # names for subnet ids
```

## vbsd-ids

Options: `--config FILE`, `--router HOST` (this tool's name for the router to reach over ssh), `--user NAME`,
`--local` (run on the router itself), `--rules-dir DIR`, and two commands: `vbsd-ids update-rules` (downloads the
rules; the only use of the network besides ssh) and `vbsd-ids print-sudoers` (the sudoers file for local mode). It
has no `--jail`, `--status` or `--json`.

```toml
router = "<router-address>"    # required, or pass --router
local = false                  # true: run on the router itself
user = "alertview"
rules_dir = "/path/to/rules"   # local copy of the rules (default ~/.local/share/vbsd-ids/rules)
et_version = "8.0.0"           # rule-set version path used by the rule update (default 8.0.0)
[labels]
eth0 = "WAN"                   # show a label instead of the raw interface name
```

## `vbsd-dhcp` and `vbsd-dns`

Only the common options above: `host`, `user`, `local` and `jail`. Everything else they do is decided by what you
enter on their screens, not by a config file.

## Environment

`NO_COLOR` (any value) turns colours off in every tool. `XDG_CONFIG_HOME` moves the config folder.
