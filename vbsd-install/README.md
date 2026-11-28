# vbsd-install

Choose which tools of vbsd, a FreeBSD router toolkit, to put on a plain FreeBSD router, see why you would want each, and see how the installed ones are doing.

| Tool | What it does |
|---|---|
| `vbsd-net` | network setup: interfaces, addresses, routes |
| `vbsd-fw` | firewall: NAT, port forwards, a basic pf policy |
| `vbsd-vpn` | WireGuard tunnels, and Tailscale |
| `vbsd-dhcp` | DHCP server: subnets, pools, gateway and DNS for clients |
| `vbsd-dns` | DNS resolver: who may ask, upstreams, local names, blocked domains |
| `vbsd-devices` | DHCP reservations and DNS names for the devices on your networks |
| `vbsd-ids` | Suricata alerts and rules |

`vbsd-install` is a short `sh` stub that builds and runs the installer program in this folder
(Rust, `cargo build --release`). It needs `cargo` (`pkg install rust`), `git` (`pkg install git`) when
the sources are not next to the stub, `sudo` (or `doas`), and about 2 GB of memory for the compile. The
first start builds the installer (about a minute); later starts are instant.

**How it was made.** It was written with Claude through Claude Code. The author directed and tested
it but did not write the code by hand.

## Use

At a terminal, with no options that name tools, it opens the chooser:

```
sh vbsd-install
```

Every tool is listed with one plain sentence, and **nothing is chosen** (there is no "choose all" key).
The part under the list tells you about the tool under the cursor, from that tool's own
`contrib/why.txt`: why you would want it, what it needs, what it adds, what removing it leaves. Space
chooses, Enter shows the whole description, `i` installs and `x` removes what you chose, `d` only downloads the sources of the toolkit (to read the
descriptions first; nothing is built or installed), `h` shows health, `s` starts an installed tool, `q` quits.

`i` and `x` open a last screen that lists the exact commands, before anything runs. Only `y` runs them.
While they run the screen is handed to them, so `sudo` can ask for your password. A failure stops only
that tool. `h` runs each installed tool's own `--status` (read-only, five seconds at most each) and
shows its line; `r` reads again. The chooser fixes nothing and keeps no state of its own beyond the
sources folder.

The chooser is not an appliance: no first-boot wizard, no presets, no automatic updates, nothing is
installed that you did not choose, and the tools do not need it.

Any option that says what to do keeps the plain questions and output, so scripts and examples work as
they always did:

```
sh vbsd-install --ask                # the numbered questions instead of the screens
sh vbsd-install --all                # every tool
sh vbsd-install --apps net,vpn       # only these (names without the vbsd- prefix)
sh vbsd-install --apps vpn --account admin --jail web   # also set the tool up for a vnet jail
sh vbsd-install --all --dry-run      # show exactly what would run, change nothing
sh vbsd-install --uninstall --all    # take them off again
sh vbsd-install --list
```

Run it as an ordinary user with sudo, not as root. It fetches the sources once (`git clone --depth 1`
of the whole repository, into `~/.cache/vbsd-install/src/vbsd`), or takes them from `--from DIR` (a
clone of the repository: a folder holding `vbsd-net`, `vbsd-fw`, ...). Then for each tool it:

1. builds it **as you** with `cargo build --release --locked`;
2. runs that tool's own `contrib/freebsd/install.sh ACCOUNT [--jail NAME]...` through sudo. Only
   this step runs as root.

The account is the unix account that will run the tools on the router (or the dedicated account a
remote copy of a tool logs in as); it defaults to you and can never be root. Each tool's installer
makes its own checks first, keeps `*.prev` copies of what it replaces, checks that sudoers still
parses, and changes nothing if a check fails. The chooser changes nothing itself.

A failure in one tool does not stop the others: it is listed at the end and the exit status is 1.
`vbsd-ids` has no jail mode, so jails are not applied to it.

## What you are trusting

The installer fetches the toolkit's source and builds the tools you chose, and then **runs that tool's `install.sh` as
root**. That is the same trust as installing any program from source: read what you fetch if it
matters. `--ref TAG` pins a release instead of the newest source, `--from DIR` uses sources you
already checked, and `--dry-run` shows the commands first. The installer itself only starts those
steps; it writes nothing of its own to the router.

## Uninstall

`sh vbsd-install --uninstall --all` runs each tool's own `uninstall.sh` from the sources kept in
`~/.cache/vbsd-install/src/vbsd` (or `--from`). The tools are built so that the router keeps running
without them: tunnels, firewall rules, DHCP and Suricata settings are ordinary FreeBSD files that
stay as they are. Delete `~/.cache/vbsd-install` afterwards if you want the sources gone.

## Options

| Option | |
|---|---|
| `--all`, `--apps LIST` | which tools |
| `--account NAME` | the account that runs the tools (default: you) |
| `--jail NAME` | repeatable; not for `vbsd-ids` |
| `--from DIR` | use sources from `DIR/vbsd-<name>` (a clone of the repository); nothing is fetched |
| `--ref REF` | a tag or branch to fetch |
| `--ask` | the numbered questions instead of the screens (also when options are given) |
| `--dry-run`, `--yes` | show the plan only, or skip the go-ahead |

The sources are fetched from `https://github.com/fedor4445/vbsd`, one repository holding every tool;
set `VBSD_REPO_URL` to use a mirror or a fork.

## Tests

`cargo test` runs 62 tests without a terminal: the options and messages (held to what the old shell
installer printed on FreeBSD, with 25 golden cases in `tests/golden`), the plan text, installed-tool
detection, health outcomes (ok, down, failing, no answer, missing), the screens driven by key presses on
a fake terminal (nothing chosen at the start, no choose-all key, the last screen listing exactly what
runs, small terminals), running tool by tool with a failure stopping only its tool, and that the stub
is valid `sh`, passes every argument on and contains no install logic.

License: BSD-2-Clause.
