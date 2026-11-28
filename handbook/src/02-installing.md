# Installing

## What you need

- A machine running FreeBSD (the tools were developed and tested on 15.1).
- An ordinary user account that can use `sudo` (or `doas`). Do not run the installer as root.
- `cargo` and `git`: `pkg install rust git`. The tools are built from source on your machine.
- About 2 GB of memory for the build. Compiling takes several minutes.
- Console or other out-of-band access to the machine, in case a mistake cuts your network.

## The installer

`vbsd-install` installs any of the tools, or none: you choose, and from the first screen you can see what
each one is for. It is not a setup wizard. It decides nothing for you, nothing is chosen when it opens, and
the tools work the same whether or not you ever run it again.

The `vbsd-install` file is a short `sh` stub. It builds the installer program (written in Rust, next to it
in the repository) with `cargo` and runs it, so the first start takes about a minute; later starts are instant. Get
the stub onto the router and run it as your ordinary user, from a terminal:

```text
$ fetch https://raw.githubusercontent.com/fedor4445/vbsd/main/vbsd-install/vbsd-install
$ sh vbsd-install
```

The stub fetches the whole toolkit (one repository, `https://github.com/fedor4445/vbsd`, every tool a
folder in it) into `~/.cache/vbsd-install/src/vbsd`, and the installer builds the tools you choose from
there. If you would rather fetch it yourself and read it first, clone it and point the installer at your
copy:

```text
$ git clone https://github.com/fedor4445/vbsd
$ sh vbsd/vbsd-install/vbsd-install --from vbsd
```

### The screens

The first screen lists every tool with one plain sentence each. Nothing is chosen, and there is no key that
chooses everything. A `*` after a name means the tool is installed already. The lower part of the screen
tells you about the tool under the cursor: why you would want it, what it needs, what it adds to the
machine, and what is left when you remove it.

```text
{{#include ../captures/02-screen-list.txt}}
```

Move with the arrow keys (or `j` and `k`) and press Space on each tool you want:

```text
{{#include ../captures/02-screen-chosen.txt}}
```

Enter shows the description of the tool under the cursor on the whole screen, which helps on a small
terminal. The text comes from the tool's own source (`contrib/why.txt`), so it cannot drift from the tool.
If the sources are not on the machine yet, you see the one-line description and a note that the rest comes
with the sources.

```text
{{#include ../captures/02-screen-detail.txt}}
```

Press `i` to install what you chose, or `x` to remove it. Either one opens a last screen with the exact
commands, and nothing has run yet. Only `y` runs them; `n` or Esc goes back. If something stops the run (no
`cargo`, no such account), the screen says so in red and `y` does nothing.

```text
{{#include ../captures/02-screen-confirm.txt}}
```

```text
{{#include ../captures/02-screen-remove.txt}}
```

If you want to read what a tool says about itself before you decide, press `d` instead: it lists only the
`git clone` of the repository, and `y` downloads the sources of the whole toolkit (and with them every tool's
description, which then shows in the lower part of the first screen). Nothing is built or installed.

```text
{{#include ../captures/02-screen-download.txt}}
```

While the commands run, the screen is handed over to them, so `sudo` can ask for your password. A failure
stops only that tool; the others still go ahead. When it is over you press Enter and see which tools were
done and which were not.

Press `h` to see the health of what is installed. Each line is the tool's own `--status` line, read-only, and
read again only when you press `r`. Down, failing or silent tools are red, and a tool that reports a rollback guard waiting (or one that never finished) is yellow, marked `look`. Enter on a line starts that tool, as
`s` does on the main screen. The screen never fixes anything; you do that in the tool.

```text
{{#include ../captures/02-screen-health.txt}}
```

| Key | What it does |
|---|---|
| Up, Down, `j`, `k` | move |
| Space | choose or unchoose the tool under the cursor |
| Enter | the whole description of that tool |
| `i`, `x` | install, or remove, what you chose (opens the last screen) |
| `d` | download only the sources of what you chose, to read their descriptions first (nothing is built or installed) |
| `y`, `n` | on the last screen: run it, or go back |
| `h`, `r` | health; read it again |
| `s` | start the tool under the cursor (if installed) |
| `q` | quit |

### Without the screens

Any option that says what to do keeps the plain questions and output, so scripts and the examples in this
book work as they always did. The screens open only when you are at a terminal and give none of `--apps`,
`--all`, `--ask`, `--uninstall`, `--dry-run` or `--yes`.

To see what is on offer:

```text
{{#include ../captures/02-list.txt}}
```

`--ask` gives the older numbered questions:

```text
{{#include ../captures/02-menu.txt}}
```

You can type numbers, names (with or without the `vbsd-` prefix), `a` for all, or `q` to quit. The account
it asks for is the unix account that will run the tools. It defaults to you and can never be `root`.

Before it changes anything it prints a plan and asks for a go-ahead. The plan is exactly the commands it
will run. With `--dry-run` it prints the plan and stops:

```text
{{#include ../captures/02-dry-run.txt}}
```

For each tool it does three things:

1. **Fetches the source** into `~/.cache/vbsd-install/src`.
2. **Builds it as you**, not as root: `cargo build --release --locked`.
3. **Runs that tool's own installer as root**, through `sudo`. This is the only step that needs root.

Each tool's own installer makes its checks first, keeps the previous version as a `*.prev` file, and
checks that the sudoers files still parse. If one tool fails, the others still go ahead, and the end
of the run lists what was not done.

### What you are trusting

The installer runs each tool's `install.sh` as root, which is the same trust as installing any
program from source. Read what you fetch if it matters. `--ref TAG` installs a tagged release instead
of the newest source, `--from DIR` uses sources you have already checked, and `--dry-run` shows the
commands first.

### Options

| Option | What it does |
|---|---|
| `--all`, `--apps net,vpn` | which tools (names without the `vbsd-` prefix) |
| `--account NAME` | the account that will run the tools |
| `--jail NAME` | also set the tools up for a vnet jail; repeat for more. Not for `vbsd-ids` |
| `--from DIR` | take sources from `DIR/vbsd-net`, `DIR/vbsd-fw`, and so on; nothing is fetched |
| `--ref REF` | fetch a tag or branch |
| `--ask` | ask with the numbered questions, not the screens (also when options are given) |
| `--dry-run`, `--yes` | show the plan and stop, or skip the go-ahead question |
| `--uninstall` | remove the chosen tools instead |
| `--list` | list the tools and stop |

## Running a tool

After installing, run a tool as the account you gave:

```text
$ vbsd-net --local
```

`--local` means "this machine is the router". To run a tool from your own computer instead, see
"Using a tool from another machine" in the next chapter.

## Taking them off again

```text
$ sh vbsd-install --uninstall --all
```

This runs each tool's own `uninstall.sh` from the sources the installer kept. It removes the programs,
the ssh gate and the sudoers file. It never touches the settings the tool wrote: your addresses,
firewall rules, tunnels, DHCP reservations and Suricata lists stay exactly as they are. Old versions
(`*.prev` files) and backups are left in place; each tool's uninstaller has options to remove them.
Delete `~/.cache/vbsd-install` afterwards if you want the sources gone too.

## Installing one tool by hand

Everything the installer does, you can do yourself. In a tool's source folder:

```text
$ cargo build --release
$ sudo sh contrib/freebsd/install.sh ACCOUNT
```

Each tool's folder also has a `contrib/freebsd/README.txt` that explains the account, the restricted
ssh key for remote use, and the uninstaller.
