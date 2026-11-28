# Findings from the spike (2026-11-14)

Run on a scratch FreeBSD 15.1 VM with Kea 3.2.1 and AdGuard Home 0.107.79, never on the router. Documentation addresses only.

## Kea

* **Reload = SIGHUP.** `keactrl reload` sends signal 1. After a valid change the log says `DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS`. After an invalid one it says `DHCP4_CONFIG_LOAD_FAIL` (with the file and line) and `DHCP4_DYNAMIC_RECONFIGURATION_FAIL`, and **the process stays alive** (still up after 2 s). So a failed reload is visible only in Kea's log, never as a dead process: always run `kea-dhcp4 -t` first, then SIGHUP, then check the process is alive; the tool cannot rely on the log (its location is the owner's choice).
* **`kea-dhcp4 -t` does not touch lease files.** With `persist: true` it created no lease file; it only creates `logger_lockfile` in `KEA_LOCKFILE_DIR` (default the Kea run dir). Set `KEA_LOCKFILE_DIR` to a scratch dir when running it from the helper. `-t` also does not enforce Kea's runtime path limits (a `/tmp` lease path passes `-t` but Kea refuses a log path outside `/var/log/kea` when actually running), so `-t` success does not prove every path is allowed.
* **Include paths are resolved from the process working directory, not from the including file.** The same relative include passed from one cwd and failed from two others. Always write absolute include paths.
* Kea ignores loopback interfaces, so scratch tests use an `epair`, not `lo1`.
* Earlier results (spec section 3): `-t` through an include rejects broken JSON, duplicate MAC, duplicate IP, IP outside the subnet; it accepts a reservation inside the pool.

## AdGuard Home API

* Basic auth only; 401 without it. `rewrite/update` is PUT.
* **Exact duplicates are allowed**: adding `printer.lan -> .20` twice gives two identical entries (HTTP 200). The same name with another IP is also allowed (two answers). So the backend's `add` must list first and skip an entry that already exists.
* `update` of a missing target: HTTP 400 `target rule not found`. `delete` of a missing entry: HTTP 200, a no-op (so delete is idempotent).
* CNAME rewrites (`alias.lan -> printer.lan`) are added and deleted like others; they have a non-IP answer, so the backend ignores them.
* A scratch AdGuard needs root for the first launch and takes about 3 seconds to exit after a TERM signal.

# Live verification on the scratch VM (2026-11-14)

FreeBSD 15.1 VM, Kea 3.2.1 on a scratch `epair` (192.0.2.0/24), a scratch AdGuard Home 0.107.79 on high ports, the real
`vbsd-devices` and `vbsd-devices-admin` installed with `contrib/freebsd/install.sh`. The router was not touched. Everything below was
driven through the real TUI over ssh (pexpect and pyte) with the results checked on the VM afterwards.

Worked as designed:

* **Setup (`S`)**: the plan matched the config; applying it kept every comment outside the moved lists (the one comment
  inside the moved list is lost, as the wizard says), kept the `client-classes` field, wrote `reservations-1.json`, made a
  0600 backup in a 0700 folder, reloaded Kea (`DHCP4_DYNAMIC_RECONFIGURATION_SUCCESS`, same process, no restart) and
  `kea-dhcp4 -t` passed.
* **Add, pin (from a lease), change, remove**: each preview was right (including the in-pool and leased-elsewhere warnings),
  each change landed in the managed file and in AdGuard, `client-classes` survived a change, and a CNAME rewrite already in
  AdGuard was never touched.
* **Tidy-up** showed the reservation inside the pool.
* **AdGuard stopped after the preview**: the name step failed, Kea was rolled back (managed file byte-identical, two reloads),
  and the screen said so.
* **File changed between preview and apply**: refused, nothing overwritten.
* **No helper installed**: read-only mode with the reason, and the change keys do nothing.
* **`names = "none"`**: no DNS line, the name kept as the Kea hostname, and the job worked while AdGuard was down.
* **Leaving**: `uninstall.sh` refused while include lines were present; the eject (`E`) put the four reservations back
  inline with the include lines gone; `uninstall.sh` then removed only the programs and the sudoers file. Kea (same
  process throughout), the sudoers files and the Kea config were fine, and the managed files and backups were left alone.

Found and fixed during the run (each with a test): a finished reload overwrote the result of a change on screen; long
tidy-up lines and popup lines were cut off at the window edge; the status bar cut a long message (the words "was undone")
off at the edge, so it now wraps and grows.

Not covered: the real router (the owner installs and verifies), `sudo` being narrow on the VM (the VM account has a broad
sudoers entry of its own), a checker failure on a real Kea (covered by unit tests with a fake runner only), IPv6.

# Live verification of remote mode (2026-11-16)

Same scratch VM, Kea 3.2.1 on a scratch `epair`, AdGuard Home on a high port reached through an ssh
tunnel, the tool run from the workstation as `vbsd-devices --host ... --user devtest` with a key
restricted to `vbsd-devices-gate`. The router was not touched; the VM was restored afterwards.

Worked as designed, through the real TUI over a terminal:

- `--status` and the list over the gate (`show-kea-conf`, `leases`, `show-arp`).
- Setup (`S`), add a reservation with a DNS name, eject (`E`): the Kea reload was accepted (same
  process throughout, `kea-dhcp4 -t` passed), backups were 0600.
- A file changed between preview and apply: `the file changed since the preview was made; nothing
  was changed`.
- The names backend stopped after the preview: the remote `reservations-restore` put the file back
  byte for byte and the screen said the reservation was undone.
- Limited account: extra words, a short hash, `print-sudoers`, an unknown verb: all `sudo: a password
  is required`; `show-kea-conf` and `leases` worked.
- The key restricted to the gate ran nothing else (`id` exited 2).
- Uninstall (after eject) removed the programs, the gate and the sudoers file and left Kea valid.

Found only by running it: the setup and eject wizards, and the reservation planner, still read the
Kea files from local paths, so over `--host` they reported the local config as missing. They now
plan from the files the router sent (kept in the model), and a test deletes the local copies to
prove it.

Not covered: the real router, AdGuard reached without a tunnel, IPv6.

# Live verification of jails (2026-11-16)

A real jail on the scratch VM (base set from the release, Kea installed with `pkg -r`, shared network
stack). `install.sh ACCOUNT --jail kea` put the helper into the jail through a process inside it,
listed the jail, and wrote exact sudoers entries; a limited account ran `leases` and `show-kea-conf`
through the wrapper and the output was the jail's own files; an unlisted jail, extra words, an unknown
verb and `print-sudoers` all got `sudo: a password is required`. The TUI with `--jail kea` did the
setup, added a reservation and ejected inside the jail (the host got no files); `uninstall.sh --jail kea`
refused while the jail's Kea config still included our files, then removed the helper, the allowlist
line, the sudoers entries and the wrapper. Not covered: Kea serving DHCP from the jail (Kea exited in
the bare jail, unrelated to the tool), a vnet jail, a jail with a read-only `/usr/local`.

## After the code review of vbsd-dhcp (2026-11-16), ported here

- One change at a time: a lock file in the backup folder is held across check, backup and install.
- After a reload the helper confirms Kea is still running (`keactrl status`). A reload that Kea rejects
  at run time while staying up still cannot be seen without a control socket.
- Restore goes through the checker like any change (undoing twice puts the change back).
- **A stopped Kea no longer blocks saving** (ported from vbsd-dhcp): the file is checked and saved, nothing
  is reloaded, and the helper answers `ok SHA stopped`. The screen says "Kea is not running, so nothing was
  loaded: it takes effect when you start Kea".
- **Kea's checker prints warnings first and the error last**: the error line is picked out and shown as
  the reason (ported from vbsd-dhcp).
