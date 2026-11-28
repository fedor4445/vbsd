# Findings from live checks (FreeBSD 15.1, Kea 3.2.1)

Things the real Kea did that a reading of its manual did not say. Each one has a test or was checked
by hand on the scratch VM, as noted.

- **An include inside an included file works.** `subnets.json` (the tool's file) holds each subnet's
  `"reservations": <?include "...reservations-N.json"?>` line, and Kea reads the nesting without
  complaint, so vbsd-devices' files and vbsd-dhcp's file do not need to know about each other.
- **Reload is a signal, and Kea stays up when the new config is bad** (same finding as vbsd-devices):
  the checker (`kea-dhcp4 -t`) runs on a scratch copy before anything is installed, and again on the
  live config after the reload.
- **The checker needs its lock and pid folders pointed at the scratch folder** (the change code sets
  `KEA_LOCKFILE_DIR` and `KEA_PIDFILE_DIR`), otherwise a check can disturb a running server.
- **Subnets with no `"id"` get their position (from 1)** in Kea; the setup writes those numbers down
  so nothing changes meaning. A mix that would collide (an explicit id equal to another subnet's
  position) is refused by the setup with the reason.
- **Keys the tool does not manage pass through.** Unknown subnet keys, other options and pool
  settings (`client-class`, `user-context`, ...) are kept; an option such as `routers` that has
  extra settings (`always-send`) makes the setup refuse rather than drop them.
- **Comments inside the moved subnet list cannot be kept** (the list becomes data in the tool's
  file). The preview says so before the setup; comments elsewhere in the config stay byte for byte.
- **A DHCP change cannot cut your ssh session**, so the remote mode has no rollback timer; the helper
  puts the old file back when Kea refuses a change.

Live results (scratch VM, Kea listening only on an isolated test interface, a real client in a vnet
jail): setup, a subnet change (router, domain, lease time) that the client's lease then showed
(`valid_lifetime` 7200), an undo, eject (the config is a plain Kea config again and `kea-dhcp4 -t`
passes), an interface-list preview, a new-subnet suggestion with its warnings, and the remote status
line over ssh. The Kea config of the VM was put back to its stock sample afterwards.

## After the code review (2026-11-16)

- **A reload that Kea rejects at run time cannot be seen from here.** Kea keeps serving the old config
  and logs the reason; the checker passes on the file. After a reload the helper confirms Kea is still
  running (`keactrl status`), and the screens say "saved and reloaded", not more. Kea's control socket
  would give the real answer, but a config is not required to have one (the owner's router has none).
- **Undo of the main config refuses to undo the setup or the eject** (the newest backup would put the
  subnet list back inline and drop later subnet edits); S and E are for that.
- **Restore goes through the checker** like any change, so undoing twice puts the change back.
- **One change at a time**: a lock file in the backup folder is held across check, backup and install.
- **A stopped Kea does not block saving.** (Found by the owner on the scratch VM, where Kea was stopped.)
  The helper asks whether Kea is running first; if not, the file is checked and saved, nothing is
  reloaded, and the screen says the change takes effect when Kea starts. A form that changes nothing
  says so instead of offering to save.
- **Kea's checker prints warnings first and the error last** (found by the owner: a subnet moved to
  another network while its reservations stayed behind; the screen showed an unrelated warning).
  The error line is now picked out ("specified reservation '192.0.2.201' is not within the IPv4 subnet
  '192.0.4.0/24'"), and the preview warns about reservations outside the new network before saving.
- **A reload does not see an interface that was created after Kea started** (found in the big test: an
  epair made after Kea's start was in the config but got no answers until Kea was restarted). Interfaces
  that exist at boot are fine. The message after a change of the interface list says so.
