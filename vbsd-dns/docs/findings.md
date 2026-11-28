# Findings from live checks (FreeBSD 15.1, base `local_unbound`, Unbound 1.25.1)

Things the real resolver did that a reading of its manual did not say. Each one has a test.

- **A second `forward-zone` for `.` is silently ignored.** The base system writes its own
  forwarder file (`forward.conf`) with a `.` zone, and the resolver prints
  `error: duplicate forward zone . ignored.` but the checker still exits 0. A change that only
  looked at the exit code would "succeed" and do nothing. The checker's output is read for the word
  "error" too, and the person is told that the system already forwards everything and that only
  particular domains can be forwarded here.
- **The checker is `local-unbound-checkconf`, the control program `local-unbound-control`** in the
  base system (`unbound-checkconf` and `unbound-control` in the package). The first version
  supports the base resolver only.
- **Control channel is root-only** (`/var/run/local_unbound.ctl`), so counters and the cache flush
  go through the helper.
- **`reload` is enough for names, blocks, access rules and forwarders; listening addresses and the
  port need a restart.** The helper compares the old and new file and restarts only when those
  change. After either, it asks the control channel whether the resolver is up, a few times,
  because a restart takes a moment.
- **A DNS change cannot cut an ssh session**, so the remote mode has no rollback timer; the helper
  puts the old file back when the resolver refuses the change or stops answering.
- **`access-control` matters as soon as `interface` is set**: with an address to listen on and no
  rule, the resolver answers only itself. The screens warn about that.

Live results (scratch VM): a local name, its reverse name, an alias, a static zone ("no such name"
for unlisted names), a blocked domain, per-domain forwarding, listening on the VM's address with
an allow rule (answered from the host machine), the same rule changed to refuse (REFUSED), undo,
a stale hash refused, a second "everything" upstream refused with the explanation, and the file
left in place and answering after uninstall.
