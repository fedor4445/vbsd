# 01 Welcome
- [x] Tools and what they look after: table matches each tool's README first paragraph.
- [x] "Nothing depends on the tools": READMEs of net, fw, vpn, devices state it; ids uninstall leaves Suricata files (suritui uninstall.sh).
- [x] Promise 1 (preview): net, fw, vpn, devices wizards show a preview before apply (live-verified in each tool's findings).
- [x] Promise 2 (file hash check): net, fw, vpn, devices (README "hash guard"). ids has no hash guard (checked in admin.rs): the promise names the four tools that have it.
- [x] Promise 3 (backup): net, fw, vpn, devices keep backups; ids: backup_root /var/backups/vbsd-ids (admin.rs).
- [x] Promise 5 (fixed list of requests): every helper takes verbs only.
- [x] Promise 6 (timer for net, fw, vpn over ssh): READMEs; vpn also for Tailscale.
- [x] Tested on FreeBSD 15.1 VM: READMEs "What has been verified".
