# vbsd handbook

The handbook for vbsd, a FreeBSD router toolkit (vbsd-net, vbsd-fw, vbsd-vpn, vbsd-dhcp, vbsd-dns, vbsd-devices, vbsd-ids) and their installer.
Part I is a guide for newcomers, Part II is a reference. Built with mdBook.

    mdbook build        # output in book/
    mdbook serve        # read it at http://localhost:3000

`captures/` holds real screens and command output made by `tools/capture.py` from the programs running on
the test machine, with only a documented substitution of host names and addresses; they are never edited by
hand. `checks/` holds, per chapter, every claim made about a program and how it was verified.

Status: chapters 1 to 3 written; the rest are drafts in `src/SUMMARY.md`.

License: BSD-2-Clause.
