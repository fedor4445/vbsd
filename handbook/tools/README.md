# Capture tools

`capture.py` takes real screens or command output and writes `captures/NAME.txt` (never edited by hand; a
documented substitution table replaces the test machine's names and addresses, keeping table columns in place).

| Script | What it captures | Where it runs |
|---|---|---|
| `vpn-captures.sh` | vbsd-vpn (WireGuard, remote, Tailscale up to the login) | the test VM, real tool, real interfaces |
| `net-captures.sh` | vbsd-net | the real program here, reading `fixtures/net` through `fake-ssh` |
| `fw-captures.sh` | vbsd-fw | the same, `fixtures/fw*` |
| `devices-captures.sh` | vbsd-devices | the same, `fixtures/devices*` (made by `fixtures/make-devices.py`) |
| `dhcp-captures.sh` | vbsd-dhcp | the same, `fixtures/dhcp*` (made by `fixtures/make-dhcp-dns.py`) |
| `dns-captures.sh` | vbsd-dns | the same, `fixtures/dns*` |
| `ids-captures.sh` | vbsd-ids | the test VM, real program, a demo kit's stand-in `sudo` (kept outside this repo) and synthetic alerts |
| `install-captures.sh` | the chooser screens of chapter 2 (never confirms anything) | the test VM, real program |
| `net-env.sh` | sets up / removes the restricted key and spare card used for the remote countdown capture (chapter 3) | the test VM |

Prepared example routers (`fake-ssh` + `fixtures/`) are used where the one-card test machine cannot show a screen.
They never apply anything: `fake-ssh` refuses every change. The chapters that use them say so.

Prerequisites: the tools built (`cargo build --release` in each repo, for the local ones), `pip install pexpect pyte`
(set `PYTHON=` to an interpreter that has them), and for the VM ones: the throwaway account `admin` and each tool
installed on the VM (`vbsd-install --from ... --account admin`). Remove the account and the temporary key afterwards.

Test-machine settings (kept out of git, so the book never names a real host, account or address):

    export HANDBOOK_HOST=user@address           # the test machine (ssh, key login)
    export HANDBOOK_ACCOUNT=user                 # the account the tools are installed for there
    export HANDBOOK_SSH_CONNECTION="CLIENT 50000 SERVER 22"   # vpn captures: a session on the machine's own address

and `tools/local-subst.tsv`: one `PATTERN<TAB>REPLACEMENT` per line (Python regular expression), mapping the test
machine's real host name, account and addresses to the ones the book shows (`router`, `admin`, `192.0.2.x`).
